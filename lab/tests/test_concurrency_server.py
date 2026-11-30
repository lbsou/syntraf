"""Objets partagés du serveur entre fils (canal de contrôle, API web, surveillance) : lectures pendant des écritures.

Chaque test martèle un chemin depuis deux fils, avec un quantum de commutation très court (sans lui, la fenêtre de
course est trop étroite pour échouer à chaque exécution), pendant au plus quelques secondes.

 - proc_dump (surveillance) et st_status.clients (/metrics, tableau de bord) itèrent dict_of_clients pendant qu'une
   connexion arrive ou qu'un client est renommé ou supprimé : « dictionary changed size during iteration » ;
 - _commit recréait l'ensemble des clients dynamiques et le dictionnaire des jetons partagés en les vidant d'abord :
   une authentification qui tombait entre-temps ne voyait plus le client dynamique ni le jeton.

Les tests de st_status tournent dans l'image du lab (dépendances de SYNTRAF).
"""
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import syntraf
    from lib.st_global import DefaultValues
    from lib.st_obj_cc_client import cc_client
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

SECONDS = 1.0


@pytest.fixture(autouse=True)
def short_switch_interval():
    previous = sys.getswitchinterval()
    sys.setswitchinterval(5e-5)
    yield
    sys.setswitchinterval(previous)


def hammer(read, write, seconds=SECONDS):
    """Appelle read() en boucle pendant que write() tourne dans un autre fil ; renvoie la première exception de read."""
    stop = threading.Event()
    ready = threading.Barrier(2)

    def writer():
        ready.wait()
        while not stop.is_set():
            write()

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    ready.wait()
    failure, end = None, time.monotonic() + seconds
    try:
        while failure is None and time.monotonic() < end:
            try:
                read()
            except Exception as exc:  # noqa: BLE001 - c'est ce que le test cherche
                failure = exc
    finally:
        stop.set()
        thread.join()
    return failure


def connections_coming_and_going(clients):
    """Ce que fait le canal de contrôle : des fiches qui apparaissent (connexion, déclaration) puis disparaissent
    (renommage, suppression, fin de l'authentification)."""
    def write():
        for i in range(20):
            clients[f"NEW{i}"] = cc_client("CONNECTING", datetime.now(), "", False, f"NEW{i}")
        for i in range(20):
            clients.pop(f"NEW{i}", None)
    return write


def some_clients():
    return {f"NODE{i}": cc_client("CONNECTED", datetime.now(), "", False, f"NODE{i}") for i in range(1500)}  # assez pour qu'un parcours dure plus qu'un quantum


def test_watchdog_dump_survives_clients_changing(tmp_path, monkeypatch):
    # proc_dump tourne dans la boucle principale, sans protection : l'exception arrêtait tout le serveur
    monkeypatch.setattr(DefaultValues, "SYNTRAF_PROC_DIR", str(tmp_path))
    clients = some_clients()
    failure = hammer(lambda: syntraf.proc_dump([], clients, {}), connections_coming_and_going(clients))
    assert failure is None, repr(failure)


def test_status_and_metrics_survive_clients_changing():
    try:
        from lib.webui import st_status
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    clients = some_clients()
    state = {"config": {"SERVER_CLIENT": [{"UID": "NODE0", "IP_ADDRESS": "10.0.0.1"}]},
             "dict_of_clients": clients, "_dict_by_node_generated_config": {}}
    failure = hammer(lambda: st_status.clients(state), connections_coming_and_going(clients))
    assert failure is None, repr(failure)


def test_a_dynamic_client_stays_dynamic_while_the_configuration_is_committed(tmp_path, monkeypatch):
    try:
        import toml
        from lib import st_mesh_group_ops as ops
        from lib.st_conf_validation import validate_group, generate_client_config_mesh
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    disk = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": "15000-15100"}, "GLOBAL": {},
            "MESH_GROUP": [{"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}],
            "SERVER_CLIENT": [{"UID": "DYN", "IP_ADDRESS": "0.0.0.0", "MESH_GROUP_UID_LIST": ["GROUP1"]}]
            + [{"UID": f"C{i}", "IP_ADDRESS": f"10.0.0.{i + 1}", "MESH_GROUP_UID_LIST": ["GROUP1"] if i < 2 else []}
               for i in range(20)]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(disk))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    dynamic = {"DYN"}  # st_mesh.DYNAMIC_UIDS : lu à chaque authentification (server_auth)
    state = {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
             "_dict_by_group_of_generated_tuple_for_map": tuples, "dict_of_clients": {},
             "dict_of_commands_for_network_clients": {}, "dynamic_uids": dynamic}
    paused = [False]

    class SlowIp(str):
        """Élargit la fenêtre (entre le vidage de l'ensemble et son remplissage) pour que le test ne dépende pas du
        planificateur du système."""
        __hash__ = str.__hash__

        def __eq__(self, other):
            time.sleep(0.0002)
            return str.__eq__(self, other)

    monkeypatch.setattr(ops, "DYNAMIC_IP", SlowIp("0.0.0.0"))

    def commit():
        paused[0] = not paused[0]
        ops.set_client_paused(state, "C1", paused[0], "test")

    stop, seen_missing = threading.Event(), []

    def authentications():
        while not stop.is_set():
            if "DYN" not in dynamic:
                seen_missing.append(True)
                return

    thread = threading.Thread(target=authentications, daemon=True)
    thread.start()
    try:
        for _ in range(30):
            commit()
            if seen_missing:
                break
    finally:
        stop.set()
        thread.join()
    assert not seen_missing, "le client dynamique a disparu de DYNAMIC_UIDS pendant la validation de la configuration"


def test_shared_tokens_never_disappear_while_they_are_edited():
    try:
        from lib import st_mesh_group_ops as ops
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    kept = {f"SITE{i}": f"token-{i}" for i in range(200)}  # jetons inchangés : toujours valables
    before, after = {"TOKEN": dict(kept)}, {"TOKEN": dict(kept, EXTRA="x")}
    tokens = dict(kept)
    live = {"SERVER": {"TOKEN": tokens}}  # le dictionnaire que l'authentification garde en référence
    flip = [False]

    def edit():
        flip[0] = not flip[0]
        old, new = (before, after) if flip[0] else (after, before)
        ops._apply_live_server(live, {"SERVER": old}, {"SERVER": new})

    def authentication():
        assert "SITE0" in tokens and "token-0" in set(tokens.values()), "jeton partagé absent"

    failure = hammer(authentication, edit)
    assert failure is None, repr(failure)
