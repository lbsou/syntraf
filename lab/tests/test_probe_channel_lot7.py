"""Côté sonde du canal de contrôle (lib/st_mesh.py, lib/st_outage.py), lot 7 : résolution du nom du serveur, file des
mesures sous concurrence, journaux en attente, fin de session sur connexion fermée, fichiers d'identité de la sonde,
commande UPDATE et SET_UID. Sans réseau : faux sockets et fonctions client appelées directement."""
import logging
import socket
import sys
import threading
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import st_mesh, st_outage, st_log_forward, st_identity, st_updater
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


# ------------------------------------------------------------------------------------------- nom du serveur

class Sleeping(Exception):
    pass


def test_an_unresolvable_server_name_ends_the_attempt_and_says_so(monkeypatch, caplog):
    """Nom introuvable : la boucle de résolution tournait sans fin et sans un mot (le fil ne mourait jamais, le
    watchdog ne relançait rien, aucune trace). La tentative doit se terminer, avec un message : le watchdog réessaie."""
    def unresolvable(host):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) > 3:
            raise Sleeping  # garde-fou : la boucle infinie n'est pas laissée tourner

    monkeypatch.setattr(st_mesh.socket, "gethostbyname", unresolvable)
    monkeypatch.setattr(st_mesh.time, "sleep", fake_sleep)
    config = {"CLIENT": {"SERVER": "nx.invalid", "SERVER_PORT": "6531"}}
    with caplog.at_level(logging.INFO), pytest.raises(SystemExit):
        st_mesh.client_sck_init(config)
    assert len(sleeps) <= 1, "la résolution est réessayée en boucle au lieu de rendre la main au watchdog"
    assert any("nx.invalid" in r.getMessage() and r.levelno >= logging.WARNING for r in caplog.records)


def test_a_temporary_dns_failure_is_not_an_unbound_variable(monkeypatch, caplog):
    """EAI_AGAIN : le message d'erreur lisait une variable pas encore définie (UnboundLocalError, trace)."""
    def again(host):
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

    monkeypatch.setattr(st_mesh.socket, "gethostbyname", again)
    monkeypatch.setattr(st_mesh.time, "sleep", lambda s: None)
    config = {"CLIENT": {"SERVER": "srv.example", "SERVER_PORT": "6531"}}
    with caplog.at_level(logging.INFO), pytest.raises(SystemExit):
        st_mesh.client_sck_init(config)
    assert not any(r.exc_info for r in caplog.records), [r.getMessage() for r in caplog.records]


# ------------------------------------------------------------------------------------- file des mesures

def test_the_metrics_queue_survives_concurrent_producers_when_full():
    """Plusieurs fils de lecture ajoutent à une file pleine (absence prolongée du serveur) : deux fils retiraient la
    même plus ancienne mesure (KeyError) ou itéraient pendant qu'un autre modifiait (RuntimeError), et la mesure
    en cours était perdue ; la borne pouvait aussi être dépassée."""
    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    size = 50
    queue = {str(i): i for i in range(size)}
    errors = []

    def produce(k):
        try:
            for i in range(4000):
                st_outage.enqueue(queue, {"t": k, "i": i}, size)
        except BaseException as exc:  # noqa: BLE001
            errors.append(type(exc).__name__)

    try:
        threads = [threading.Thread(target=produce, args=(k,)) for k in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.setswitchinterval(old_interval)
    assert errors == []
    assert len(queue) <= size


def test_save_to_server_goes_through_the_same_bounded_queue(monkeypatch):
    from lib import st_influxdb
    monkeypatch.setattr(st_influxdb, "generate_json", lambda *a, **k: {"n": len(str(a))})
    seen = []
    monkeypatch.setattr(st_influxdb.st_outage, "enqueue", lambda q, p, n: seen.append((q, p, n)), raising=False)
    queue = {}
    st_influxdb.save_to_server([], {}, "CONNECTORS", "k", 0, 1, queue)
    assert len(seen) == 1 and seen[0][0] is queue


def test_an_acknowledged_batch_tolerates_points_already_removed(monkeypatch):
    """Un fil retire la mesure entre le test « id in file » et le pop : pas de KeyError qui coupe la session."""
    class Racy(dict):
        def __contains__(self, key):
            return True  # le test passe, puis la mesure a disparu

        def pop(self, key, *default):
            if not default:
                raise KeyError(key)
            return default[0]

    monkeypatch.setattr(st_mesh, "sock_send", lambda *a, **k: None)
    monkeypatch.setattr(st_mesh, "sock_rcv", lambda *a, **k: {"COMMAND": "ACK", "PAYLOAD": "OK"})
    config = {"CLIENT": {"SERVER": "10.0.0.1", "SERVER_PORT": "6531"}}
    assert st_mesh.client_send_metrics(config, object(), Racy({"h1": {"x": 1}})) is True


# ------------------------------------------------------------------------------------ journaux en attente

def test_log_lines_are_kept_when_their_sending_fails(monkeypatch):
    """Les lignes étaient retirées du tampon avant l'envoi : un envoi qui échoue (serveur parti) les perdait."""
    handler = st_log_forward.ForwardHandler()
    handler._lines.extend(["l1", "l2", "l3"])
    monkeypatch.setattr(st_log_forward, "HANDLER", handler)

    def failing_send(*a, **k):
        raise ConnectionResetError("serveur parti")

    monkeypatch.setattr(st_mesh, "sock_send", failing_send)
    with pytest.raises(ConnectionResetError):
        st_mesh.client_send_logs(object())
    lines, _ = handler.drain()
    assert lines == ["l1", "l2", "l3"]


def test_requeued_lines_keep_their_order_before_newer_ones():
    handler = st_log_forward.ForwardHandler(capacity=4)
    handler._lines.extend(["a", "b", "c"])
    lines, dropped = handler.drain(2)
    handler._lines.append("d")
    handler.requeue(lines, dropped)
    drained, _ = handler.drain()
    assert drained == ["a", "b", "c", "d"]


# --------------------------------------------------------------------------- connexion fermée par le serveur

def test_a_closed_connection_ends_the_session_instead_of_looping(monkeypatch):
    """Réponse vide à AWAITING_COMMAND (connexion fermée) : la boucle recommençait sans pause sur le socket fermé."""
    stop = [False]
    polls = [0]

    class Conn:
        def close(self):
            pass

    def awaiting(conn):
        polls[0] += 1
        if polls[0] >= 40:
            stop[0] = True  # garde-fou
        return None

    noop = lambda *a, **k: None  # noqa: E731
    monkeypatch.setattr(st_mesh, "client_sck_init", lambda c: Conn())
    monkeypatch.setattr(st_mesh, "client_send_auth", lambda *a: True)
    monkeypatch.setattr(st_mesh, "client_receive_configuration", noop)
    monkeypatch.setattr(st_mesh, "client_confirm_release", noop)
    monkeypatch.setattr(st_mesh, "client_send_system_infos", noop)
    monkeypatch.setattr(st_mesh.lib.st_process_and_thread, "get_obj_process_n_thread",
                        lambda *a: types.SimpleNamespace(last_activity=None))
    monkeypatch.setattr(st_mesh, "client_send_heartbeat", noop)
    monkeypatch.setattr(st_mesh, "client_send_thread_status", noop)
    monkeypatch.setattr(st_mesh, "client_send_metrics", lambda *a: True)
    monkeypatch.setattr(st_mesh, "client_send_system_stats", noop)
    monkeypatch.setattr(st_mesh, "client_send_logs", noop)
    monkeypatch.setattr(st_mesh, "client_awaiting_command", awaiting)
    monkeypatch.setattr(st_mesh.time, "sleep", noop)
    config = {"CLIENT": {"SERVER": "x", "SERVER_PORT": "1", "TOKEN": "t", "CLIENT_UID": "AAAA"}}
    st_mesh.client(config, stop, {}, [], None, str(Path("c.toml")), None)
    assert polls[0] == 1


# ----------------------------------------------------------------------------- fichiers d'identité de la sonde

def test_a_failed_server_pin_write_leaves_no_empty_pin(tmp_path):
    """L'empreinte du serveur était écrite en place (fichier tronqué avant d'écrire) : un échec laissait un fichier
    vide, donc la sonde épinglait le premier serveur venu à la connexion suivante."""
    pin_file = tmp_path / "syntraf_server_pin"
    pin = st_identity.ServerPin(str(pin_file))
    real = st_identity.spki_sha256
    st_identity.spki_sha256 = lambda der: 12345  # str + "\n" échoue : après l'ouverture du fichier avant correction
    try:
        with pytest.raises(TypeError):
            pin.check(b"der")
    finally:
        st_identity.spki_sha256 = real
    assert not pin_file.exists() or pin_file.read_text(encoding="utf-8").strip() != ""
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_a_failed_public_key_write_keeps_the_old_public_key(tmp_path):
    """public_key_iperf_client.pem était rouvert en écriture (vidé) avant d'encoder la nouvelle clé."""
    old = b"ANCIENNE CLE PUBLIQUE"
    (tmp_path / "public_key_iperf_client.pem").write_bytes(old)
    config = {"GLOBAL": {"IPERF3_RSA_KEY_DIRECTORY": str(tmp_path)}, "CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_HASH": "h"}}
    data = {"PAYLOAD": {"CLIENT": {"RSA_KEY_LISTENERS": "PRIVEE", "RSA_KEY_CONNECTORS": None}}}
    with pytest.raises(AttributeError):
        st_mesh.save_credentials(data, config)
    assert (tmp_path / "public_key_iperf_client.pem").read_bytes() == old


def test_a_failed_token_write_leaves_no_temporary_file(tmp_path):
    token_file = tmp_path / "syntraf_client_token"
    token_file.write_text("ancien", encoding="utf-8")
    config = {"CLIENT": {"_TOKEN_FILE": str(token_file)}}
    with pytest.raises(TypeError):
        st_mesh.client_command_set_token(config, {"PAYLOAD": {"TOKEN": 12345}})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["syntraf_client_token"]
    assert token_file.read_text(encoding="utf-8") == "ancien"


# --------------------------------------------------------------------------------------------------- SET_UID

def test_a_new_name_with_a_trailing_newline_is_refused(tmp_path):
    uid_file = tmp_path / "syntraf_client_uid"
    config = {"CLIENT": {"_UID_FILE": str(uid_file), "CLIENT_UID": "OLDNAME"}}
    assert st_mesh.client_command_set_uid(config, {"PAYLOAD": {"UID": "NEWNAME\n"}}) is False
    assert config["CLIENT"]["CLIENT_UID"] == "OLDNAME" and not uid_file.exists()
    assert st_mesh.client_command_set_uid(config, {"PAYLOAD": {"UID": "NEWNAME"}}) is True


# --------------------------------------------------------------------------------------------------- UPDATE

class UpdateFixture:
    def __init__(self, monkeypatch, tmp_path, running="rel-1"):
        self.sent, self.staged, self.restarts = [], [], []
        monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path, raising=False)
        monkeypatch.setattr(st_mesh, "_RUNNING_RELEASE", [running])
        monkeypatch.setenv(st_updater.ENV_CHILD, "1")
        monkeypatch.setattr(st_mesh.st_identity, "verify_release", lambda *a, **k: True)
        monkeypatch.setattr(st_mesh, "sock_send", lambda conn, payload, cmd: self.sent.append((cmd, payload)))
        monkeypatch.setattr(st_mesh, "sock_rcv", lambda *a, **k: {"COMMAND": "RELEASE_CHUNK",
                                                                  "PAYLOAD": {"DATA": "", "EOF": True}})
        monkeypatch.setattr(st_updater, "stage", lambda *a, **k: self.staged.append(a))
        monkeypatch.setattr(st_updater, "request_restart", lambda base: self.restarts.append(base))
        self.config = {"CLIENT": {"_SERVER_PUBLIC_PEM": "pem"}}

    def update(self, rid):
        st_mesh.client_command_update(self.config, object(), {"PAYLOAD": {"RELEASE": rid, "SHA256": "x", "SIZE": 1,
                                                                          "SIGNATURE": "s"}})

    def downloaded(self):
        return [c for c, _ in self.sent if c == "GET_RELEASE_CHUNK"]


def test_an_update_to_the_release_already_running_does_nothing(monkeypatch, tmp_path):
    """Release déjà en service (UPDATE mis en file deux fois) : stage() supprimait le dossier de la version en cours
    d'exécution pour le réextraire."""
    fx = UpdateFixture(monkeypatch, tmp_path, running="rel-1")
    fx.update("rel-1")
    assert fx.staged == [] and fx.downloaded() == []


def test_a_second_update_to_the_release_already_staged_does_not_stage_it_again(monkeypatch, tmp_path):
    """Deux UPDATE de la même release d'affilée : le second retéléchargeait et réinstallait (venv compris) la version
    que le superviseur s'apprêtait à démarrer."""
    fx = UpdateFixture(monkeypatch, tmp_path, running="rel-1")
    state = st_updater.read_state(str(tmp_path))
    state["current"], state["pending"] = "rel-2", {"id": "rel-2", "since": None, "attempts": 0}
    st_updater._write_state(str(tmp_path), state)
    fx.update("rel-2")
    assert fx.staged == [] and fx.downloaded() == []
    assert fx.restarts == [str(tmp_path)]  # le basculement est redemandé (idempotent), au cas où il aurait été perdu
