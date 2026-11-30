"""Lot 9 : blocages et délais.

- S008 : l'enregistrement d'une configuration n'attend plus une base muette (le repère de changement est écrit dans
  un fil à part) ;
- S009 : l'écriture des mesures vers plusieurs bases ne dépasse plus le délai du canal de contrôle (écritures en
  parallèle, échéance globale par message) et une base OFFLINE n'est pas réinterrogée à chaque écriture ;
- S004 : NEWCONFIG (fil CLIENT) contre le lancement d'un iperf3 par la surveillance : plus d'iperf3 orphelin ni de
  double retrait de la liste.

Faux serveurs, fausses bases et faux iperf3 ; aucune connexion au lab.
"""
import io
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_config_store as store
    from lib import st_flow_catalog, st_iperf, st_mesh, st_mesh_group_ops as ops
    from lib import st_process_and_thread as pt
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
    from lib.st_obj_process_n_thread import st_obj_process_n_thread
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


class SlowDb:
    """Base dont chaque écriture dure `delay` s ; `answer` : ce qu'elle répond ; `status` : ONLINE / OFFLINE."""

    def __init__(self, uid, delay=0.0, answer="OK", status="ONLINE"):
        self.DB_UID, self.delay, self.answer, self.status = uid, delay, answer, status
        self.calls, self.batches = 0, []

    def save_metrics_to_database_with_buffer(self, payload, address, client_uid):
        self.calls += 1
        time.sleep(self.delay)
        if self.answer == "OK":
            self.batches.append(payload)
            self.status = "ONLINE"
        else:
            self.status = "OFFLINE"
        return self.answer

    def get_Database_UID(self):
        return self.DB_UID


# ------------------------------------------------------------------------ S008 : configuration et base muette

def _config_state(tmp_path, conn_db):
    disk = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": "15000-15100"}, "GLOBAL": {},
            "MESH_GROUP": [{"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}],
            "SERVER_CLIENT": [{"UID": u, "IP_ADDRESS": ip, "MESH_GROUP_UID_LIST": ["GROUP1"]}
                              for u, ip in (("NODE_A", "10.0.0.1"), ("NODE_B", "10.0.0.2"))]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(disk))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    return {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
            "_dict_by_group_of_generated_tuple_for_map": tuples, "dict_of_clients": {},
            "dict_of_commands_for_network_clients": {}, "conn_db": conn_db}


@pytest.fixture
def audit_to_databases():
    """Comme lib/webui/__init__.py : chaque entrée du journal d'audit est écrite dans les bases."""
    def wire(conn_db):
        store.set_listener("databases", st_flow_catalog.audit_listener(conn_db))
    yield wire
    store.set_listener("databases", None)


def markers(db):
    return [p for b in db.batches for p in b if p["measurement"] == "SYNTRAF_CONFIG"]


def test_a_client_edit_does_not_wait_for_a_silent_database(tmp_path, audit_to_databases):
    silent = SlowDb("VM", delay=1.5)  # VictoriaMetrics suspendu : accepte la connexion, ne répond pas
    conn_db = [silent]
    state = _config_state(tmp_path, conn_db)
    audit_to_databases(conn_db)
    form = {"IP_ADDRESS": "10.0.0.1", "MESH_GROUP_UID_LIST": ["GROUP1"], "DESCRIPTION": "Québec"}
    t0 = time.monotonic()
    result = ops.update_client(state, "NODE_A", form, actor="admin")
    elapsed = time.monotonic() - t0
    assert result["message"] == "Client 'NODE_A' updated"
    assert elapsed < 0.7, f"{elapsed:.1f} s : la réponse attend l'écriture du repère dans la base"
    assert st_flow_catalog.EVENTS.wait_idle(10)  # le repère est tout de même écrit, dans son fil
    assert markers(silent)


def test_config_change_markers_keep_their_order_and_reach_a_healthy_database(tmp_path, audit_to_databases):
    healthy = SlowDb("VM")
    conn_db = [healthy]
    state = _config_state(tmp_path, conn_db)
    audit_to_databases(conn_db)
    for text in ("un", "deux", "trois"):
        ops.update_client(state, "NODE_A", {"IP_ADDRESS": "10.0.0.1", "MESH_GROUP_UID_LIST": ["GROUP1"],
                                            "DESCRIPTION": text}, actor="admin")
    assert st_flow_catalog.EVENTS.wait_idle(10)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(markers(healthy)) < 3:
        time.sleep(0.02)
    assert [p["tags"]["SUMMARY"] for p in markers(healthy)] == ["Client 'NODE_A' updated"] * 3
    times = [p["time"] for p in markers(healthy)]
    assert times == sorted(times)  # écrits dans l'ordre des événements


# ------------------------------------------------------------------------------ S009 : écritures vers les bases

POINT = {"measurement": "SYNTRAF", "tags": {"CLIENT": "A", "SERVER": "A"}, "fields": {"RX_PCT_LOSS": 0.0},
         "time": "2026-11-20 12:00:01+00:00"}


class FakeSocket:
    pass


class FakeObj:
    client_uid = "A"


@pytest.fixture
def acks(monkeypatch):
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda sckt, payload, command: sent.append((command, payload)))
    return sent


def save(conn_db):
    """server_save_metric pour un message de la sonde ; renvoie la durée."""
    t0 = time.monotonic()
    st_mesh.server_save_metric(FakeObj(), conn_db, {"PAYLOAD": [dict(POINT)]}, "10.0.0.9", FakeSocket())
    return time.monotonic() - t0


def test_two_slow_databases_do_not_add_up_beyond_the_control_channel_timeout(acks, monkeypatch):
    # En vrai : 2 bases × 10 s = 20 s > CONTROL_CHANNEL_TIMEOUT (15 s) : la sonde coupe la session et renvoie tout.
    from lib import st_db_write
    monkeypatch.setattr(st_db_write, "WRITE_BUDGET_S", 1.0, raising=False)
    a, b = SlowDb("A", 0.6), SlowDb("B", 0.6)
    elapsed = save([a, b])
    assert elapsed < 1.0, f"{elapsed:.1f} s : les écritures vers les bases s'additionnent (0,6 s chacune)"
    assert acks == [("ACK", "OK")]
    assert a.batches and b.batches


def test_a_database_that_never_answers_cannot_hold_the_message_beyond_the_deadline(acks, monkeypatch):
    from lib import st_db_write
    monkeypatch.setattr(st_db_write, "WRITE_BUDGET_S", 0.5, raising=False)
    stuck, healthy = SlowDb("STUCK", 3.0), SlowDb("OK")
    elapsed = save([stuck, healthy])
    assert elapsed < 1.5, f"{elapsed:.1f} s : le message attend la base muette jusqu'au bout"
    assert healthy.batches
    assert acks == [("ACK", "OK")]  # la base saine a écrit : la sonde peut vider sa file (comportement inchangé)


def test_nothing_is_acknowledged_when_no_database_confirmed_the_write(acks, monkeypatch):
    from lib import st_db_write
    monkeypatch.setattr(st_db_write, "WRITE_BUDGET_S", 0.5, raising=False)
    save([SlowDb("STUCK", 3.0), SlowDb("DOWN", 0.0, answer="ERROR")])
    assert acks == [("ACK", "NOK")]  # la sonde garde ses mesures


def test_an_offline_database_is_not_queried_again_at_every_write(acks, monkeypatch):
    from lib import st_db_write
    clock = [1000.0]
    monkeypatch.setattr(st_db_write, "_now", lambda: clock[0], raising=False)
    down, healthy = SlowDb("DOWN", 0.0, answer="ERROR", status="OFFLINE"), SlowDb("OK")
    for _ in range(5):
        save([down, healthy])
        clock[0] += 1
    assert down.calls == 1, f"{down.calls} interrogations en 5 écritures : une base OFFLINE est réinterrogée à chaque fois"
    assert len(healthy.batches) == 5
    assert all(a == ("ACK", "OK") for a in acks)
    # Au bout du délai, un essai est refait ; la base revenue repart.
    clock[0] += st_db_write.OFFLINE_RETRY_S
    down.answer = "OK"
    save([down, healthy])
    assert down.calls == 2 and down.status == "ONLINE"
    save([down, healthy])
    assert down.calls == 3  # ONLINE : écrite à chaque message


def test_a_single_offline_database_still_gets_its_retry_and_the_probe_keeps_its_metrics(acks, monkeypatch):
    from lib import st_db_write
    clock = [1000.0]
    monkeypatch.setattr(st_db_write, "_now", lambda: clock[0], raising=False)
    down = SlowDb("DOWN", 0.0, answer="ERROR", status="OFFLINE")
    save([down])
    save([down])
    assert down.calls == 1
    assert acks == [("ACK", "NOK"), ("ACK", "NOK")]  # jamais de « OK » sans écriture réelle
    clock[0] += st_db_write.OFFLINE_RETRY_S
    down.answer = "OK"
    save([down])
    assert acks[-1] == ("ACK", "OK") and down.batches


# -------------------------------------------------------------------- S004 : NEWCONFIG contre le lancement d'iperf3

class FakeProc:
    """Faux iperf3 : vivant jusqu'à kill()."""
    _pid = [40000]

    def __init__(self):
        FakeProc._pid[0] += 1
        self.pid, self.returncode = FakeProc._pid[0], None
        self.stdout, self.stderr = io.StringIO(""), io.StringIO("")

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, timeout=None):
        return "", ""


def connector_config(bidir=False):
    return {"GLOBAL": {"IPERF3_BINARY_PATH": "fake-iperf3", "IPERF3_AUTH": False, "IPERF3_CONNECT_TIMEOUT": "5"},
            "CLIENT": {"IPERF3_PASSWORD": "pw", "IPERF3_USERNAME": "u"}, "LISTENERS": {},
            "CONNECTORS": {"K1": {"UID_CLIENT": "C", "UID_SERVER": "S", "MESH_GROUP": "G", "DSCP": "0", "PORT": 15999,
                                  "INTERVAL": "1", "DESTINATION_ADDRESS": "127.0.0.1", "BANDWIDTH": "100k",
                                  "PACKET_SIZE": "172", "PACKET_PACING": 1000, "BIDIR": bidir}}}


@pytest.fixture
def fake_iperf(monkeypatch):
    """Popen et résolution de nom truqués : la résolution (juste avant le lancement) est le point où le test place
    l'arrivée de NEWCONFIG."""
    st_iperf._FEATURES["fake-iperf3"] = {"json-stream", "cntl-ka"}
    procs = []
    gate = {"reached": threading.Event(), "go": threading.Event()}

    def popen(args, **kwargs):
        p = FakeProc()
        procs.append(p)
        return p

    def resolve(name):
        gate["reached"].set()
        assert gate["go"].wait(10)
        return "127.0.0.1"

    monkeypatch.setattr(st_iperf.subprocess, "Popen", popen)
    monkeypatch.setattr(st_iperf.socket, "gethostbyname", resolve)
    monkeypatch.setattr(pt, "thread_read_log", lambda *a, **k: None)  # le lecteur du journal n'est pas l'objet du test
    monkeypatch.setattr(st_iperf, "thread_read_log", lambda *a, **k: None)
    yield gate, procs
    gate["go"].set()


def newconfig(config, tnp, stop):
    """Ce que fait le fil CLIENT à la réception de NEWCONFIG (lib/st_mesh.py) pour les connecteurs à arrêter."""
    for thr in list(tnp):
        if thr.syntraf_instance_type == "CONNECTOR" and thr.name in stop:
            thr.close()  # tue d'abord
            pt.terminate_connector_and_childs(tnp, thr.name, thr, config)


def test_newconfig_between_registration_and_popen_leaves_no_orphan_iperf3(fake_iperf):
    gate, procs = fake_iperf
    config, tnp = connector_config(), []
    watchdog = threading.Thread(target=pt.start_iperf3_client, args=(config, "K1", config["CONNECTORS"]["K1"], tnp, {}))
    watchdog.start()
    assert gate["reached"].wait(10)  # l'objet est déjà dans la liste, iperf3 pas encore lancé
    assert [t.name for t in tnp] == ["K1"]
    newconfig(config, tnp, {"K1"})  # NEWCONFIG retire le connecteur
    assert tnp == []
    gate["go"].set()
    watchdog.join(10)
    assert not watchdog.is_alive()
    alive = [p for p in procs if p.poll() is None]
    assert not alive, "iperf3 orphelin : lancé pour un connecteur déjà retiré, il doublerait celui du tour suivant"
    assert tnp == []  # et rien n'a été ré-enregistré


def test_a_normal_start_is_untouched(fake_iperf):
    gate, procs = fake_iperf
    gate["go"].set()
    config, tnp = connector_config(), []
    pt.start_iperf3_client(config, "K1", config["CONNECTORS"]["K1"], tnp, {})
    assert len(procs) == 1 and procs[0].poll() is None
    assert [t.name for t in tnp] == ["K1"] and tnp[0].subproc is procs[0]
    newconfig(config, tnp, {"K1"})
    assert tnp == [] and procs[0].poll() is not None


def test_two_concurrent_terminations_of_the_same_connector_do_not_raise(monkeypatch):
    tnp = []
    config = connector_config()
    obj = st_obj_process_n_thread(subproc=FakeProc(), name="K1", syntraf_instance_type="CONNECTOR",
                                  starttime=pt.datetime.now(), opposite_side="S", group="G", port=15999,
                                  bidir_src_port=0, bidir_local_addr="")
    tnp.append(obj)
    inside, release = threading.Barrier(2), threading.Event()
    real = pt.iperf3_print_last_breath

    def slow_breath(*a, **k):
        inside.wait(10)  # les deux fils sont ici : tous deux ont vu l'objet dans la liste
        return real(*a, **k)

    monkeypatch.setattr(pt, "iperf3_print_last_breath", slow_breath)
    errors = []

    def terminate():
        try:
            pt.terminate_connector_and_childs(tnp, "K1", obj, config)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=terminate) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert errors == [], f"double retrait : {errors}"
    assert tnp == []


def test_two_probes_writing_at_the_same_time_both_reach_every_healthy_database():
    """Revue du lot 9 : l'état « écriture précédente en cours » est partagé par toutes les sessions ; une écriture
    simplement en cours (pas bloquée) faisait sauter la base à la sonde suivante, dont les mesures étaient acquittées
    grâce à l'autre base sans jamais atteindre celle-ci. Seule une écriture bloquée au-delà de l'échéance la fait sauter."""
    import threading
    import time
    from lib import st_db_write

    class Db:
        status = "ONLINE"

        def __init__(self, uid):
            self.uid, self.received = uid, []

        def get_Database_UID(self):
            return self.uid

        def save_metrics_to_database_with_buffer(self, payload, address, client_uid):
            time.sleep(0.3)  # écriture normale, un peu lente
            self.received.append(client_uid)
            return "OK"

    dbs = [Db("VM1"), Db("VM2")]
    out = {}

    def probe(uid):
        out[uid] = st_db_write.write_to_databases(dbs, [{"x": 1}], None, uid)
    a = threading.Thread(target=probe, args=("A",))
    a.start()
    time.sleep(0.05)  # B écrit pendant que l'écriture de A est en cours
    probe("B")
    a.join()
    assert out == {"A": ["OK", "OK"], "B": ["OK", "OK"]}
    assert sorted(dbs[0].received) == ["A", "B"] and sorted(dbs[1].received) == ["A", "B"]
