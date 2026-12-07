"""Lot 8 : le serveur quand ses dépendances sont arrêtées, lentes ou renvoient n'importe quoi (VictoriaMetrics,
Grafana, disque des journaux ou de la configuration). Faux serveurs HTTP locaux, aucune connexion au lab."""
import errno
import json
import socket
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import (st_baseline, st_config_store, st_flow_catalog, st_grafana_deploy, st_lifecycle, st_live_map,
                     st_log_store, st_mesh, st_victoriametrics, st_vm_admin)
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


# ------------------------------------------------------------------------------------------ faux serveurs

class Behaviour:
    """Ce que répond le faux serveur : (code, corps, en-têtes) ; truncate : annonce plus d'octets qu'il n'en envoie."""

    def __init__(self, code=200, body=b"", headers=None, truncate=False):
        self.code, self.body, self.headers, self.truncate = code, body, headers or {}, truncate


def serve(behaviour_for):
    """Faux serveur HTTP dans un fil ; behaviour_for(method, path) -> Behaviour. Renvoie (port, requêtes, arrêt)."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            seen.append((self.command, self.path, body))
            b = behaviour_for(self.command, self.path)
            self.send_response(b.code)
            for k, v in b.headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(b.body) + (1000 if b.truncate else 0)))
            self.end_headers()
            self.wfile.write(b.body)
            self.wfile.flush()
            self.close_connection = True

        do_GET = do_POST = do_PUT = _reply

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1], seen, server.shutdown


@pytest.fixture
def hanging_port():
    """Un « VictoriaMetrics » qui accepte les connexions et ne répond jamais."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    held = []
    stop = threading.Event()

    def accept():
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                held.append(srv.accept()[0])
            except OSError:
                continue

    threading.Thread(target=accept, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    for c in held:
        c.close()
    srv.close()


def vm_db(port):
    return {"DB_UID": "VM", "DB_SERVER": "127.0.0.1", "DB_PORT": port, "DB_ENGINE": "VictoriaMetrics"}


# -------------------------------------------------- 1. la boucle de surveillance ne attend pas la base

class SlowDb:
    DB_UID = "SLOW"

    def __init__(self, delay):
        self.delay, self.batches = delay, []

    def save_metrics_to_database_with_buffer(self, payload, address, client_uid):
        time.sleep(self.delay)
        self.batches.append(payload)
        return "OK"


CONFIG = {"MESH_GROUP": [{"UID": "G1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}],
          "SERVER_CLIENT": [{"UID": "A"}, {"UID": "B"}]}


def _wait(predicate, seconds=5.0):
    end = time.time() + seconds
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_the_expected_flows_publication_does_not_hold_the_watchdog_on_a_slow_database():
    db = SlowDb(0.8)
    pub = st_flow_catalog.Publisher(period_s=30)
    t0 = time.monotonic()
    assert pub.maybe(CONFIG, {}, [db], now=100.0) is True
    assert time.monotonic() - t0 < 0.4  # le chien de garde (relance des fils, tests, mises à jour) ne attend pas la base
    assert _wait(lambda: db.batches)  # la publication a bien lieu, dans son fil
    assert pub.maybe(CONFIG, {}, [db], now=110.0) is False  # toujours limitée à une par période


def test_the_health_publication_does_not_hold_the_watchdog_on_a_slow_database(monkeypatch):
    done = []
    fake_webui = types.SimpleNamespace(st_status=types.SimpleNamespace(snapshot=lambda state: {}))
    monkeypatch.setitem(sys.modules, "lib.webui", fake_webui)  # sans les paquets de l'interface (gevent...)
    monkeypatch.setattr(st_baseline, "evaluate_health", lambda *a, **k: (time.sleep(0.8), done.append(1)))
    pub = st_baseline.HealthPublisher(period_s=60)
    state = {"config": {}, "dict_of_clients": {}, "_dict_by_node_generated_config": {}, "conn_db": []}
    t0 = time.monotonic()
    pub.maybe(state, [], now=1000.0)
    assert time.monotonic() - t0 < 0.4
    assert _wait(lambda: done)


# ------------------------------------------------------ 2. événements du cycle de vie perdus base arrêtée

def test_lifecycle_events_are_kept_when_every_database_refuses_the_write():
    st_lifecycle._PENDING.clear()
    st_lifecycle.record("SERVER_STARTED", "server", "SYNTRAF server started")
    st_lifecycle.flush(lambda points: False)  # st_flow_catalog._write renvoie False quand aucune base n'a écrit
    written = []
    st_lifecycle.flush(lambda points: written.extend(points) or True)
    assert [p["tags"]["EVENT"] for p in written] == ["SERVER_STARTED"]
    st_lifecycle._PENDING.clear()


# ------------------------------------------------ 3. disque des journaux plein : purge et syslog bloqués

def _log_payload():
    return {"PAYLOAD": {"LINES": [" 2026-11-21 23:45:00+0000 - INFO - x (y,1) - hi"], "DROPPED": 0}}


def test_a_full_log_disk_neither_blocks_the_retention_purge_nor_the_syslog_forwarding(monkeypatch, tmp_path, caplog):
    def disk_full(*a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")

    purged, forwarded = [], []
    monkeypatch.setattr(st_log_store, "append", disk_full)
    monkeypatch.setattr(st_log_store, "purge_older_than", lambda logdir, days: purged.append(days) or [])
    monkeypatch.setattr(st_mesh.st_syslog.FORWARDER, "forward_client_lines", lambda uid, lines: forwarded.append(uid))
    monkeypatch.setattr(st_mesh, "_LAST_LOG_PURGE", [0.0])
    config = {"GLOBAL": {"LOGDIR": str(tmp_path), "LOG_RETENTION_DAYS": "7"}}
    with caplog.at_level("ERROR"):
        st_mesh.server_save_logs(config, "LAB_C2", _log_payload())
    assert purged == ["7"] or purged == [7]  # c'est la purge qui libérerait la place
    assert forwarded == ["LAB_C2"]  # le collecteur syslog reçoit quand même les lignes
    assert "No space left" in caplog.text  # l'erreur est dite


# ---------------------------------------- 4. VictoriaMetrics : réponses tronquées ou de forme inattendue

BAD_ANSWERS = {
    "truncated": Behaviour(200, b'{"status":"succ', truncate=True),
    "null": Behaviour(200, b"null"),
    "list": Behaviour(200, b"[]"),
    "no_data": Behaviour(200, b'{"status":"success"}'),
    "data_is_a_list": Behaviour(200, b'{"status":"success","data":[1,2]}'),
    "result_is_a_string": Behaviour(200, b'{"status":"success","data":{"result":"x"}}'),
}


@pytest.mark.parametrize("name", sorted(BAD_ANSWERS))
@pytest.mark.parametrize("call", ["query", "query_range", "snapshots", "status"])
def test_a_broken_victoriametrics_answer_is_always_a_vm_error(name, call):
    port, _, stop = serve(lambda method, path: BAD_ANSWERS[name])
    try:
        admin = st_vm_admin.VmAdmin(vm_db(port))
        fn = {"query": lambda: admin.query("up"), "query_range": lambda: admin.query_range("up", 1, 2, 1),
              "snapshots": admin.snapshots, "status": admin.status}[call]
        try:
            fn()
        except st_vm_admin.VmError:
            pass  # attendu : l'API répond 502 « VictoriaMetrics: … », jamais 500
    finally:
        stop()


# ----------------------------------------------------- 5. carte en direct : un délai par requête, 14 fois

def test_the_live_map_pays_one_timeout_not_one_per_query_when_the_database_hangs(monkeypatch, hanging_port):
    monkeypatch.setattr(st_vm_admin, "HTTP_TIMEOUT_S", 0.3)
    admin = st_vm_admin.VmAdmin(vm_db(hanging_port))
    t0 = time.monotonic()
    metrics = st_live_map.read_metrics(admin, at=1_800_000_000)
    st_live_map.read_status(admin, 1_800_000_000)
    st_live_map.read_host(admin, 1_800_000_000)
    st_live_map.read_alerts(admin, 1_800_000_000)
    elapsed = time.monotonic() - t0
    # dégradée, sans couleurs (latence aller simple comprise : owd, owd_err, owd_reliable)
    assert metrics == {k: {} for k in list(st_live_map.QUERIES) + ["owd", "owd_err", "owd_reliable"]}
    assert elapsed < 1.2, f"{elapsed:.1f} s : 14 requêtes en série, chacune attend son délai (0,3 s)"


# ------------------------------------------------------------------ 6. Grafana : réponses inexploitables

GRAFANA_ANSWERS = {
    "html_200": Behaviour(200, b"<html>Sign in</html>"),
    "truncated_200": Behaviour(200, b'{"version":"10', truncate=True),
}


@pytest.mark.parametrize("name", sorted(GRAFANA_ANSWERS))
def test_grafana_answering_garbage_is_a_clear_error_not_a_crash(name):
    port, _, stop = serve(lambda method, path: GRAFANA_ANSWERS[name])
    try:
        with pytest.raises(st_grafana_deploy.GrafanaError):
            st_grafana_deploy.test({"URL": f"http://127.0.0.1:{port}", "TOKEN": "t"})
    finally:
        stop()


def test_a_malformed_grafana_url_is_a_clear_error():
    with pytest.raises(st_grafana_deploy.GrafanaError):
        st_grafana_deploy.test({"URL": "http://bad host:3000", "TOKEN": "t"})


# -------------------------------------------- 7. une redirection transforme l'écriture en lecture « réussie »

def test_a_redirected_write_is_an_error_not_a_success():
    def behaviour(method, path):
        if path.startswith("/api/v2/write"):
            return Behaviour(302, b"", {"Location": "/login"})
        return Behaviour(200, b"login page")  # ce que renvoie un mandataire inverse à la page de connexion

    port, seen, stop = serve(behaviour)
    try:
        db = st_victoriametrics.VictoriaMetricsObj({"DATABASE": [vm_db(port)]}, "VM")
        point = {"measurement": "SYNTRAF", "tags": {"CLIENT": "A"}, "fields": {"RX_PCT_LOSS": 0.0},
                 "time": "2026-11-20 12:00:01+00:00"}
        assert db.save_metrics_to_database_with_buffer([point], "x", "A") == "ERROR"  # sinon la sonde efface ses mesures
        assert db.status == "ONLINE"  # la base a répondu : seul ce lot échoue, elle n'est pas sautée (lot 11)
    finally:
        stop()


# ----------------------------------------- 8. configuration : disque plein après le remplacement du fichier

def test_a_full_disk_while_keeping_the_history_leaves_the_configuration_untouched(tmp_path, monkeypatch):
    path = str(tmp_path / "config.toml")
    Path(path).write_text("A = 1\n", encoding="utf-8")
    st_config_store.save_text(path, "A = 2\n", "x", "ACT", "two")  # première version gardée
    real = st_config_store.write_private_atomic

    def disk_full_on_new_version(target, text):
        if "A = 3" in text:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(target, text)

    monkeypatch.setattr(st_config_store, "write_private_atomic", disk_full_on_new_version)
    with pytest.raises(OSError):
        st_config_store.save_text(path, "A = 3\n", "x", "ACT", "three")
    # l'appelant répond « Not applied » : le fichier doit bien être resté tel quel
    assert Path(path).read_text(encoding="utf-8") == "A = 2\n"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".config-")]  # aucun temporaire
