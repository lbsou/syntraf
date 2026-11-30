"""Lot 11 : régressions trouvées par l'audit indépendant de la campagne de corrections.

- Windows : un fichier secret réécrit perdait ses droits restreints (os.replace donne les droits hérités du dossier) ;
  ReplaceFileW les conserve, et un fichier neuf est créé sans accès pour les utilisateurs ordinaires ;
- écritures simultanées du même fichier (nom de temporaire unique, remplacements qui se suivent) ;
- une base n'est sautée (OFFLINE) qu'après une erreur de connexion ou un délai, jamais après une réponse HTTP ;
- save_text : un remplacement qui échoue ne laisse ni version ni audit qui disent le contraire de la réponse ;
- NEWCONFIG (sonde) : configuration appliquée avant l'arrêt des flux, et la surveillance retire les flux disparus ;
- AUTH admis mais incomplet : refusé avant tout effet ; UPDATE de la release déjà en service : compte rendu envoyé.

Les tests propres à Windows sont ignorés ailleurs. Faux serveurs, faux iperf3 ; aucune connexion au lab.
"""
import io
import json
import logging
import os
import subprocess
import sys
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_config_store as store  # noqa: E402
from lib import st_db_write, st_files, st_read_toml, st_victoriametrics  # noqa: E402

windows_only = pytest.mark.skipif(os.name != "nt", reason="droits Windows (ACL)")
USERS = ("BU", "AU", "WD", "IU", "S-1-5-32-545", "S-1-5-11", "S-1-1-0")  # Utilisateurs, authentifiés, tout le monde...


# ------------------------------------------------------------------------------------------ droits Windows

def dacl(path, scratch):
    """Liste d'accès du fichier, en SDDL (indépendant de la langue)."""
    out = scratch / "acl.txt"
    subprocess.run(["icacls", str(path), "/save", str(out)], check=True, capture_output=True)
    lines = out.read_bytes().decode("utf-16").splitlines()
    return next(line for line in lines if line.startswith("D:"))


def users_in(sddl):
    return [u for u in USERS if f";;;{u})" in sddl]


@pytest.fixture
def shared_dir(tmp_path):
    """Dossier qui donne la lecture aux utilisateurs ordinaires (comme C:\\ProgramData\\...)."""
    d = tmp_path / "shared"
    d.mkdir()
    (tmp_path / "scratch").mkdir()
    subprocess.run(["icacls", str(d), "/grant", "*S-1-5-32-545:(OI)(CI)R"], check=True, capture_output=True)
    probe = d / "probe.txt"
    probe.write_text("x")
    assert users_in(dacl(probe, tmp_path / "scratch")), "le dossier de test ne donne pas la lecture aux utilisateurs"
    probe.unlink()
    return d


def restrict_like_the_installer(path):
    """install.ps1 : icacls /inheritance:r, administrateurs et SYSTEM (plus l'utilisateur du test, pour pouvoir lire)."""
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F",
                    f"{os.environ['USERNAME']}:F"], check=True, capture_output=True)


@windows_only
def test_a_new_secret_file_does_not_inherit_access_for_ordinary_users(shared_dir, tmp_path):
    target = shared_dir / "private_key.pem"
    st_files.write_private_atomic(target, b"CLE")
    assert target.read_bytes() == b"CLE"
    assert users_in(dacl(target, tmp_path / "scratch")) == []


@windows_only
@pytest.mark.parametrize("how", ["atomic", "toml", "store"])
def test_rewriting_a_restricted_file_keeps_its_rights(shared_dir, tmp_path, how):
    target = shared_dir / "config.toml"
    target.write_text('[CLIENT]\nTOKEN = "a"\n', encoding="utf-8")
    restrict_like_the_installer(target)
    before = dacl(target, tmp_path / "scratch")
    assert users_in(before) == []
    if how == "atomic":
        st_files.write_private_atomic(target, '[CLIENT]\nTOKEN = "b"\n')
    elif how == "toml":
        assert st_read_toml.write_toml({"CLIENT": {"TOKEN": "b"}}, str(target)) is True
    else:
        store.save_text(str(target), '[CLIENT]\nTOKEN = "b"\n', "t", "ACT", "b")
    assert '"b"' in target.read_text(encoding="utf-8")
    after = dacl(target, tmp_path / "scratch")
    assert users_in(after) == [], f"le fichier a hérité des droits du dossier : {after}"
    assert after == before


@windows_only
def test_a_configuration_saved_for_the_first_time_is_private(shared_dir, tmp_path):
    target = shared_dir / "config.toml"
    store.save_text(str(target), 'A = "1"\n', "t", "ACT", "first")
    assert users_in(dacl(target, tmp_path / "scratch")) == []
    history = Path(store.history_dir(str(target)))
    assert [n for n in os.listdir(history)] and all(
        users_in(dacl(history / n, tmp_path / "scratch")) == [] for n in os.listdir(history))


# --------------------------------------------------------------------------- écritures simultanées (P4)

@pytest.mark.parametrize("how", ["atomic", "toml"])
def test_simultaneous_writes_of_the_same_file_neither_fail_nor_mix(tmp_path, how):
    target = tmp_path / "config.toml"
    target.write_text('A = "0"\n', encoding="utf-8")
    errors = []

    def write(tag):
        for _ in range(60):
            try:
                if how == "atomic":
                    st_files.write_private_atomic(target, f'A = "{tag * 500}"\n')
                elif st_read_toml.write_toml({"A": tag * 500}, str(target)) is not True:
                    errors.append("write_toml a répondu False")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=write, args=(c,)) for c in "XY"]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []
    assert target.read_text(encoding="utf-8") in (f'A = "{"X" * 500}"\n', f'A = "{"Y" * 500}"\n')
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"], "temporaire laissé derrière"


# --------------------------------------------------------------------------- écriture vers les bases (P3)

POINT = {"measurement": "SYNTRAF", "tags": {"CLIENT": "A"}, "fields": {"RX_PCT_LOSS": 0.0},
         "time": "2026-11-20 12:00:01+00:00"}


class Vm(BaseHTTPRequestHandler):
    """VictoriaMetrics de test : refuse (400) tout lot contenant le client POISON, accepte les autres."""
    def _reply(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        code = 200 if self.command == "GET" else (400 if b"POISON" in body else 204)
        self.send_response(code)
        self.end_headers()

    do_GET = do_POST = _reply

    def log_message(self, *args):
        pass


@pytest.fixture
def vm_server():
    httpd = HTTPServer(("127.0.0.1", 0), Vm)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def vm_object(port):
    db = {"DB_UID": "VM", "DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "127.0.0.1", "DB_PORT": str(port),
          "DB_SERVER_USE_SSL": False}
    return st_victoriametrics.VictoriaMetricsObj({"DATABASE": [db]}, "VM")


def point(client):
    return dict(POINT, tags={"CLIENT": client})


def test_a_batch_refused_by_a_healthy_database_does_not_skip_it_for_the_other_probes(vm_server):
    vm = vm_object(vm_server.server_port)
    assert st_db_write.write_to_databases([vm], [point("POISON")], None, "P") == ["ERROR"]  # ce lot seulement
    assert vm.status == "ONLINE"
    assert st_db_write.write_to_databases([vm], [point("GOOD")], None, "Q") == ["OK"]  # aussitôt, sans attendre 20 s


@pytest.mark.parametrize("code", [400, 413, 500])  # 502/503/504 : base injoignable, voir test_regressions_lot14
def test_any_http_answer_of_the_database_is_a_failure_of_the_batch_only(monkeypatch, code):
    vm = vm_object(1)  # injoignable à la création : OFFLINE
    assert vm.status == "OFFLINE"

    def refuse(*a, **k):
        raise urllib.error.HTTPError("http://x", code, "refus", {}, io.BytesIO(b""))
    monkeypatch.setattr(vm, "_request", refuse)
    assert vm.save_metrics_to_database_with_buffer([point("A")], None, "P") == "ERROR"
    assert vm.status == "ONLINE", "une réponse HTTP prouve que la base est là"


@pytest.mark.parametrize("failure", [ConnectionRefusedError(111, "refusé"), TimeoutError("délai"),
                                     urllib.error.URLError("injoignable")])
def test_a_connection_error_or_a_timeout_still_puts_the_database_offline(monkeypatch, vm_server, failure):
    vm = vm_object(vm_server.server_port)
    assert vm.status == "ONLINE"
    monkeypatch.setattr(vm, "_request", lambda *a, **k: (_ for _ in ()).throw(failure))
    assert vm.save_metrics_to_database_with_buffer([point("A")], None, "P") == "ERROR"
    assert vm.status == "OFFLINE"


# ------------------------------------------------------------------- config : remplacement refusé (P3)

def refuse_replacing(monkeypatch, path):
    """Le remplacement de la configuration (seulement) est refusé ; les versions de l'historique s'écrivent."""
    real_replace = os.replace
    real_file = st_files.replace_file

    def guard(real):
        def replace(src, dst, *a, **k):
            if os.path.abspath(dst) == os.path.abspath(path):
                raise PermissionError(13, "Accès refusé")
            return real(src, dst, *a, **k)
        return replace
    monkeypatch.setattr(os, "replace", guard(real_replace))
    monkeypatch.setattr(store, "replace_file", guard(real_file), raising=False)


def assert_not_applied(path, previous_text):
    assert Path(path).read_text(encoding="utf-8") == previous_text
    newest = store.versions(path)[0]["version"]
    assert store.read_version(path, newest) == previous_text, "la dernière version n'est pas la configuration en place"
    last = store.audit_entries(path)[0]
    assert last["version"] is None and "NON APPLIQU" in last["summary"].upper()
    assert not [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")]


def test_a_refused_replacement_leaves_no_version_and_no_audit_claiming_the_save(tmp_path, monkeypatch):
    path = str(tmp_path / "config.toml")
    Path(path).write_text('[GLOBAL]\nA = "1"\n', encoding="utf-8")
    store.save_text(path, '[GLOBAL]\nA = "2"\n', "t", "ACT", "first")
    refuse_replacing(monkeypatch, path)
    with pytest.raises(OSError):
        store.save_text(path, '[GLOBAL]\nA = "3"\n', "t", "ACT", "second")
    assert_not_applied(path, '[GLOBAL]\nA = "2"\n')


@windows_only
def test_a_reader_keeping_the_file_open_makes_the_save_fail_cleanly(tmp_path):
    path = str(tmp_path / "config.toml")
    Path(path).write_text('[GLOBAL]\nA = "1"\n', encoding="utf-8")
    store.save_text(path, '[GLOBAL]\nA = "2"\n', "t", "ACT", "first")
    with open(path, encoding="utf-8"):  # Python n'autorise pas la suppression d'un fichier ouvert (WinError 32)
        with pytest.raises(OSError):
            store.save_text(path, '[GLOBAL]\nA = "3"\n', "t", "ACT", "second")
    assert_not_applied(path, '[GLOBAL]\nA = "2"\n')


# ------------------------------------------------------------------------- NEWCONFIG et surveillance (P3)

def import_mesh():
    try:
        import lib.st_process_and_thread as pt  # noqa: F401 - charge st_mesh dans l'ordre du serveur
        from lib import st_mesh
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return pt, st_mesh


class FakeProc:
    """Faux iperf3 : vivant jusqu'à kill()."""
    _pid = [50000]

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


CONNECTOR = {"UID_CLIENT": "C", "UID_SERVER": "S", "MESH_GROUP": "G", "DSCP": "0", "PORT": "15001", "INTERVAL": "1",
             "DESTINATION_ADDRESS": "10.0.0.9", "BANDWIDTH": "100k", "PACKET_SIZE": "172", "PACKET_PACING": 1000,
             "BIDIR": False}


def test_the_watchdog_stops_a_flow_that_is_no_longer_in_the_configuration(monkeypatch):
    """Un passage de la surveillance entre l'arrêt du flux et la mise à jour de la configuration le relançait avec
    l'ancienne configuration : iperf3 orphelin pour un flux retiré."""
    pt, _ = import_mesh()
    from lib import st_iperf
    procs = []

    def fake_client(config, key, value, threads):
        obj = pt.get_obj_process_n_thread(threads, "CONNECTOR", key)
        proc = FakeProc()
        procs.append(proc)
        obj.adopt(proc)

    monkeypatch.setattr(st_iperf, "iperf3_client", fake_client)
    monkeypatch.setattr(pt, "thread_read_log", lambda *a, **k: None)
    monkeypatch.setattr(pt, "_end_of_session", lambda *a, **k: None)
    config = {"CONNECTORS": {"K": dict(CONNECTOR)}, "GLOBAL": {"IPERF3_CONNECT_TIMEOUT": "5"}}
    threads = []
    pt.manage_connectors_process(config, threads, {}, [])  # la surveillance lance K
    first = pt.get_obj_process_n_thread(threads, "CONNECTOR", "K")
    first.close()  # le fil CLIENT arrête K (NEWCONFIG qui le retire)...
    pt.terminate_connector_and_childs(threads, "K", first, config)
    pt.manage_connectors_process(config, threads, {}, [])  # ... la surveillance passe avant la mise à jour...
    config.update({"CONNECTORS": {}})  # ... de la configuration
    pt.manage_connectors_process(config, threads, {}, [])
    assert pt.get_obj_process_n_thread(threads, "CONNECTOR", "K") is None
    assert all(p.poll() is not None for p in procs), "iperf3 orphelin pour un flux retiré"


def test_newconfig_applies_the_new_configuration_before_stopping_the_flows(monkeypatch, tmp_path):
    pt, st_mesh = import_mesh()
    from lib.st_obj_process_n_thread import st_obj_process_n_thread
    config = {"CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_PASSWORD": "p", "IPERF3_HASH": "h"},
              "GLOBAL": {"IPERF3_AUTH": False, "IPERF3_TIME_SKEW_THRESHOLD": "5", "WATCHDOG_CHECK_RATE": 5,
                         "IPERF3_RSA_KEY_DIRECTORY": str(tmp_path)},
              "LISTENERS": {}, "CONNECTORS": {"K": dict(CONNECTOR)}}
    threads = [st_obj_process_n_thread(subproc=FakeProc(), name="K", syntraf_instance_type="CONNECTOR",
                                       starttime=pt.datetime.now(), opposite_side="S", group="G", port="15001",
                                       bidir_src_port=0, bidir_local_addr="")]
    seen = []

    def terminate(tnp, key, thr, cfg):
        seen.append((key, key in cfg["CONNECTORS"]))
        pt._discard(tnp, thr)

    monkeypatch.setattr(pt, "terminate_connector_and_childs", terminate)
    received = {"COMMAND": "NEWCONFIG", "PAYLOAD": {
        "LISTENERS": {}, "CONNECTORS": {},
        "CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_PASSWORD": "p", "IPERF3_PASSWORD_HASH": "h",
                   "RSA_KEY_LISTENERS": "PRIV", "RSA_KEY_CONNECTORS": "PUB"},
        "GLOBAL": {"IPERF3_TIME_SKEW_THRESHOLD": "5"}}}
    st_mesh.client_apply_configuration(config, received, threads, str(tmp_path / "absent.toml"), None)
    assert seen == [("K", False)], "le flux est arrêté alors que la configuration contient encore l'ancien"
    assert threads == [] and config["CONNECTORS"] == {}


# --------------------------------------------------------------------------------------- AUTH incomplet (P4)

class Sock:
    def getpeername(self):
        return ("10.0.0.5", 1234)

    def sendall(self, data):
        self.sent = getattr(self, "sent", []) + [data]


class Client:
    status = "UNKNOWN"


@pytest.mark.parametrize("decision", [("NEWTOKEN", None), (None, "NEWNAME")])
def test_an_admitted_but_incomplete_auth_has_no_effect_before_being_refused(monkeypatch, caplog, decision):
    _, st_mesh = import_mesh()
    from lib import st_enrollment, st_lifecycle
    token, rename = decision
    monkeypatch.setattr(st_enrollment, "authorize", lambda *a, **k: st_enrollment.Decision(True, "", token, rename))
    monkeypatch.setattr(st_mesh, "server_check_key_proof", lambda c, p, d: d)
    recorded = []
    monkeypatch.setattr(st_lifecycle, "record", lambda *a, **k: recorded.append(a))
    commands = {}
    config = {"SERVER": {}, "GLOBAL": {}, "SERVER_CLIENT": []}
    message = {"COMMAND": "AUTH", "PAYLOAD": {"CLIENT_UID": "P1", "TOKEN": "x"}}  # sans PUBLIC_KEY, TIMESTAMP, VERSION
    with caplog.at_level(logging.DEBUG):
        accepted = st_mesh.server_auth(message, Client(), config, "10.0.0.5", commands, Sock(), {}, None, [])
    assert accepted is False
    assert commands == {}, "SET_TOKEN / SET_UID mis en file pour une authentification refusée"
    assert recorded == []
    assert "AUTHENTICATION SUCCESSFUL" not in caplog.text


# ------------------------------------------------------------------------------- UPDATE déjà en service (P4)

@pytest.fixture
def probe_update(monkeypatch, tmp_path):
    _, st_mesh = import_mesh()
    from lib import st_updater
    sent, restarts = [], []
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path, raising=False)
    monkeypatch.setattr(st_mesh, "_RUNNING_RELEASE", ["rel-1"])
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.setattr(st_mesh.st_identity, "verify_release", lambda *a, **k: True)
    monkeypatch.setattr(st_mesh, "sock_send", lambda conn, payload, cmd: sent.append((cmd, payload)))
    monkeypatch.setattr(st_updater, "request_restart", lambda base: restarts.append(base))

    def update(rid):
        st_mesh.client_command_update({"CLIENT": {"_SERVER_PUBLIC_PEM": "pem"}}, object(),
                                      {"PAYLOAD": {"RELEASE": rid, "SHA256": "x", "SIZE": 1, "SIGNATURE": "s"}})
    return update, sent, restarts, tmp_path, st_updater


def test_an_update_to_the_release_already_running_is_reported_as_up_to_date(probe_update):
    update, sent, _, _, _ = probe_update
    update("rel-1")
    assert [(c, p["RELEASE"], p["STATE"]) for c, p in sent] == [("UPDATE_STATUS", "rel-1", "UP_TO_DATE")]


def test_an_update_to_the_release_already_installed_is_reported_and_the_switch_is_asked_again(probe_update):
    update, sent, restarts, tmp_path, st_updater = probe_update
    state = st_updater.read_state(str(tmp_path))
    state["current"], state["pending"] = "rel-2", {"id": "rel-2", "since": None, "attempts": 0}
    st_updater._write_state(str(tmp_path), state)
    update("rel-2")
    assert [(c, p["RELEASE"], p["STATE"]) for c, p in sent] == [("UPDATE_STATUS", "rel-2", "STAGED")]
    assert restarts == [str(tmp_path)]


def test_the_updates_page_shows_a_probe_that_reported_being_up_to_date(monkeypatch):
    pytest.importorskip("gevent")
    from lib import st_mesh_group_ops as ops
    monkeypatch.setattr(ops, "builtin_release", lambda: {"id": "rel-9", "version": "9", "sha256": "x", "size": 1,
                                                          "has_wheelhouse": False})
    monkeypatch.setattr(ops, "read_disk", lambda state: {"SERVER_CLIENT": [{"UID": "P1"}]})
    client = type("C", (), {"status": "CONNECTED", "release_id": None, "update_failed": None,
                            "update_status": {"RELEASE": "rel-9", "STATE": "UP_TO_DATE", "AT": "t"}})()
    rows = ops.updates_overview({"dict_of_clients": {"P1": client}})["clients"]
    assert rows[0]["stage"] == "UP_TO_DATE"
