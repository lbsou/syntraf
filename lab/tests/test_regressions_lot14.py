"""Lot 14 : défauts trouvés par l'audit indépendant des lots 11 et 12.

- VictoriaMetrics : une base qui répond toujours en erreur (502/503/504, ou refus répétés) n'est jamais OFFLINE : /healthz
  disait « ok » alors que rien n'était écrit ; avec un mandataire (502) l'état basculait à chaque appel ;
- fichiers secrets (Windows) : un fichier créé avec les droits hérités du dossier les gardait après réécriture
  (ReplaceFileW conserve les droits) ; lien symbolique (écriture perdue) ; ReplaceFileW 1176/1177 (fichier disparu) ;
- mise à jour : un échec de la demande de bascule envoyait quand même STAGED ; un « à jour » périmé l'emportait sur les
  faits et `force` ne passait pas outre SWITCHING ;
- NEWCONFIG (sonde) : la surveillance lançait le nouveau flux entre la mise à jour de la configuration et l'arrêt de
  l'ancien (écritures disque de save_credentials entre les deux).

Les tests propres à Windows sont ignorés ailleurs. Faux serveurs, faux iperf3 ; aucune connexion au lab.
"""
import ctypes
import io
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_config_store as store  # noqa: E402
from lib import st_db_write, st_files, st_victoriametrics  # noqa: E402

windows_only = pytest.mark.skipif(os.name != "nt", reason="droits Windows (ACL)")
USERS = ("BU", "AU", "WD", "IU", "S-1-5-32-545", "S-1-5-11", "S-1-1-0")  # Utilisateurs, authentifiés, tout le monde...
POINT = {"measurement": "SYNTRAF", "tags": {"CLIENT": "C"}, "fields": {"RX_PCT_LOSS": 0.0}}


# ------------------------------------------------------------------------------ VictoriaMetrics (P3)

class Vm(BaseHTTPRequestHandler):
    """VictoriaMetrics de test : /health et écritures répondent les codes de `codes`."""
    codes = {"health": 200, "write": 204}

    def _reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(self.codes["health" if self.command == "GET" else "write"])
        self.end_headers()

    do_GET = do_POST = _reply

    def log_message(self, *args):
        pass


@pytest.fixture
def vm_server():
    handler = type("H", (Vm,), {"codes": {"health": 200, "write": 204}})
    httpd = HTTPServer(("127.0.0.1", 0), handler)
    httpd.codes = handler.codes
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def vm_object(port):
    db = {"DB_UID": "VM", "DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "127.0.0.1", "DB_PORT": str(port),
          "DB_SERVER_USE_SSL": False}
    return st_victoriametrics.VictoriaMetricsObj({"DATABASE": [db]}, "VM")


def answer(monkeypatch, vm, codes):
    """Les écritures de vm reçoivent ces codes HTTP, dans l'ordre (204 = succès)."""
    codes = iter(codes)

    def request(method, path, data=None):
        code = next(codes)
        if code < 300:
            return code
        raise urllib.error.HTTPError("http://x", code, "refus", {}, io.BytesIO(b""))
    monkeypatch.setattr(vm, "_request", request)


@pytest.mark.parametrize("code", [502, 503, 504])
def test_a_gateway_error_puts_the_database_offline(monkeypatch, vm_server, code):
    vm = vm_object(vm_server.server_port)
    assert vm.status == "ONLINE"
    answer(monkeypatch, vm, [code])
    assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "ERROR"
    assert vm.status == "OFFLINE"


def test_a_proxy_in_front_of_a_stopped_database_does_not_flip_the_state_at_each_call(vm_server, caplog):
    vm_server.codes.update(health=502, write=502)
    vm = vm_object(vm_server.server_port)
    assert vm.status == "OFFLINE"
    with caplog.at_level(logging.INFO, logger="syntraf"):
        for _ in range(3):
            vm.force_status_check()
            assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "ERROR"
            assert vm.status == "OFFLINE"
    assert not [r for r in caplog.records if "IS NOW ONLINE" in r.getMessage()]


def test_a_read_only_database_is_not_reported_healthy(vm_server):
    """VictoriaMetrics en lecture seule (disque plein) : /health 200, chaque écriture 503."""
    pytest.importorskip("gevent")
    from lib.webui import st_status
    vm_server.codes.update(health=200, write=503)
    vm = vm_object(vm_server.server_port)
    assert vm.status == "ONLINE"
    assert st_db_write.write_to_databases([vm], [POINT], None, "P") == ["ERROR"]
    assert vm.status == "OFFLINE"
    assert [d["status"] for d in st_status.databases({"conn_db": [vm]})] == ["OFFLINE"]
    code, body = st_status.health({"conn_db": [vm]})
    assert code == 503 and body["checks"]["databases"]["offline"] == ["VM"]


def test_a_database_answering_503_is_not_asked_again_before_the_retry_delay(monkeypatch, vm_server):
    vm = vm_object(vm_server.server_port)
    calls = []
    answer(monkeypatch, vm, [503] * 5)
    real = vm._request
    monkeypatch.setattr(vm, "_request", lambda *a, **k: calls.append(1) or real(*a, **k))
    assert st_db_write.write_to_databases([vm], [POINT], None, "P") == ["ERROR"]
    assert st_db_write.write_to_databases([vm], [POINT], None, "Q") == ["ERROR"]  # OFFLINE : sautée, sans appel
    assert len(calls) == 1


def test_three_refused_writes_in_a_row_put_the_database_offline_a_success_resets_the_count(monkeypatch, vm_server):
    vm = vm_object(vm_server.server_port)
    n = st_victoriametrics.WRITE_FAILURES_BEFORE_OFFLINE
    assert n == 3
    answer(monkeypatch, vm, [400, 400, 204, 422, 413, 204])
    for _ in range(2):
        assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "ERROR"
        assert vm.status == "ONLINE"
    assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "OK"
    for _ in range(2):  # le compte est reparti de zéro
        assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "ERROR"
        assert vm.status == "ONLINE"
    assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "OK"
    answer(monkeypatch, vm, [400, 400, 400, 204])
    results = [vm.save_metrics_to_database_with_buffer([POINT], None, "P") for _ in range(3)]
    assert results == ["ERROR"] * 3 and vm.status == "OFFLINE"
    assert vm.save_metrics_to_database_with_buffer([POINT], None, "P") == "OK" and vm.status == "ONLINE"


# ------------------------------------------------------------------------------------- droits Windows (P3)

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
    return d


@windows_only
@pytest.mark.parametrize("how", ["atomic", "store"])
def test_rewriting_a_secret_created_with_inherited_rights_restricts_it(shared_dir, tmp_path, how):
    """Fichier d'une version antérieure : droits hérités du dossier (lisible par Utilisateurs) ; ReplaceFileW les gardait."""
    target = shared_dir / "config.toml"
    target.write_text('[CLIENT]\nTOKEN = "a"\n', encoding="utf-8")
    before = dacl(target, tmp_path / "scratch")
    assert users_in(before), f"le fichier de départ doit être lisible par les utilisateurs : {before}"
    assert not before.startswith("D:P")
    if how == "atomic":
        st_files.write_private_atomic(target, '[CLIENT]\nTOKEN = "b"\n')
    else:
        store.save_text(str(target), '[CLIENT]\nTOKEN = "b"\n', "t", "ACT", "b")
    assert '"b"' in target.read_text(encoding="utf-8")
    after = dacl(target, tmp_path / "scratch")
    assert users_in(after) == [], f"le secret reste lisible par les utilisateurs : {after}"
    assert after.startswith("D:P"), f"liste d'accès non protégée : {after}"


# ------------------------------------------------------------------------------------ lien symbolique (P4)

def make_link(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real = real_dir / "config.toml"
    real.write_text("OLD\n", encoding="utf-8")
    link = tmp_path / "config.toml"
    try:
        os.symlink(real, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"création de lien symbolique non permise : {exc}")
    return real, link


@pytest.mark.parametrize("how", ["atomic", "store"])
def test_writing_through_a_symbolic_link_replaces_its_target_and_keeps_the_link(tmp_path, how):
    real, link = make_link(tmp_path)
    if how == "atomic":
        st_files.write_private_atomic(link, "NEW\n")
    else:
        store.save_text(str(link), "NEW\n", "t", "ACT", "b")
    assert os.path.islink(link), "le lien a été remplacé par un fichier"
    assert real.read_text(encoding="utf-8") == "NEW\n"
    assert link.read_text(encoding="utf-8") == "NEW\n"
    assert not [n for n in os.listdir(tmp_path) if n.endswith(".tmp")]
    assert not [n for n in os.listdir(real.parent) if n.endswith(".tmp")]


# -------------------------------------------------------------- ReplaceFileW : remplacé disparu, 1176/1177 (P4)

def moved_replacement_failure(code, target):
    """Faux ReplaceFileW : le fichier remplacé a disparu et le remplacement n'a pas pu prendre sa place."""
    def fake(tmp, path):
        os.unlink(path)
        raise ctypes.WinError(code)
    return fake


@windows_only
@pytest.mark.parametrize("code", [1176, 1177])
def test_a_replacement_that_could_not_be_moved_is_finished_with_the_temporary(tmp_path, monkeypatch, code):
    target = tmp_path / "private_key.pem"
    target.write_bytes(b"OLD")
    monkeypatch.setattr(st_files, "_win_replace_file", moved_replacement_failure(code, target))
    st_files.write_private_atomic(target, b"NEW")
    assert target.read_bytes() == b"NEW"
    assert not [n for n in os.listdir(tmp_path) if n.endswith(".tmp")]


@windows_only
@pytest.mark.parametrize("code", [1176, 1177])
def test_a_replacement_that_cannot_be_finished_keeps_the_temporary_and_fails(tmp_path, monkeypatch, code):
    target = tmp_path / "private_key.pem"
    target.write_bytes(b"OLD")
    monkeypatch.setattr(st_files, "_win_replace_file", moved_replacement_failure(code, target))
    monkeypatch.setattr(os, "replace", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "refusé")))
    with pytest.raises(OSError):
        st_files.write_private_atomic(target, b"NEW")
    left = [tmp_path / n for n in os.listdir(tmp_path) if n.endswith(".tmp")]
    assert len(left) == 1 and left[0].read_bytes() == b"NEW", "la nouvelle version est perdue"


# --------------------------------------------------------------------------------- mise à jour des sondes (P4)

def import_mesh():
    try:
        import lib.st_process_and_thread as pt  # noqa: F401 - charge st_mesh dans l'ordre du serveur
        from lib import st_mesh
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return pt, st_mesh


def test_a_switch_that_cannot_be_requested_is_reported_as_failed_not_as_staged(monkeypatch, tmp_path):
    _, st_mesh = import_mesh()
    from lib import st_updater
    sent = []
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path, raising=False)
    monkeypatch.setattr(st_mesh, "_RUNNING_RELEASE", ["rel-1"])
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.setattr(st_mesh.st_identity, "verify_release", lambda *a, **k: True)
    monkeypatch.setattr(st_mesh, "sock_send", lambda conn, payload, cmd: sent.append((cmd, payload)))

    def no_space(base):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(st_updater, "request_restart", no_space)
    state = st_updater.read_state(str(tmp_path))
    state["current"], state["pending"] = "rel-2", {"id": "rel-2", "since": None, "attempts": 0}
    st_updater._write_state(str(tmp_path), state)
    st_mesh.client_command_update({"CLIENT": {"_SERVER_PUBLIC_PEM": "pem"}}, object(),
                                  {"PAYLOAD": {"RELEASE": "rel-2", "SHA256": "x", "SIZE": 1, "SIGNATURE": "s"}})
    assert [(c, p["STATE"]) for c, p in sent] == [("UPDATE_STATUS", "FAILED")]
    assert "No space left" in sent[0][1]["MESSAGE"]


def ops_with(monkeypatch, probes):
    pytest.importorskip("gevent")
    from lib import st_mesh_group_ops as ops
    monkeypatch.setattr(ops, "builtin_release", lambda: {"id": "R", "version": "v", "sha256": "s", "size": 1,
                                                          "has_wheelhouse": False})
    monkeypatch.setattr(ops, "read_disk", lambda state: {"SERVER_CLIENT": [{"UID": u} for u in probes]})
    monkeypatch.setattr(ops, "store", type("S", (), {"log_event": staticmethod(lambda *a, **k: None)}))
    clients = {u: type("C", (), dict(status="CONNECTED", update_failed=None, **kw))() for u, kw in probes.items()}
    return ops, {"dict_of_clients": clients, "dict_of_commands_for_network_clients": {}, "config_file_path": "x"}


def stages(ops, state):
    return {r["uid"]: r["stage"] for r in ops.updates_overview(state)["clients"]}


def test_a_stale_up_to_date_report_does_not_override_the_release_actually_running(monkeypatch):
    """Sonde revenue à une release antérieure : son ancien « UP_TO_DATE » la montrait à jour et bloquait la mise à jour."""
    ops, state = ops_with(monkeypatch, {
        "BACK": dict(release_id="Q", update_status={"RELEASE": "R", "STATE": "UP_TO_DATE", "AT": "t"}),
        "ROLL": dict(release_id="Q", update_status={"RELEASE": "R", "STATE": "UP_TO_DATE", "AT": "t"}),
        "UNKNOWN": dict(release_id=None, update_status={"RELEASE": "R", "STATE": "UP_TO_DATE", "AT": "t"}),
        "RUN": dict(release_id="R", update_status=None)})
    state["dict_of_clients"]["ROLL"].update_failed = {"id": "R", "reason": "health check"}
    assert stages(ops, state) == {"BACK": "OUTDATED", "ROLL": "ROLLED_BACK", "UNKNOWN": "UP_TO_DATE",
                                  "RUN": "UP_TO_DATE"}
    result = ops.request_updates(state, ["BACK"], "admin")
    assert result["queued"] == ["BACK"], result


def test_force_passes_over_a_switch_that_never_ended_and_over_a_reported_up_to_date(monkeypatch):
    ops, state = ops_with(monkeypatch, {
        "SWITCH": dict(release_id="Q", update_status={"RELEASE": "R", "STATE": "STAGED", "AT": "t"}),
        "REPORT": dict(release_id=None, update_status={"RELEASE": "R", "STATE": "UP_TO_DATE", "AT": "t"}),
        "RUN": dict(release_id="R", update_status=None)})
    assert stages(ops, state) == {"SWITCH": "SWITCHING", "REPORT": "UP_TO_DATE", "RUN": "UP_TO_DATE"}
    plain = ops.request_updates(state, ["SWITCH", "REPORT", "RUN"], "admin")
    assert plain["queued"] == [] and set(plain["skipped"]) == {"SWITCH", "REPORT", "RUN"}
    forced = ops.request_updates(state, ["SWITCH", "REPORT", "RUN"], "admin", force=True)
    assert forced["queued"] == ["SWITCH", "REPORT"]
    assert forced["skipped"] == {"RUN": "up to date"}  # la release réellement en service : rien à envoyer


try:
    from test_control_session import UID, connect, control_server, wait_until  # noqa: F401
except (ImportError, SystemExit, pytest.skip.Exception):
    @pytest.fixture
    def control_server():
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")


def test_a_probe_that_reconnects_on_another_release_forgets_its_old_update_report(control_server):
    from lib import st_mesh
    from lib.st_obj_cc_client import cc_client
    old = cc_client(status="UNKNOWN", status_since=None, status_explanation="", bool_dynamic_client=False,
                    client_uid=UID)
    old.release_id = "R"
    old.update_status = {"RELEASE": "R", "STATE": "UP_TO_DATE", "AT": "t"}
    control_server.dict_of_clients[UID] = old
    s = connect(control_server)  # SYNTRAF_RELEASE absent de l'AUTH : une autre release que « R »
    try:
        assert wait_until(lambda: old.release_id != "R")
        assert old.update_status is None
    finally:
        s.close()


# --------------------------------------------------------------------------- NEWCONFIG et surveillance (P4)

class FakeProc:
    """Faux iperf3 : vivant jusqu'à kill()."""
    _pid = [60000]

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


@pytest.fixture
def fake_flows(monkeypatch):
    pt, st_mesh = import_mesh()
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
    monkeypatch.setattr(pt, "WATCHDOG_LOCK_TIMEOUT_S", 0.2, raising=False)
    return pt, st_mesh, procs


def test_the_watchdog_skips_its_pass_while_a_new_configuration_is_being_applied(fake_flows):
    pt, _, procs = fake_flows
    config = {"CONNECTORS": {"K": dict(CONNECTOR)}, "GLOBAL": {"IPERF3_CONNECT_TIMEOUT": "5"}}
    threads = []
    held, release = threading.Event(), threading.Event()

    def newconfig():
        with pt.EDGES_LOCK:
            held.set()
            release.wait(5)
    holder = threading.Thread(target=newconfig, daemon=True)
    holder.start()
    assert held.wait(3)
    started = time.monotonic()
    pt.manage_connectors_process(config, threads, {}, [])
    assert time.monotonic() - started < 3, "la surveillance doit sauter son passage, pas attendre sans fin"
    assert procs == [] and pt.get_obj_process_n_thread(threads, "CONNECTOR", "K") is None
    release.set()
    holder.join(3)
    pt.manage_connectors_process(config, threads, {}, [])
    assert len(procs) == 1 and pt.get_obj_process_n_thread(threads, "CONNECTOR", "K") is not None


def test_the_watchdog_does_not_start_the_new_flow_before_the_old_one_is_stopped(fake_flows, monkeypatch, tmp_path):
    pt, st_mesh, procs = fake_flows
    from lib.st_obj_process_n_thread import st_obj_process_n_thread
    config = {"CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_PASSWORD": "p", "IPERF3_HASH": "h"},
              "GLOBAL": {"IPERF3_AUTH": False, "IPERF3_TIME_SKEW_THRESHOLD": "5", "WATCHDOG_CHECK_RATE": 5,
                         "IPERF3_RSA_KEY_DIRECTORY": str(tmp_path), "IPERF3_CONNECT_TIMEOUT": "5"},
              "LISTENERS": {}, "CONNECTORS": {"OLD": dict(CONNECTOR)}}
    threads = [st_obj_process_n_thread(subproc=FakeProc(), name="OLD", syntraf_instance_type="CONNECTOR",
                                       starttime=pt.datetime.now(), opposite_side="S", group="G", port="15001",
                                       bidir_src_port=0, bidir_local_addr="")]
    seen = {}

    def save_credentials(received, cfg):
        # écritures disque de NEWCONFIG : la surveillance passe à ce moment-là, dans son propre fil
        watchdog = threading.Thread(target=pt.manage_connectors_process, args=(cfg, threads, {}, []), daemon=True)
        watchdog.start()
        watchdog.join(5)
        seen["started_during_the_save"] = len(procs)
        seen["old_still_running"] = any(t.name == "OLD" for t in threads)

    def terminate(tnp, key, thr, cfg):
        seen["started_before_the_stop"] = len(procs)
        pt._discard(tnp, thr)

    monkeypatch.setattr(st_mesh, "save_credentials", save_credentials)
    monkeypatch.setattr(pt, "terminate_connector_and_childs", terminate)
    new = dict(CONNECTOR, PORT="15002")
    received = {"COMMAND": "NEWCONFIG", "PAYLOAD": {
        "LISTENERS": {}, "CONNECTORS": {"NEW": new},
        "CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_PASSWORD": "p", "IPERF3_PASSWORD_HASH": "h",
                   "RSA_KEY_LISTENERS": "PRIV", "RSA_KEY_CONNECTORS": "PUB"},
        "GLOBAL": {"IPERF3_TIME_SKEW_THRESHOLD": "5"}}}
    st_mesh.client_apply_configuration(config, received, threads, str(tmp_path / "absent.toml"), None)
    assert seen["old_still_running"] and seen["started_during_the_save"] == 0, \
        "la surveillance a lancé le nouveau flux pendant que l'ancien tournait"
    assert seen["started_before_the_stop"] == 0
    pt.manage_connectors_process(config, threads, {}, [])  # après NEWCONFIG, le passage suivant le lance
    assert len(procs) == 1 and pt.get_obj_process_n_thread(threads, "CONNECTOR", "NEW") is not None
