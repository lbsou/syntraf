"""Lot 25 : audit des commits d5f6be4, 3153104 et b3bbe1c (chaîne de mise à jour, relève du superviseur, S014).

R1  (lot 31 : règle inversée, une release sans wheelhouse ne note plus le python de la courante : test_updates_lot31) ;
R2  Windows : PowerShell (Get-ScheduledTask) n'est plus lancé à chaque tick quand la relève est abandonnée ou sans tâche ;
R3  _update_state ne ramène pas la release défaillante après un retour arrière du superviseur ;
R4  systemd : INVOCATION_ID seul (shell hérité) ne désigne pas un relanceur ;
R5  Windows : le superviseur est l'ancêtre python hors de releases/, pas le lanceur du venv ;
R7  une sonde TCP brute décide si le serveur est vraiment injoignable avant de reporter l'échéance ;
R8  une poignée de main TLS sans réponse n'est pas une panne réseau ;
R9  le compteur de relève vit hors de state.json (le superviseur v1 le réécrit avec ses 5 champs) ;
P4  un stage apparu pendant la relève empêche la sortie 76 (réessai au tick suivant)."""
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import psutil
import pytest

HERE = str(Path(__file__).resolve().parent)
REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from lib import st_release  # noqa: E402
from lib import st_updater as up  # noqa: E402
import test_supervisor_lot23 as l23  # noqa: E402
from test_supervisor_lot23 import OLD, T0, child_env, make_install, raw_state, upgrade, write_state  # noqa: E402


# ============================================================================================ R1 : python noté

def make_archive(folder, rid, requirements=""):
    path = os.path.join(str(folder), f"{rid}.tar.gz")
    with tarfile.open(path, "w:gz") as t:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        add("syntraf.py", b"print(1)\n")
        add("requirements_client.txt", requirements.encode())
        add("manifest.json", json.dumps({"id": rid, "version": "1", "has_wheelhouse": False}).encode())
    return path, st_release.file_sha256(path)


def mk_release(base, rid, age_s, venv=False, requirements=None, noted=None):
    d = base / "releases" / rid
    d.mkdir(parents=True)
    (d / "syntraf.py").write_text("print(1)\n")
    if requirements is not None:
        (d / "requirements_client.txt").write_text(requirements)
    if venv:
        sub, exe = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
        (d / "venv" / sub).mkdir(parents=True)
        (d / "venv" / sub / exe).write_text("x")
    if noted:
        (d / ".python").write_text(str(noted))
    t = time.time() - age_s
    os.utime(d, (t, t))
    return d


def venv_python(base, rid):
    sub, exe = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    return base / "releases" / rid / "venv" / sub / exe


# =========================================================================================== R2 : PowerShell

def _windows_install(tmp_path, upgrade_record=None):
    base = make_install(tmp_path, upgrade=upgrade_record)
    env = child_env(base, **{l23.ENV_RESTARTER: None})
    return base, env


def test_powershell_is_not_run_every_tick_when_the_upgrade_was_given_up(tmp_path, monkeypatch):
    base, env = _windows_install(tmp_path, {"to": up.SUPERVISOR_VERSION, "attempts": 3, "at": 0})   # avant « nt » : pathlib sous Linux
    monkeypatch.setattr(up.os, "name", "nt")
    calls = []
    monkeypatch.setattr(up, "scheduled_task_for", lambda b: calls.append(b) or "SYNTRAF probe")
    for minute in range(10):
        assert upgrade(base, now=T0 + 10_000 + 60 * minute, environ=env) is False
    assert calls == []


def test_powershell_is_run_at_most_once_per_process_when_there_is_no_task(tmp_path, monkeypatch):
    base, env = _windows_install(tmp_path)
    monkeypatch.setattr(up.os, "name", "nt")
    calls = []
    monkeypatch.setattr(up, "scheduled_task_for", lambda b: calls.append(b) or None)
    for minute in range(10):
        assert upgrade(base, now=T0 + 10_000 + 60 * minute, environ=env) is False
    assert len(calls) == 1


# ============================================================================================= R3 : verrou

def test_hold_does_not_resurrect_a_release_the_supervisor_just_rolled_back(tmp_path, monkeypatch):
    base = str(tmp_path / "app")
    os.makedirs(os.path.join(base, "releases"))
    now = time.time()
    up._write_state(base, {"current": "NEW", "previous": "OLD", "failed": [],
                           "pending": {"id": "NEW", "since": now - 601, "attempts": 1}})
    real_load = up._load_state

    def load_then_supervisor_rolls_back(path):
        raw = real_load(path)                                  # l'enfant a lu...
        monkeypatch.setattr(up, "_load_state", real_load)
        up.rollback(base, reason="not confirmed within 600 s")  # ...le superviseur revient en arrière...
        return raw                                             # ...et l'enfant va écrire son état périmé

    monkeypatch.setattr(up, "_load_state", load_then_supervisor_rolls_back)
    assert up.hold_confirmation(base, "NEW", now=now) is False
    state = up.read_state(base)
    assert state["current"] == "OLD" and state["pending"] is None and [f["id"] for f in state["failed"]] == ["NEW"]
    assert not [n for n in os.listdir(os.path.join(base, "releases")) if n.endswith(".tmp")]


# ========================================================================================= R4 : systemd

class FakeProc:
    def __init__(self, pid, exe, parent=None, ppid=None):
        self.pid, self._exe, self._parent = pid, exe, parent
        self._ppid = ppid if ppid is not None else (parent.pid if parent else 0)

    def exe(self):
        return self._exe

    def parent(self):
        return self._parent

    def ppid(self):
        return self._ppid


def fake_psutil(monkeypatch, chain):
    """CHAIN : processus du plus proche (parent de l'enfant) au plus lointain."""
    by_pid = {p.pid: p for p in chain}
    monkeypatch.setattr(up.os, "getppid", lambda: chain[0].pid)
    monkeypatch.setattr(psutil, "Process", lambda pid=None: by_pid[pid])


@pytest.mark.parametrize("env,supervisor_ppid,cgroup,expected", [
    ({"INVOCATION_ID": "x"}, 4321, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/term.scope\n", None),
    ({"INVOCATION_ID": "x"}, 4321, "0::/user.slice/user-1000.slice/session-3.scope\n", None),
    ({"INVOCATION_ID": "x"}, 4321, "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n", None),
    ({"INVOCATION_ID": "x"}, 1, "0::/system.slice/syntraf.service\n", ("systemd", None)),
    ({"INVOCATION_ID": "x"}, 1, None, ("systemd", None)),
    ({"INVOCATION_ID": "x"}, 4321, "0::/system.slice/syntraf.service\n", None),   # lot 27 : le parent doit être le PID 1
    ({}, 1, "1:name=systemd:/system.slice/syntraf.service\n2:cpu:/\n", ("systemd", None)),   # CentOS 7 : pas d'INVOCATION_ID
    ({}, 4321, "1:name=systemd:/user.slice/user-0.slice/session-1.scope\n", None),
])
def test_systemd_needs_a_supervisor_run_by_the_system_manager(tmp_path, monkeypatch, env, supervisor_ppid, cgroup, expected):
    python = tmp_path / "python3"
    python.write_text("x")
    monkeypatch.setattr(up.sys, "platform", "linux")
    monkeypatch.setattr(up.os, "name", "posix")
    supervisor = FakeProc(900, str(python), ppid=supervisor_ppid)
    fake_psutil(monkeypatch, [supervisor])
    monkeypatch.setattr(up, "_read_cgroup", lambda pid: cgroup if pid == 900 else None, raising=False)
    assert up._detect_restarter(str(tmp_path / "app"), env) == expected


# ===================================================================== R5 : interpréteur de l'installation

def test_windows_venv_launcher_is_skipped_to_find_the_supervisor(tmp_path, monkeypatch):
    base = tmp_path / "app"
    mk_release(base, "R", 10, venv=True)
    launcher = str(venv_python(base, "R"))
    real = tmp_path / "python-install" / "python.exe"
    real.parent.mkdir()
    real.write_text("x")
    supervisor = FakeProc(900, str(real), ppid=1)
    lancher_proc = FakeProc(901, launcher, parent=supervisor)
    monkeypatch.setattr(up.sys, "executable", launcher)
    fake_psutil(monkeypatch, [lancher_proc, supervisor])
    assert up._base_python(str(base)) == str(real)


def test_non_python_ancestors_are_skipped_too(tmp_path, monkeypatch):
    base = tmp_path / "app"
    mk_release(base, "R", 10, venv=True)
    real = tmp_path / "python-install" / "python3"
    real.parent.mkdir()
    real.write_text("x")
    shell = tmp_path / "sh"
    shell.write_text("x")
    supervisor = FakeProc(900, str(real), ppid=1)
    wrapper = FakeProc(901, str(shell), parent=supervisor)
    monkeypatch.setattr(up.sys, "executable", str(venv_python(base, "R")))
    fake_psutil(monkeypatch, [wrapper, supervisor])
    assert up._base_python(str(base)) == str(real)


@pytest.mark.skipif(os.name != "nt", reason="lanceur de venv : Windows")
def test_real_windows_venv_child_finds_its_supervisor(tmp_path):
    base = tmp_path / "app"
    (base / "releases" / "R").mkdir(parents=True)
    subprocess.run([sys.executable, "-m", "venv", str(base / "releases" / "R" / "venv")], check=True,
                   capture_output=True, timeout=300)
    child = base / "releases" / "R" / "venv" / "Scripts" / "python.exe"
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from lib import st_updater as up; "
            "print(up._base_python(sys.argv[2]))")
    site = os.path.dirname(os.path.dirname(psutil.__file__))
    result = subprocess.run([str(child), "-c", code, REPO, str(base)], capture_output=True, text=True, timeout=120,
                            env=dict(os.environ, PYTHONPATH=site))
    assert result.stdout.strip() == psutil.Process().exe(), result.stderr[-500:]


# =========================================================================== R7, R8 : réseau et poignée de main

@pytest.fixture
def mesh(tmp_path, monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(up.ENV_RELEASE, "r2")
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path)
    write_state(tmp_path, current="r2", previous="r1", pending={"id": "r2", "since": time.time() - 300, "attempts": 1},
                failed=[])
    return st_mesh


@pytest.fixture
def listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    yield server
    server.close()


def test_a_server_that_answers_tcp_does_not_postpone_the_deadline_whatever_the_release_code_says(
        mesh, tmp_path, monkeypatch, listener):
    """Code réseau défectueux de la release (mauvais port, nom mal calculé) : la sonde brute vers SERVER:SERVER_PORT de
    la configuration aboutit, le serveur est joignable, l'échéance court."""
    def refused(self, address):
        raise ConnectionRefusedError(111, "Connection refused")
    monkeypatch.setattr(ssl.SSLSocket, "connect", refused)
    before = raw_state(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(l23.config_for("127.0.0.1", listener.getsockname()[1]))
    assert raw_state(tmp_path) == before


def test_a_wrongly_resolved_name_does_not_postpone_when_the_configured_server_answers(
        mesh, tmp_path, monkeypatch, listener):
    def unknown(name):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(mesh.socket, "gethostbyname", unknown)
    before = raw_state(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(l23.config_for("127.0.0.1", listener.getsockname()[1]))
    assert raw_state(tmp_path) == before


def test_the_probe_is_a_plain_tcp_connection_with_a_five_second_timeout(mesh, tmp_path, monkeypatch):
    seen = []

    def probe(address, timeout=None, *a, **k):
        seen.append((address, timeout))
        raise ConnectionRefusedError(111, "refused")
    monkeypatch.setattr(mesh.socket, "create_connection", probe)
    before = l23.since_of(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(l23.config_for("127.0.0.1", l23.free_port()))
    assert seen and seen[0][1] == 5 and seen[0][0][0] == "127.0.0.1"
    assert l23.since_of(tmp_path) > before                                # la sonde échoue aussi : on reporte


def test_a_silent_tls_handshake_is_not_a_network_failure(mesh, tmp_path, monkeypatch, listener):
    """TCP établi (le noyau accepte), jamais de réponse TLS : TimeoutError de la poignée de main, pas une panne réseau."""
    monkeypatch.setattr(mesh.DefaultValues, "CONTROL_CHANNEL_CONNECT_TIMEOUT", 0.5)
    before = raw_state(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(l23.config_for("127.0.0.1", listener.getsockname()[1]))
    assert raw_state(tmp_path) == before


# =============================================================================== R9 : compteur de relève

def counter_file(base):
    return Path(base) / "releases" / "supervisor_upgrade.json"


def test_upgrade_counter_survives_a_rewrite_of_state_json_by_the_v1_supervisor(tmp_path):
    base = make_install(tmp_path)
    assert upgrade(base) is True
    assert json.loads(counter_file(base).read_text(encoding="utf-8")) == {"to": up.SUPERVISOR_VERSION, "attempts": 1,
                                                                          "at": T0 + 10_000}
    assert "supervisor_upgrade" not in raw_state(base)
    state = OLD.read_state(str(base))            # le superviseur v1 vide le drapeau restart et réécrit ses 5 champs
    state["restart"] = False
    OLD._write_state(str(base), state)
    assert json.loads(counter_file(base).read_text(encoding="utf-8"))["attempts"] == 1
    assert upgrade(base, now=T0 + 10_010) is False                         # espacement d'une heure respecté
    assert not [p for p in counter_file(base).parent.iterdir() if p.name.endswith(".tmp")]


# ================================================================== P4 : un stage pendant la relève

def test_a_release_staged_during_the_handover_prevents_the_exit_and_the_next_tick_retries(tmp_path, monkeypatch):
    base = make_install(tmp_path)
    real_install = up._install_supervisor_files

    def install_while_a_release_is_staged(b, source):
        real_install(b, source)
        state = up.read_state(b)
        state["current"], state["previous"] = "r3", "r2"
        state["pending"] = {"id": "r3", "since": None, "attempts": 0}
        up._write_state(b, state)

    monkeypatch.setattr(up, "_install_supervisor_files", install_while_a_release_is_staged)
    assert upgrade(base) is False                                           # pas de 76 : le superviseur v1 relancerait
    assert (base / "lib" / "st_updater.py").read_bytes() == Path(l23.LIB, "st_updater.py").read_bytes()
    monkeypatch.setattr(up, "_install_supervisor_files", real_install)
    state = up.read_state(str(base))
    state["current"], state["pending"] = "r2", None                         # la nouvelle release est confirmée... ou revenue
    up._write_state(str(base), state)
    assert upgrade(base, now=T0 + 10_005) is True                           # réessai immédiat, sans attendre l'heure


def test_the_raw_probe_is_skipped_when_no_postponement_is_possible(tmp_path, monkeypatch):
    """La connexion TCP brute (jusqu'à 5 s) ne doit pas retarder chaque tentative de toute sonde supervisée : seulement
    une release en attente dont l'échéance peut encore être reportée (pending, report possible maintenant)."""
    import json as _json
    import lib.st_process_and_thread  # noqa: F401 (ordre d'import de SYNTRAF)
    from lib import st_mesh, st_updater
    rel = tmp_path / "releases"
    rel.mkdir()
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path)
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.setenv(st_updater.ENV_RELEASE, "R")
    probes = []
    monkeypatch.setattr(st_mesh, "client_server_unreachable", lambda cfg: probes.append(1) or True)
    cfg = {"CLIENT": {"SERVER": "127.0.0.1", "SERVER_PORT": "1"}}
    # release confirmée : aucune sonde brute
    (rel / "state.json").write_text(_json.dumps({"current": "R", "previous": None, "pending": None, "failed": [],
                                                 "restart": False}))
    st_mesh.client_hold_confirmation(cfg)
    assert probes == []
    # release en attente reportée il y a moins d'une minute : aucune sonde brute non plus
    import time as _time
    (rel / "state.json").write_text(_json.dumps({"current": "R", "previous": None, "failed": [], "restart": False,
                                                 "pending": {"id": "R", "since": _time.time(), "attempts": 1}}))
    st_mesh.client_hold_confirmation(cfg)
    assert probes == []
    # release en attente démarrée il y a 2 minutes : la sonde brute décide
    (rel / "state.json").write_text(_json.dumps({"current": "R", "previous": None, "failed": [], "restart": False,
                                                 "pending": {"id": "R", "since": _time.time() - 120, "attempts": 1}}))
    st_mesh.client_hold_confirmation(cfg)
    assert probes == [1]
