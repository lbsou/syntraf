"""Lot 27 : audit du commit 97e32cb (python d'une release à venv, relève du superviseur).

P1  re-stage d'une release dont le venv sert à une autre (retour de flotte) : jamais supprimé quand il contient un
    interpréteur référencé (lot 31 : plus de réutilisation d'un dossier « intact », voir test_updates_lot31) ;
P3  un échec passager de PowerShell n'est pas mémorisé comme « pas de relanceur » ;
P4  systemd : seule la ligne de cgroup du gestionnaire compte, l'unité doit être celle de SYNTRAF, parent = PID 1 ;
P4  la sonde TCP brute vers le serveur n'a lieu qu'une fois par minute et par processus."""
import io
import json
import os
import subprocess
import sys
import tarfile
import types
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
from test_supervisor_lot23 import OLD, T0, child_env, make_install, upgrade  # noqa: E402

SCRIPTS, EXE = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")


# ================================================================================================ outils

def make_archive(folder, rid, wheelhouse=False, requirements=""):
    path = os.path.join(str(folder), f"{rid}-{'w' if wheelhouse else 'n'}.tar.gz")
    with tarfile.open(path, "w:gz") as t:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        add("syntraf.py", b"print('archive')\n")
        add("requirements_client.txt", requirements.encode())
        add("manifest.json", json.dumps({"id": rid, "version": "1", "has_wheelhouse": wheelhouse}).encode())
        if wheelhouse:
            info = tarfile.TarInfo("wheelhouse")
            info.type = tarfile.DIRTYPE
            t.addfile(info)
    return path, st_release.file_sha256(path)


def make_base(tmp_path):
    base = tmp_path / "base"
    (base / "releases").mkdir(parents=True)
    (base / "requirements_client.txt").write_text("")
    return base


def mk_release(base, rid, wheelhouse=False, manifest=True, venv=None, noted=None):
    """Dossier de release. VENV : None (aucun), "real" (vrai venv sans pip), "fake" (python factice, sans pyvenv.cfg)."""
    d = base / "releases" / rid
    d.mkdir(parents=True)
    (d / "syntraf.py").write_text("print('installed')\n")
    (d / "requirements_client.txt").write_text("")
    if manifest:
        (d / "manifest.json").write_text(json.dumps({"id": rid, "version": "1", "has_wheelhouse": wheelhouse}))
    if venv == "real":
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", "--system-site-packages", str(d / "venv")],
                       check=True, capture_output=True)
    elif venv == "fake":
        (d / "venv" / SCRIPTS).mkdir(parents=True)
        (d / "venv" / SCRIPTS / EXE).write_text("x")
    if noted:
        (d / ".python").write_text(str(noted), encoding="utf-8")
    return d


def venv_python(base, rid):
    return base / "releases" / rid / "venv" / SCRIPTS / EXE


def snapshot(folder):
    return {os.path.relpath(os.path.join(dp, f), folder): Path(dp, f).read_bytes()
            for dp, _, files in os.walk(folder) for f in files}


CHILD = ("import sys; sys.path.insert(0, sys.argv[1]); from lib import st_updater as up\n"
         "try:\n"
         "    up.stage(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], python=sys.executable); print('STAGE-OK')\n"
         "except BaseException as exc:\n"
         "    print('STAGE-FAILED', type(exc).__name__, exc)\n")


def stage_from(python, base, archive, sha, rid):
    """stage() exécuté par un enfant qui tourne avec PYTHON (comme l'enfant d'une release, sous le superviseur)."""
    result = subprocess.run([str(python), "-c", CHILD, REPO, str(base), archive, sha, rid], capture_output=True,
                            text=True, timeout=300)
    return (result.stdout + result.stderr).strip()


# ============================================================================================ P1 : re-stage

@pytest.mark.parametrize("holder", ["current", "previous", "pending"])
def test_restage_of_a_damaged_release_whose_venv_is_noted_by_a_kept_release_refuses_and_deletes_nothing(tmp_path, holder):
    base = make_base(tmp_path)
    a = mk_release(base, "A", wheelhouse=True, venv="fake")                  # sans pyvenv.cfg : pas intact
    mk_release(base, "B", noted=venv_python(base, "A"))
    mk_release(base, "C")
    state = {"current": "C", "previous": None, "pending": None, "failed": []}
    state[holder] = "B" if holder != "pending" else {"id": "B", "since": None, "attempts": 0}
    if holder == "pending":
        state["current"] = "B"
    up._write_state(str(base), state)
    path, sha = make_archive(tmp_path, "A", wheelhouse=True)
    before = snapshot(a)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), path, sha, "A", sys.executable)
    assert snapshot(a) == before
    assert up.read_state(str(base))["current"] == state["current"]


@pytest.mark.parametrize("how", ["python-argument", "sys-executable"])
def test_restage_never_deletes_a_folder_that_holds_the_running_interpreter(tmp_path, monkeypatch, how):
    base = make_base(tmp_path)
    a = mk_release(base, "A", manifest=False, venv="fake")                   # abîmé : pas de manifeste
    mk_release(base, "C")
    up._write_state(str(base), {"current": "C", "previous": None, "pending": None, "failed": []})
    running = str(venv_python(base, "A"))
    if how == "sys-executable":
        monkeypatch.setattr(up.sys, "executable", running)
    path, sha = make_archive(tmp_path, "A")
    before = snapshot(a)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), path, sha, "A", running if how == "python-argument" else str(tmp_path / "ailleurs"))
    assert snapshot(a) == before


def test_restage_of_a_damaged_release_that_nothing_refers_to_is_still_rebuilt(tmp_path):
    base = make_base(tmp_path)
    mk_release(base, "C")
    a = mk_release(base, "A", manifest=False)
    (a / "reste").write_text("x")
    up._write_state(str(base), {"current": "C", "previous": None, "pending": None, "failed": []})
    path, sha = make_archive(tmp_path, "A")
    up.stage(str(base), path, sha, "A", sys.executable)
    assert (a / "manifest.json").is_file() and not (a / "reste").exists()
    assert (a / "syntraf.py").read_text() == "print('archive')\n"


# ======================================================================================= P3 : PowerShell

def _listing(base, name="SYNTRAF"):
    launcher = os.path.join(os.path.dirname(os.path.abspath(str(base))), up.SERVICE_LAUNCHER)
    return json.dumps([{"Name": name, "Execute": launcher}])


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(up.os, "name", "nt")
    monkeypatch.setattr(up, "_RESTARTERS", {})
    monkeypatch.setattr(up, "_RESTARTER_RETRY", {}, raising=False)
    up._UPGRADE_NOTES.clear()


@pytest.mark.parametrize("failure", ["timeout", "exit-code", "not-started"])
def test_a_transient_powershell_failure_is_retried_after_an_hour_not_remembered(tmp_path, windows, monkeypatch, failure):
    base = tmp_path / "app"
    calls = []

    def powershell(script, timeout=30, env=None):
        calls.append(1)
        if len(calls) == 1:
            if failure == "timeout":
                raise subprocess.TimeoutExpired("powershell.exe", timeout)
            if failure == "not-started":
                raise OSError("powershell introuvable")
            return types.SimpleNamespace(returncode=1, stderr="busy", stdout="")
        return types.SimpleNamespace(returncode=0, stderr="", stdout=_listing(base))

    monkeypatch.setattr(up, "_powershell", powershell)
    env = {}
    first = up._restarter_of(str(base), env, now=T0)
    assert first != ("task", "SYNTRAF") and len(calls) == 1
    assert up._restarter_of(str(base), env, now=T0 + 1) is first
    assert len(calls) == 1                                           # pas de nouvelle tentative avant une heure
    assert up._restarter_of(str(base), env, now=T0 + 3599) is first
    assert len(calls) == 1
    assert up._restarter_of(str(base), env, now=T0 + 3601) == ("task", "SYNTRAF")
    assert len(calls) == 2
    assert up._restarter_of(str(base), env, now=T0 + 9000) == ("task", "SYNTRAF")
    assert len(calls) == 2                                           # un résultat sûr, lui, est mémorisé


def test_a_listing_without_match_is_remembered(tmp_path, windows, monkeypatch):
    base = tmp_path / "app"
    calls = []

    def powershell(script, timeout=30, env=None):
        calls.append(1)
        return types.SimpleNamespace(returncode=0, stderr="", stdout=json.dumps([{"Name": "x", "Execute": "C:\\x.exe"}]))

    monkeypatch.setattr(up, "_powershell", powershell)
    for hours in range(5):
        assert up._restarter_of(str(base), {}, now=T0 + 3600 * hours) is None
    assert len(calls) == 1


def test_a_transient_powershell_failure_does_not_log_reinstallation_needed(tmp_path, monkeypatch, caplog):
    base = make_install(tmp_path)                     # avant « nt » : pathlib sous Linux
    env = child_env(base, **{l23.ENV_RESTARTER: None})
    monkeypatch.setattr(up.os, "name", "nt")
    monkeypatch.setattr(up, "_RESTARTERS", {})
    monkeypatch.setattr(up, "_RESTARTER_RETRY", {}, raising=False)
    up._UPGRADE_NOTES.clear()

    def powershell(script, timeout=30, env=None):
        raise subprocess.TimeoutExpired("powershell.exe", timeout)

    monkeypatch.setattr(up, "_powershell", powershell)
    with caplog.at_level("INFO", logger="syntraf.lib.st_updater"):
        for minute in range(3):
            assert upgrade(base, now=T0 + 10_000 + 60 * minute, environ=env) is False
    assert not [r for r in caplog.records if "REINSTALLATION NEEDED" in r.getMessage().upper()]
    assert (base / "lib" / "st_updater.py").read_bytes() == l23.OLD_FILE.read_bytes()


# =========================================================================================== P4 : systemd

@pytest.mark.parametrize("text,expected", [
    ("0::/system.slice/cron.service\n", False),
    ("0::/system.slice/sshd.service\n", False),
    ("12:memory:/system.slice/sshd.service\n1:name=systemd:/user.slice/user-0.slice/session-4.scope\n"
     "0::/user.slice/user-0.slice/session-4.scope\n", False),
    ("12:memory:/system.slice/sshd.service\n", False),                              # pas de ligne du gestionnaire
    ("0::/system.slice/syntraf-probe.service\n", True),
    ("0::/system.slice/syntraf-server.service\n", True),
    ("0::/system.slice/syntraf.service\n", True),
    ("12:memory:/system.slice/cron.service\n1:name=systemd:/system.slice/syntraf-probe.service\n", True),
    ("1:name=systemd:/system.slice/syntraf-probe.service\n0::/\n", True),            # hybride : name=systemd décide
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/syntraf-probe.service\n", False),
    ("0::/system.slice/syntraf-probe.service/init.scope\n", True),
    ("", False),
])
def test_only_the_manager_cgroup_line_naming_the_syntraf_unit_counts(text, expected):
    assert up._system_service_cgroup(text) is expected


class FakeProc:
    def __init__(self, pid, ppid):
        self.pid, self._ppid = pid, ppid

    def ppid(self):
        return self._ppid


@pytest.mark.skipif(os.name == "nt", reason="systemd : Linux")
@pytest.mark.parametrize("env,ppid,cgroup,expected", [
    ({"INVOCATION_ID": "x"}, 1, "0::/system.slice/syntraf-probe.service\n", ("systemd", None)),
    ({}, 1, "0::/system.slice/syntraf-probe.service\n", ("systemd", None)),
    ({"INVOCATION_ID": "x"}, 1, "0::/system.slice/cron.service\n", None),
    ({"INVOCATION_ID": "x"}, 1, "12:memory:/system.slice/sshd.service\n0::/user.slice/user-0.slice/session-4.scope\n", None),
    ({"INVOCATION_ID": "x"}, 4321, "0::/system.slice/syntraf-probe.service\n", None),   # lancé par un autre processus
    ({}, 4321, "0::/system.slice/syntraf-probe.service\n", None),
    ({"INVOCATION_ID": "x"}, 1, None, ("systemd", None)),                                # cgroup illisible : INVOCATION_ID
    ({}, 1, None, None),
])
def test_systemd_restarter_needs_the_syntraf_unit_and_pid_1_as_parent(tmp_path, monkeypatch, env, ppid, cgroup, expected):
    monkeypatch.setattr(up.sys, "platform", "linux")
    monkeypatch.setattr(up, "_supervisor_pid", lambda base: 900)
    monkeypatch.setattr(up, "_read_cgroup", lambda pid: cgroup)
    monkeypatch.setattr(psutil, "Process", lambda pid=None: FakeProc(pid, ppid))
    assert up._detect_restarter(str(tmp_path / "app"), env) == expected


# =============================================================================== P4 : sonde TCP brute

def test_the_raw_tcp_probe_runs_at_most_once_a_minute_per_process(tmp_path, monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - ordre d'import de SYNTRAF
    from lib import st_mesh
    (tmp_path / "releases").mkdir()
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path)
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(up.ENV_RELEASE, "R")
    monkeypatch.setattr(st_mesh, "_last_raw_probe", None, raising=False)
    probes = []
    monkeypatch.setattr(st_mesh, "client_server_unreachable", lambda cfg: probes.append(1) or False)
    l23.write_state(tmp_path, current="R", previous=None, failed=[], restart=False,
                    pending={"id": "R", "since": 0, "attempts": 1})   # échéance reportable depuis longtemps
    cfg = {"CLIENT": {"SERVER": "127.0.0.1", "SERVER_PORT": "1"}}
    for _ in range(20):                                               # une tentative de reconnexion toutes les 3 s
        st_mesh.client_hold_confirmation(cfg)
    assert len(probes) == 1
    st_mesh._last_raw_probe -= 61                                     # une minute plus tard
    st_mesh.client_hold_confirmation(cfg)
    assert len(probes) == 2
