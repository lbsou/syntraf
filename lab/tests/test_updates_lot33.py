"""Lot 33 : contrôle des paquets de l'installation (release sans wheelhouse), défauts de l'audit 32.

P3  _base_python : pour une installation en venv, process.exe() renvoie le Python système résolu, pas venv/bin/python ;
    on lit d'abord cmdline()[0] du superviseur, et un superviseur v2 exporte son interpréteur (SYNTRAF_SUPERVISOR_PYTHON).
P3  « python -I » ignorait le site utilisateur et PYTHONPATH que le processus réel voit : « -P » et un dossier neutre.
P4  marqueurs d'environnement, versions « 1.0 » / « 1.0.0 », « ==7.* », lignes d'options : plus de faux refus.
P4  contrôle impossible : retour à la règle de 0.45.46 (comparaison aux exigences de l'installation) au lieu d'un refus.

Ces tests échouent sur HEAD (git archive HEAD + ce fichier)."""
import os
import subprocess
import sys
import types
from pathlib import Path

import psutil
import pytest

HERE = str(Path(__file__).resolve().parent)
REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from lib import st_updater as up  # noqa: E402
from test_supervisor_lot23 import FakeChild, restore_signals, supervised_install  # noqa: E402,F401
from test_updates_lot25 import fake_psutil  # noqa: E402
from test_updates_lot27 import make_base, mk_release, venv_python  # noqa: E402


class Proc:
    """Superviseur factice : exe() est le Python système résolu, cmdline()[0] ce qui a été lancé."""

    def __init__(self, pid, exe, cmdline=None, cwd=None, parent=None, ppid=0):
        self.pid, self._exe, self._cmd, self._cwd, self._parent, self._ppid = pid, exe, cmdline, cwd, parent, ppid

    def exe(self):
        return self._exe

    def cmdline(self):
        if isinstance(self._cmd, Exception):
            raise self._cmd
        return self._cmd

    def cwd(self):
        return self._cwd

    def parent(self):
        return self._parent

    def ppid(self):
        return self._ppid


def make_python(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    return str(path)


# ================================================== 1. _base_python : l'interpréteur lancé, pas l'exécutable résolu

def child_in_release_venv(tmp_path, monkeypatch):
    base = tmp_path / "app"
    mk_release(base, "R", wheelhouse=True)
    monkeypatch.setattr(up.sys, "executable", make_python(base / "releases" / "R" / "venv" / "bin" / "python"))
    monkeypatch.delenv(up.ENV_SUPERVISOR_PYTHON, raising=False)
    return base


def test_the_supervisor_of_a_venv_installation_is_found_by_its_command_line_not_by_its_resolved_exe(tmp_path, monkeypatch):
    base = child_in_release_venv(tmp_path, monkeypatch)
    system = make_python(tmp_path / "usr" / "bin" / "python3.14")                 # ce que process.exe() renvoie
    installed_venv = make_python(tmp_path / "opt" / "syntraf" / "venv" / "bin" / "python")
    fake_psutil(monkeypatch, [Proc(900, system, [installed_venv, "syntraf.py"])])
    assert up._base_python(str(base)) == installed_venv


def test_a_relative_command_line_is_resolved_against_the_supervisors_cwd(tmp_path, monkeypatch):
    base = child_in_release_venv(tmp_path, monkeypatch)
    system = make_python(tmp_path / "usr" / "bin" / "python3.14")
    installed_venv = make_python(tmp_path / "opt" / "syntraf" / "venv" / "bin" / "python")
    fake_psutil(monkeypatch, [Proc(900, system, [os.path.join("venv", "bin", "python"), "app/syntraf.py"],
                                   cwd=str(tmp_path / "opt" / "syntraf"))])
    assert os.path.normcase(up._base_python(str(base))) == os.path.normcase(installed_venv)


@pytest.mark.parametrize("cmdline", [
    ["python", "syntraf.py"],                         # résolu par le PATH du superviseur : pas un fichier à ce chemin
    ["/nulle/part/venv/bin/python", "syntraf.py"],    # fichier inexistant
    [], None,
    psutil.AccessDenied(900),
])
def test_without_a_usable_command_line_the_exe_of_the_supervisor_is_used(tmp_path, monkeypatch, cmdline):
    base = child_in_release_venv(tmp_path, monkeypatch)
    system = make_python(tmp_path / "usr" / "bin" / "python3.14")
    fake_psutil(monkeypatch, [Proc(900, system, cmdline, cwd=str(tmp_path / "vide"))])
    assert up._base_python(str(base)) == system


def test_the_interpreter_exported_by_a_v2_supervisor_comes_first(tmp_path, monkeypatch):
    base = child_in_release_venv(tmp_path, monkeypatch)
    exported = make_python(tmp_path / "opt" / "syntraf" / "venv" / "bin" / "python")
    system = make_python(tmp_path / "usr" / "bin" / "python3.14")
    fake_psutil(monkeypatch, [Proc(900, system, ["python"])])
    monkeypatch.setenv(up.ENV_SUPERVISOR_PYTHON, exported)
    assert up._base_python(str(base)) == exported
    monkeypatch.setenv(up.ENV_SUPERVISOR_PYTHON, str(tmp_path / "disparu" / "python"))   # n'existe plus : repli
    assert up._base_python(str(base)) == system


def test_the_v2_supervisor_exports_its_interpreter_to_the_child(tmp_path, monkeypatch, restore_signals):
    base = supervised_install(tmp_path, up)
    starts = []
    monkeypatch.setattr(up, "_start", lambda cmd, env: starts.append(env) or FakeChild(0))
    assert up.supervise(str(base), [], poll_s=0) == 0
    assert starts[0][up.ENV_SUPERVISOR_PYTHON] == sys.executable


# ================================================== 2. « -P » et un dossier neutre, pas « -I »

def write_dist(folder, name, version):
    dist = Path(folder) / f"{name}-{version}.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")


def test_packages_on_pythonpath_or_the_user_site_are_seen_like_the_real_process_sees_them(tmp_path, monkeypatch):
    extra = tmp_path / "extra"
    write_dist(extra, "pkglot33", "1.2.3")
    monkeypatch.setenv("PYTHONPATH", str(extra))
    assert up._installed_distributions(sys.executable).get("pkglot33") == "1.2.3"


def test_the_working_directory_is_not_searched_for_packages(tmp_path, monkeypatch):
    here = tmp_path / "here"
    write_dist(here, "cwdpkglot33", "1.0")
    monkeypatch.chdir(here)
    assert "cwdpkglot33" not in up._installed_distributions(sys.executable)


def test_the_listing_runs_with_P_in_a_neutral_folder_and_not_with_I(monkeypatch):
    seen = []

    def run(cmd, **kw):
        seen.append((list(cmd), kw))
        return types.SimpleNamespace(returncode=0, stdout="psutil 7.2.2\n", stderr="")

    monkeypatch.setattr(up.subprocess, "run", run)
    assert up._installed_distributions("py") == {"psutil": "7.2.2"}
    cmd, kw = seen[0]
    assert "-P" in cmd and "-I" not in cmd
    assert kw.get("cwd") and os.path.realpath(kw["cwd"]) != os.path.realpath(os.getcwd())


def test_an_old_python_that_does_not_know_P_is_asked_again_without_it(monkeypatch):
    seen = []

    def run(cmd, **kw):
        seen.append(list(cmd))
        if "-P" in cmd:
            return types.SimpleNamespace(returncode=2, stdout="", stderr="Unknown option: -P\n")
        return types.SimpleNamespace(returncode=0, stdout="toml 0.10.2\n", stderr="")

    monkeypatch.setattr(up.subprocess, "run", run)
    assert up._installed_distributions("py") == {"toml": "0.10.2"}
    assert "-P" not in seen[-1] and "-I" not in seen[-1]


# ================================================== 3. marqueurs d'environnement

def write_requirements(folder, text):
    Path(folder).mkdir(parents=True, exist_ok=True)
    (Path(folder) / "requirements_client.txt").write_text(text, encoding="utf-8")
    return str(folder)


def no_packaging(monkeypatch):
    for name in ("packaging", "packaging.markers", "packaging.version", "packaging.specifiers"):
        monkeypatch.setitem(sys.modules, name, None)     # import impossible


def check(tmp_path, release_text, installed, base_text="", monkeypatch=None):
    release = write_requirements(tmp_path / "rel", release_text)
    base = write_requirements(tmp_path / "base", base_text)
    monkeypatch.setattr(up, "_base_python", lambda b: "python-of-the-installation")
    monkeypatch.setattr(up, "_installed_distributions", lambda python: dict(installed))
    up._check_installation_packages(release, base)


def test_a_line_whose_marker_is_false_here_is_ignored_and_a_true_one_is_checked(tmp_path):
    folder = write_requirements(tmp_path, "psutil\nwinonly==1 ; sys_platform == 'zz'\n"
                                          "here==2 ; sys_platform != 'zz'\nmore==3; python_version >= '3'\n")
    assert up._requirements(folder) == {"psutil": None, "here": "2", "more": "3"}


def test_a_false_marker_does_not_refuse_the_release(tmp_path, monkeypatch):
    check(tmp_path, "psutil\npywin32==306 ; sys_platform == 'zz'\n", {"psutil": "7.2.2"}, monkeypatch=monkeypatch)


def test_a_true_marker_is_still_checked(tmp_path, monkeypatch):
    with pytest.raises(up.UpdateError, match="here"):
        check(tmp_path, "here==2 ; sys_platform != 'zz'\n", {}, monkeypatch=monkeypatch)


def test_without_packaging_the_simple_markers_are_evaluated(tmp_path, monkeypatch):
    # lot 35 : sans packaging, les lignes à marqueur ne sont plus toutes ignorées (une exigence absente passait)
    no_packaging(monkeypatch)
    folder = write_requirements(tmp_path, "psutil\na==1 ; sys_platform == 'zz'\nb==2 ; sys_platform != 'zz'\n")
    assert up._requirements(folder) == {"psutil": None, "b": "2"}


# ================================================== 4. versions, jokers, options

@pytest.mark.parametrize("wanted,have,ok", [
    ("1.0", "1.0.0", True), ("1.0.0", "1.0", True), ("1", "1.0.0", True), ("2.0.1", "2.0.10", False),
    ("1.0", "1.0.1", False), ("7.*", "7.2.2", True), ("7.*", "7", True), ("7.*", "8.0", False),
    ("7.2.*", "7.2.2", True), ("7.2.*", "7.3.0", False), ("1.0rc1", "1.0rc1", True), ("1.0", "1.0rc1", False),
])
@pytest.mark.parametrize("with_packaging", [True, False], ids=["packaging", "sans-packaging"])
def test_requirement_versions_are_compared_as_versions(tmp_path, monkeypatch, wanted, have, ok, with_packaging):
    if not with_packaging:
        no_packaging(monkeypatch)
    if ok:
        check(tmp_path, f"pkg=={wanted}\n", {"pkg": have}, monkeypatch=monkeypatch)
    else:
        with pytest.raises(up.UpdateError, match="installed"):
            check(tmp_path, f"pkg=={wanted}\n", {"pkg": have}, monkeypatch=monkeypatch)


def test_the_same_requirement_written_differently_is_not_a_change(tmp_path, monkeypatch):
    check(tmp_path, "pkg==1.0.0\n", {"pkg": "1.0.9"}, base_text="pkg==1.0\n", monkeypatch=monkeypatch)


@pytest.mark.parametrize("line", [
    "--hash=sha256:" + "a" * 64, "--index-url https://x/simple", "   --find-links wheels", "-i https://x",
])      # « -r », « -c » et « -e » ne sont plus ignorés (lot 35) : voir test_updates_lot35
def test_option_lines_are_ignored_not_reported_missing(tmp_path, monkeypatch, line):
    folder = write_requirements(tmp_path, f"psutil==7.2.2 \\\n    --hash=sha256:{'b' * 64}\n{line}\n")
    assert up._requirements(folder) == {"psutil": "7.2.2"}
    check(tmp_path, f"psutil==7.2.2\n{line}\n", {"psutil": "7.2.2"}, monkeypatch=monkeypatch)


# ================================================== 5. contrôle impossible : la règle de 0.45.46

def failing_listing(kind, monkeypatch):
    """Rend le contrôle impossible de cinq façons ; la liste réelle est appelée avec un vrai _installed_distributions."""
    monkeypatch.setattr(up, "_base_python", lambda b: "python-of-the-installation")
    if kind == "no-python":
        monkeypatch.setattr(up, "_base_python", lambda b: None)
        return
    if kind == "oserror":
        monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")))
    elif kind == "timeout":
        monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(
            subprocess.TimeoutExpired("python", up.PACKAGES_TIMEOUT_S)))
    elif kind == "garbage":
        monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: types.SimpleNamespace(
            returncode=0, stdout="Traceback (most recent call last)\n??\n", stderr=""))
    elif kind == "empty":
        monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr=""))
    else:
        monkeypatch.setattr(up.subprocess, "run", lambda *a, **k: types.SimpleNamespace(
            returncode=1, stdout="", stderr="boom"))


KINDS = ["no-python", "oserror", "timeout", "garbage", "empty", "exit1"]


@pytest.mark.parametrize("kind", KINDS)
def test_an_impossible_check_accepts_a_release_that_keeps_the_installations_requirements(tmp_path, monkeypatch, caplog, kind):
    failing_listing(kind, monkeypatch)
    release = write_requirements(tmp_path / "rel", "psutil==7.2.2\ntoml\n")
    base = write_requirements(tmp_path / "base", "# base\ntoml\nPsutil==7.2.2\n")
    caplog.set_level("WARNING")
    up._check_installation_packages(release, base)
    assert any("contrôle des paquets impossible : comparaison aux exigences de l'installation" in r.getMessage()
               and r.levelname == "WARNING" for r in caplog.records), [r.getMessage() for r in caplog.records]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("release_text,expected", [
    ("psutil==7.2.2\nnouveau==1.0\n", "nouveau"),             # une exigence ajoutée
    ("psutil==8.0\n", "psutil==8.0"),                         # une exigence changée
])
def test_an_impossible_check_refuses_a_release_that_adds_or_changes_a_requirement(tmp_path, monkeypatch, kind,
                                                                                  release_text, expected):
    failing_listing(kind, monkeypatch)
    release = write_requirements(tmp_path / "rel", release_text)
    base = write_requirements(tmp_path / "base", "psutil==7.2.2\n")
    with pytest.raises(up.UpdateError, match="wheelhouse") as err:
        up._check_installation_packages(release, base)
    assert expected in str(err.value)


def test_a_working_check_does_not_warn_nor_fall_back(tmp_path, monkeypatch, caplog):
    caplog.set_level("WARNING")
    check(tmp_path, "psutil\n", {"psutil": "7.2.2"}, monkeypatch=monkeypatch)
    assert not [r for r in caplog.records if "impossible" in r.getMessage()]
