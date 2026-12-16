"""Lot W2a (mise à jour) : une release mise de côté puis abandonnée par un arrêt brutal est restaurée avant tout choix ou
nettoyage (B417) ; une copie ratée du venv est écartée d'un bloc avec réessais et l'ancienne revient toujours (B418).
L'arrêt brutal est simulé par une exception BaseException levée au bon moment (aucune attente aléatoire)."""
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import st_updater as up  # noqa: E402
from test_updater import base, installation_packages, release  # noqa: E402,F401


class Killed(BaseException):
    """Processus tué : ni `except Exception` ni `finally` ne s'exécutent comme pour une erreur ordinaire."""


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(up.time, "sleep", lambda s: None)


def asides(base):
    return sorted(d for d in os.listdir(base / "releases") if ".old-" in d)


def fake_venv(monkeypatch, fail_pip=None):
    def run(cmd):
        if cmd[1:3] == ["-m", "venv"]:
            exe = Path(cmd[3], "Scripts", "python.exe") if os.name == "nt" else Path(cmd[3], "bin", "python")
            exe.parent.mkdir(parents=True)
            exe.write_text("")
        elif "pip" in cmd and fail_pip:
            fail_pip()
    monkeypatch.setattr(up, "_run", run)


WHEEL = {"requirements_client.txt": "toml==0.10.2\nnewdep==1.0\n", "wheelhouse/newdep-1.0-py3-none-any.whl": "w"}


def killed_install(base, tmp_path, monkeypatch, where="pip", **files):
    """Release en place, puis réinstallation tuée (pendant pip, ou à la mise en place : la cible manque) : l'ancienne
    reste sous <id>.old-….tmp."""
    info = release(tmp_path, dict(WHEEL, **files))
    fake_venv(monkeypatch)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    Path(path, "marker.txt").write_text("ancienne copie\n")
    old = time.time() - 30 * 86400
    os.utime(path, (old, old))

    def die():
        raise Killed()
    fake_venv(monkeypatch, fail_pip=die)
    if where == "move":
        real, armed = os.replace, [True]

        def replace(src, dst):
            if armed and os.path.normcase(str(dst)) == os.path.normcase(path):
                armed.clear()
                die()
            return real(src, dst)
        monkeypatch.setattr(up.os, "replace", replace)
    with pytest.raises(Killed):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
        assert os.path.exists(path) == (where == "pip") and len(asides(base)) == 1
    return info, path


@pytest.mark.parametrize("where", ["pip", "move"])
def test_choose_restores_a_release_set_aside_by_a_killed_install(base, tmp_path, monkeypatch, where):
    info, path = killed_install(base, tmp_path, monkeypatch, where)
    choice = up.choose(str(base))
    assert choice.release_id == info["id"]
    assert Path(path, "marker.txt").read_text() == "ancienne copie\n"
    assert up.read_state(str(base))["failed"] == [] and asides(base) == []


@pytest.mark.parametrize("where", ["pip", "move"])
def test_clean_never_erases_a_set_aside_release_whose_target_is_missing(base, tmp_path, monkeypatch, where):
    info, path = killed_install(base, tmp_path, monkeypatch, where)
    up._clean(str(base), up.read_state(str(base)))
    assert Path(path, "marker.txt").read_text() == "ancienne copie\n"


@pytest.mark.parametrize("where", ["pip", "move"])
def test_clean_keeps_the_set_aside_release_when_it_cannot_be_put_back(base, tmp_path, monkeypatch, where):
    info, path = killed_install(base, tmp_path, monkeypatch, where)
    real = os.replace

    def replace(src, dst):
        if ".old-" in os.path.basename(str(src)):
            raise PermissionError(5, "Accès refusé", src)
        return real(src, dst)
    monkeypatch.setattr(up.os, "replace", replace)
    up._clean(str(base), up.read_state(str(base)))
    assert len(asides(base)) == 1 and Path(base / "releases" / asides(base)[0], "marker.txt").is_file()


@pytest.mark.parametrize("where", ["pip", "move"])
def test_stage_restores_it_before_anything_else(base, tmp_path, monkeypatch, where):
    info, path = killed_install(base, tmp_path, monkeypatch, where)
    other = release(tmp_path / "autre", {"lib/st_y.py": "Y = 1\n"})
    monkeypatch.setattr(up, "_installed_distributions", lambda python: {"toml": "0.10.2", "scapy": "2.8.0"})
    new = up.stage(str(base), other["path"], other["sha256"], other["id"], python=sys.executable)
    assert new != path and Path(path, "marker.txt").read_text() == "ancienne copie\n"
    assert asides(base) == []


@pytest.mark.parametrize("where", ["pip", "move"])
def test_the_set_aside_folder_is_dated_when_it_is_set_aside(base, tmp_path, monkeypatch, where):
    info, path = killed_install(base, tmp_path, monkeypatch, where)
    aside = base / "releases" / asides(base)[0]
    assert time.time() - os.path.getmtime(aside) < 600     # un ancien superviseur (« .tmp » de plus d'une heure) l'ignore


def test_a_failed_copy_is_set_aside_with_retries_and_the_old_one_comes_back(base, tmp_path, monkeypatch):
    info = release(tmp_path, dict(WHEEL, **{"lib/locked.py": "tenu\n"}))
    fake_venv(monkeypatch)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    Path(path, "marker.txt").write_text("ancienne copie\n")
    locked = Path(path, "lib", "locked.py")
    state = {"on": False, "refusals": 0}
    real_rmtree, real_replace = up.shutil.rmtree, os.replace

    def rmtree(p, ignore_errors=False, **kw):
        if state["on"] and os.path.normcase(str(p)) == os.path.normcase(path):
            for root, _, files in os.walk(p):
                for f in files:
                    if os.path.join(root, f) != str(locked):
                        os.remove(os.path.join(root, f))
            if not ignore_errors:
                raise PermissionError(5, "Accès refusé", str(p))
            return None
        return real_rmtree(p, ignore_errors=ignore_errors, **kw)

    def replace(src, dst):
        if state["on"] and os.path.normcase(str(src)) == os.path.normcase(path):
            state["refusals"] += 1
            if state["refusals"] <= 2:           # l'antivirus lâche le fichier après deux refus
                raise PermissionError(5, "Accès refusé", str(src))
            state["on"] = False
        return real_replace(src, dst)
    monkeypatch.setattr(up.shutil, "rmtree", rmtree)
    monkeypatch.setattr(up.os, "replace", replace)

    def pip_fails():
        state["on"] = True
        raise RuntimeError("pip a échoué")
    fake_venv(monkeypatch, fail_pip=pip_fails)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "marker.txt").read_text() == "ancienne copie\n" and Path(path, "syntraf.py").is_file()
    assert asides(base) == []


def test_a_completed_install_leaves_no_marker_and_no_aside(base, tmp_path, monkeypatch):
    info = release(tmp_path, WHEEL)
    fake_venv(monkeypatch)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert not Path(path, up.INSTALLING).exists() and asides(base) == []


def test_an_incomplete_set_aside_copy_never_takes_the_place_of_the_good_one(base):
    """B424 : un premier stage tué laisse la bonne copie sous X.old-100 ; un second, tué pendant pip, met de côté la copie
    marquée INSTALLING sous X.old-200 (plus récente). Seule une copie complète est remise."""
    rel_dir = base / "releases"

    def mk(name, marked):
        d = rel_dir / name
        d.mkdir(parents=True)
        (d / "syntraf.py").write_text("")
        (d / "which.txt").write_text(name)
        if marked:
            (d / up.INSTALLING).write_text("")

    mk("X.old-100.tmp", False)
    mk("X.old-200.tmp", True)
    mk("X", True)
    up._restore_aside(str(base))
    assert (rel_dir / "X" / "which.txt").read_text() == "X.old-100.tmp"
    assert not (rel_dir / "X" / up.INSTALLING).exists()
    # seule une copie incomplète de côté : rien n'est remis, la copie en place ne bouge pas
    mk("Y.old-300.tmp", True)
    mk("Y", True)
    up._restore_aside(str(base))
    assert (rel_dir / "Y" / "which.txt").read_text() == "Y"
