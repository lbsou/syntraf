"""Lot 47 : production, W34650 (Windows) — « [WinError 5] Accès refusé: '…\\releases\\<id>.tmp' -> '…\\releases\\<id>' ».

Sous Windows, renommer un dossier fraîchement extrait échoue (PermissionError) tant qu'un fichier y est ouvert par un
autre processus (antivirus qui analyse les fichiers neufs, indexeur) ; la suppression d'un ancien dossier cible peut
échouer de même. L'installation abandonnait au premier refus : la mise à jour échouait sur l'hôte. Elle réessaie
maintenant pendant une durée bornée.
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import st_updater as up  # noqa: E402
from test_updater import base, installation_packages, release  # noqa: E402,F401


@pytest.fixture
def no_wait(monkeypatch):
    waits = []
    monkeypatch.setattr(up.time, "sleep", lambda s: waits.append(s))
    return waits


def test_a_rename_refused_for_a_moment_does_not_fail_the_update(base, tmp_path, monkeypatch, no_wait):
    info = release(tmp_path)
    real, refusals = os.replace, [3]

    def replace(src, dst):
        if src.endswith(".tmp") and refusals[0]:
            refusals[0] -= 1
            raise PermissionError(5, "Accès refusé", src)
        return real(src, dst)
    monkeypatch.setattr(up.os, "replace", replace)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").read_text() == "print('v2')\n"
    assert not Path(path + ".tmp").exists()
    assert no_wait and sum(no_wait) <= up.DIR_RETRY_BUDGET_S


def test_a_rename_refused_for_good_fails_cleanly_within_the_budget(base, tmp_path, monkeypatch, no_wait):
    info = release(tmp_path)

    def replace(src, dst):
        if src.endswith(".tmp"):
            raise PermissionError(5, "Accès refusé", src)
        return os.rename(src, dst)
    monkeypatch.setattr(up.os, "replace", replace)
    with pytest.raises((up.UpdateError, PermissionError)):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert sum(no_wait) <= up.DIR_RETRY_BUDGET_S + 1
    target = Path(base, "releases", info["id"])
    assert not target.exists() and not Path(str(target) + ".tmp").exists()   # rien laissé à moitié
    assert up.read_state(str(base))["current"] is None                         # version en place inchangée


def test_an_old_target_that_cannot_be_removed_at_once_is_retried(base, tmp_path, monkeypatch, no_wait):
    info = release(tmp_path)
    target = Path(base, "releases", info["id"])
    (target / "lib").mkdir(parents=True)
    (target / "lib" / "old.py").write_text("ancien\n")
    real_rmtree, refusals = up.shutil.rmtree, [2]

    def rmtree(path, ignore_errors=False, **kw):
        if os.path.normcase(str(path)) == os.path.normcase(str(target)) and refusals[0]:
            refusals[0] -= 1
            return None          # ignore_errors : rien supprimé, comme avec un fichier ouvert
        return real_rmtree(path, ignore_errors=ignore_errors, **kw)
    monkeypatch.setattr(up.shutil, "rmtree", rmtree)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").read_text() == "print('v2')\n" and not Path(path, "lib", "old.py").exists()
