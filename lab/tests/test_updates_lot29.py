"""Lot 29 : audit du commit 4e1d98a (installation de release, relève du superviseur).

P2  un arrêt pendant pip laissait sous le nom définitif un venv sans paquets, jugé « intact » et réutilisé à jamais ;
    lot 31 : plus aucune réutilisation (ni marqueur, ni contrôle d'intégrité) : une release déjà présente est toujours
    reconstruite, sauf refus (venv en usage) ; les tests de marqueur et d'intégrité ont disparu avec la réutilisation ;
P4  un échec permanent de PowerShell n'est plus retenté toutes les heures pour toujours."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = str(Path(__file__).resolve().parent)
REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from lib import st_updater as up  # noqa: E402
import test_supervisor_lot23 as l23  # noqa: E402
from test_supervisor_lot23 import T0, child_env, make_install, upgrade  # noqa: E402
from test_updates_lot27 import make_archive, make_base, mk_release, snapshot, venv_python  # noqa: E402


class Killed(BaseException):
    """Arrêt brutal du processus (service arrêté, redémarrage) pendant pip : aucun nettoyage."""


def fake_run(calls, die_at_pip=False):
    """_run de remplacement : crée vraiment le venv (sans pip : rapide) ; pip est consigné, ou tue le processus."""
    real_run = up._run

    def run(cmd):
        calls.append(list(cmd))
        if "-m" in cmd and cmd[cmd.index("-m") + 1] == "venv":
            return real_run(cmd[:3] + ["--without-pip"] + cmd[3:])
        if die_at_pip:
            raise Killed()
        return None
    return run


def pip_calls(calls):
    return [c for c in calls if "pip" in c]


def start(tmp_path, current="R0"):
    base = make_base(tmp_path)
    mk_release(base, current)
    up._write_state(str(base), {"current": current, "previous": None, "pending": None, "failed": []})
    return base


# =============================================================================================== P2 : marqueur

@pytest.mark.parametrize("force", [False, True])
def test_a_release_whose_pip_was_killed_is_rebuilt_not_reused(tmp_path, monkeypatch, force):
    base = start(tmp_path)
    path, sha = make_archive(tmp_path, "A", wheelhouse=True, requirements="psutil\n")
    monkeypatch.setattr(up, "_run", fake_run([], die_at_pip=True))
    with pytest.raises(Killed):
        up.stage(str(base), path, sha, "A", sys.executable)
    a = base / "releases" / "A"
    assert (a / "venv" / "pyvenv.cfg").is_file() and venv_python(base, "A").is_file()   # venv sans paquets, nom définitif

    calls = []
    monkeypatch.setattr(up, "_run", fake_run(calls))
    up.stage(str(base), path, sha, "A", sys.executable, force=force)
    assert len(pip_calls(calls)) == 1                          # reconstruite : pip relancé (rien n'est réutilisé)

def test_failing_pip_removes_the_release(tmp_path, monkeypatch):
    base = start(tmp_path)
    path, sha = make_archive(tmp_path, "A", wheelhouse=True)
    real = fake_run([])

    def run(cmd):
        real(cmd)
        if "pip" in cmd:
            raise subprocess.CalledProcessError(1, cmd)
    monkeypatch.setattr(up, "_run", run)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), path, sha, "A", sys.executable)
    assert not (base / "releases" / "A").exists()


@pytest.mark.parametrize("force", [False, True])
def test_a_release_whose_venv_is_in_use_is_refused_and_nothing_is_deleted(tmp_path, force):
    """Hôte déjà déployé : le .python de B (conservée) désigne le venv de A ; re-stage de A, avec ou sans force."""
    base = start(tmp_path, "C")
    a = mk_release(base, "A", wheelhouse=True, venv="real")
    mk_release(base, "B", noted=venv_python(base, "A"))
    up._write_state(str(base), {"current": "B", "previous": "C", "pending": None, "failed": []})
    path, sha = make_archive(tmp_path, "A", wheelhouse=True)
    before = snapshot(a)
    with pytest.raises(up.UpdateError, match="used by release B"):
        up.stage(str(base), path, sha, "A", sys.executable, force=force)
    assert snapshot(a) == before

# =============================================================================================== P4 : wheelhouse

def test_restage_builds_the_venv_of_an_archive_that_now_has_a_wheelhouse(tmp_path, monkeypatch):
    """Même id, installée jadis sans wheelhouse (avec un .python d'ancienne version) ; l'archive repoussée en a un :
    la release est refaite avec ses paquets, son .python est celui de son venv."""
    base = start(tmp_path)
    d = mk_release(base, "A", noted=sys.executable)
    (d / "requirements_client.txt").write_text("nouveau-paquet\n")
    path, sha = make_archive(tmp_path, "A", wheelhouse=True, requirements="nouveau-paquet\n")
    calls = []
    monkeypatch.setattr(up, "_run", fake_run(calls))
    up.stage(str(base), path, sha, "A", sys.executable)
    assert len(pip_calls(calls)) == 1
    assert json.loads((d / "manifest.json").read_text())["has_wheelhouse"] is True
    assert not (d / ".python").exists()
    assert up.choose(str(base)).python == str(venv_python(base, "A"))

def test_restage_without_wheelhouse_drops_the_old_venv_and_python_note(tmp_path, monkeypatch):
    """Installée avec wheelhouse, repoussée sans : refaite sans venv ni .python (elle tourne avec l'interpréteur de
    l'installation)."""
    base = start(tmp_path)
    d = mk_release(base, "A", wheelhouse=True, venv="real")
    path, sha = make_archive(tmp_path, "A")
    monkeypatch.setattr(up, "_run", fake_run([]))
    up.stage(str(base), path, sha, "A", sys.executable)
    assert json.loads((d / "manifest.json").read_text())["has_wheelhouse"] is False
    assert not (d / "venv").exists() and not (d / ".python").exists()

# =============================================================================================== P4 : PowerShell

def test_permanent_powershell_failure_stops_after_24_tries_with_one_warning(tmp_path, monkeypatch, caplog):
    import logging
    import subprocess as sp
    base = make_install(tmp_path)
    env = child_env(base, **{l23.ENV_RESTARTER: None})
    monkeypatch.setattr(up.os, "name", "nt")
    monkeypatch.setattr(up, "_RESTARTERS", {})
    monkeypatch.setattr(up, "_RESTARTER_RETRY", {})
    monkeypatch.setattr(up, "_RESTARTER_FAILURES", {})
    monkeypatch.setattr(up, "_UPGRADE_NOTES", set())
    calls = []

    def always_timeout(script, timeout=30, env=None):
        calls.append(1)
        raise sp.TimeoutExpired("powershell.exe", timeout)

    monkeypatch.setattr(up, "_powershell", always_timeout)
    caplog.set_level(logging.DEBUG)
    for tick in range(0, 5 * 24 * 6):                    # 5 jours, un tick toutes les 10 minutes
        upgrade(base, now=T0 + 10_000 + 600 * tick, environ=env)
    assert len(calls) == 24
    warned = [r for r in caplog.records if "PowerShell ne répond pas" in r.getMessage()]
    assert len(warned) == 1 and warned[0].levelname == "WARNING"
    assert "relève impossible" in warned[0].getMessage()


def test_a_transient_powershell_failure_resets_the_count(tmp_path, monkeypatch):
    import subprocess as sp
    base = make_install(tmp_path)
    env = child_env(base, **{l23.ENV_RESTARTER: None})
    monkeypatch.setattr(up.os, "name", "nt")
    monkeypatch.setattr(up, "_RESTARTERS", {})
    monkeypatch.setattr(up, "_RESTARTER_RETRY", {})
    monkeypatch.setattr(up, "_RESTARTER_FAILURES", {})
    outcomes = iter([sp.TimeoutExpired("powershell.exe", 30)] * 23)

    def flaky(base_, environ=None):
        try:
            next(outcomes)
        except StopIteration:
            return None                                  # réponse sûre : « personne »
        return up.UNDETERMINED

    monkeypatch.setattr(up, "_detect_restarter", flaky)
    now = T0
    for _ in range(23):
        assert up._restarter_of(str(base), env, now) == up.UNDETERMINED
        now += up.RESTARTER_RETRY_S
    assert up._restarter_of(str(base), env, now) is None
    assert up._RESTARTER_FAILURES.get(os.path.abspath(str(base))) is None
