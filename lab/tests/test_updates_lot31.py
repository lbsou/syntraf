"""Lot 31 : plus aucun partage d'environnement Python entre releases (décision après les audits des lots 22 à 30).

Règle : une release SANS wheelhouse n'écrit jamais .python et tourne avec l'interpréteur de l'installation (celui du
superviseur) ; son contrôle de paquets compare ses exigences aux distributions réellement installées dans cet
interpréteur. Une release AVEC wheelhouse garde son venv. stage reconstruit toujours (aucune réutilisation), sauf refus
en lecture seule quand le dossier porte l'interpréteur en cours ou celui qu'une release conservée note (hôtes déjà
déployés) ; _clean ne supprime pas une release dont le venv est noté par une release conservée.

Les 20 tests échouent sur HEAD (git archive HEAD + ce fichier) ; le scénario de l'audit 30 y échoue parce que A, jugée
intacte (marqueur), était réutilisée au lieu d'être refusée."""
import json
import os
import sys
from pathlib import Path

import pytest

HERE = str(Path(__file__).resolve().parent)
REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from lib import st_updater as up  # noqa: E402
from test_supervisor_lot23 import OLD  # noqa: E402
from test_updates_lot27 import make_archive, make_base, mk_release, snapshot, stage_from, venv_python  # noqa: E402
from test_updates_lot29 import fake_run, pip_calls  # noqa: E402

try:   # le canal de mise à jour demande les dépendances de SYNTRAF (image du lab) : sans elles, son module se saute
    import test_update_channel as channel
except (ImportError, pytest.skip.Exception):
    channel = None
if channel is not None:
    server_release, keys = channel.server_release, channel.keys   # fixtures réutilisées telles quelles


def confirmed(base, current, previous=None):
    up._write_state(str(base), {"current": current, "previous": previous, "pending": None, "failed": []})


class FakeProcess:
    def __init__(self, exe):
        self._exe = exe

    def exe(self):
        return self._exe


# ================================================================== 1. sans wheelhouse : aucun .python, python de l'installation

def test_a_release_without_wheelhouse_installed_from_a_venv_release_writes_no_python_and_runs_with_the_installation(tmp_path):
    """A (venv) installe B (sans wheelhouse, exige « psutil », que l'installation a) depuis l'enfant qui tourne avec le venv
    de A. Avant : B notait le venv de A (.python), donc dépendait d'une autre release (audits R1, P1, P2). Maintenant : pas
    de .python ; le superviseur, ancien (0.45.46) ou actuel, lance son propre interpréteur."""
    base = make_base(tmp_path)
    mk_release(base, "A", wheelhouse=True, venv="real")
    confirmed(base, "A")
    apy = venv_python(base, "A")
    path, sha = make_archive(tmp_path, "B", requirements="psutil\n")
    out = stage_from(apy, base, path, sha, "B")
    assert "STAGE-OK" in out, out
    assert not (base / "releases" / "B" / ".python").exists()
    up.confirm(str(base), "B")
    for name, supervisor in (("0.45.46", OLD), ("actuel", up)):
        chosen = supervisor.choose(str(base))
        assert chosen.release_id == "B", name
        assert chosen.python == sys.executable, name                  # l'interpréteur de l'installation, pas le venv de A
        assert up._release_of(str(base), chosen.python) is None, name   # hors de releases/ : pas un venv de release


def test_the_packages_are_compared_with_the_installation_interpreter_not_the_running_venv(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    mk_release(base, "A", wheelhouse=True, venv="real")
    confirmed(base, "A")
    running = str(venv_python(base, "A"))
    installation = str(tmp_path / "python-installation")
    Path(installation).write_text("x")
    monkeypatch.setattr(up.sys, "executable", running)                # l'enfant de A tourne avec le venv de A
    monkeypatch.setattr(up, "_supervisor_process", lambda b: FakeProcess(installation))
    asked = []
    monkeypatch.setattr(up, "_installed_distributions", lambda python: asked.append(python) or {"newpkg": "1.0"})
    path, sha = make_archive(tmp_path, "B", requirements="newpkg==1.0\n")
    up.stage(str(base), path, sha, "B", running)
    assert asked == [installation]


def test_the_child_already_running_on_the_installation_interpreter_is_asked_itself(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    mk_release(base, "A")
    confirmed(base, "A")
    asked = []
    monkeypatch.setattr(up, "_installed_distributions", lambda python: asked.append(python) or {"newpkg": "1.0"})
    path, sha = make_archive(tmp_path, "B", requirements="newpkg==1.0\n")
    up.stage(str(base), path, sha, "B", sys.executable)
    assert asked == [sys.executable]


def test_a_release_without_requirements_needs_no_listing_of_the_installation(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    confirmed(base, "R0")
    monkeypatch.setattr(up, "_installed_distributions", lambda python: pytest.fail("rien à comparer"))
    monkeypatch.setattr(up, "_base_python", lambda b: pytest.fail("rien à comparer"))
    path, sha = make_archive(tmp_path, "B")
    up.stage(str(base), path, sha, "B", sys.executable)


@pytest.mark.parametrize("line,name,version", [
    ("psutil==7.2.2", "psutil", "7.2.2"),
    ("Typing_Extensions==4.0  # commentaire", "typing-extensions", "4.0"),
    ("toml", "toml", None),
    ("cryptography>=3,<51", "cryptography", None),
    ("requests[socks]==2.0", "requests", "2.0"),
])
def test_requirements_are_read_as_normalized_name_and_pinned_version(tmp_path, line, name, version):
    (tmp_path / "requirements_client.txt").write_text(f"# en-tête\n\n{line}\n", encoding="utf-8")
    assert up._requirements(str(tmp_path)) == {name: version}


# ================================================== 2. exigence absente de l'installation : refus, rien ne change

@pytest.mark.parametrize("requirements,expected", [
    ("paquet-absent-lot31==1.0\n", "paquet-absent-lot31==1.0"),
    ("psutil==0.0.1\n", "psutil==0.0.1 (installed: "),                 # présent, mais dans une autre version
    ("psutil\npaquet-absent-lot31\n", "paquet-absent-lot31"),
])
def test_a_requirement_the_installation_lacks_refuses_the_release_and_changes_nothing(tmp_path, requirements, expected):
    base = make_base(tmp_path)
    mk_release(base, "A", wheelhouse=True, venv="real")
    confirmed(base, "A")
    before_files, before_names = snapshot(base / "releases"), sorted(os.listdir(base / "releases"))
    path, sha = make_archive(tmp_path, "B", requirements=requirements)
    with pytest.raises(up.UpdateError, match="wheelhouse") as err:
        up.stage(str(base), path, sha, "B", sys.executable)            # vrai interpréteur, vraie liste de paquets
    assert expected in str(err.value) and "installation" in str(err.value)
    assert snapshot(base / "releases") == before_files and sorted(os.listdir(base / "releases")) == before_names
    state = up.read_state(str(base))
    assert (state["current"], state["pending"], state["failed"]) == ("A", None, [])


def test_an_installation_python_that_cannot_be_found_refuses_with_a_reason(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    confirmed(base, "R0")
    monkeypatch.setattr(up, "_base_python", lambda b: None)
    path, sha = make_archive(tmp_path, "B", requirements="psutil\n")
    with pytest.raises(up.UpdateError, match="cannot be found") as err:
        up.stage(str(base), path, sha, "B", sys.executable)
    assert "wheelhouse" in str(err.value)
    assert not (base / "releases" / "B").exists() and up.read_state(str(base))["current"] == "R0"


def test_an_installation_python_that_cannot_list_its_packages_refuses_with_a_reason(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    confirmed(base, "R0")
    broken = tmp_path / "python-casse"
    broken.write_text("pas un exécutable")                              # OSError au lancement, sous Windows comme sous Linux
    path, sha = make_archive(tmp_path, "B", requirements="psutil\n")
    monkeypatch.setattr(up, "_base_python", lambda b: str(broken))
    with pytest.raises(up.UpdateError, match="cannot list its packages"):
        up.stage(str(base), path, sha, "B", sys.executable)
    assert not (base / "releases" / "B").exists()


@pytest.mark.skipif(channel is None, reason="dépendances de SYNTRAF absentes (image du lab)")
def test_the_refusal_reaches_the_server_as_a_failed_status_and_the_probe_stays_on_its_release(server_release, keys,
                                                                                               monkeypatch):
    info, client = server_release
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setattr(up, "_installed_distributions", lambda python: {})   # l'installation n'a pas « toml »
    statuses = channel.relay(monkeypatch)
    channel.st_mesh.client_command_update(keys[1], "client-side", channel.update_command(info, keys[0]))
    assert [s["STATE"] for s in statuses] == ["FAILED"] and "wheelhouse" in statuses[0]["MESSAGE"]
    assert "toml" in statuses[0]["MESSAGE"]
    assert up.read_state(str(client))["current"] is None
    assert not (client / "releases" / info["id"]).exists()


# ====================================== 3. hôtes déjà déployés : refus en lecture seule quand un interpréteur est en usage

def test_the_audit_30_scenario_a_release_whose_venv_is_noted_by_the_confirmed_one_is_refused_and_the_probe_goes_on(tmp_path):
    """A (avec wheelhouse, installée avant le marqueur : aucun marqueur n'existe plus) ; B (installée par une ancienne
    version) note le venv de A et tourne ; le serveur repousse A depuis l'enfant de B. Refus, sans rien supprimer, à chaque
    essai, avec ou sans force ; la sonde continue sur B avec un python qui existe, pour le superviseur 0.45.46 comme l'actuel."""
    base = make_base(tmp_path)
    a = mk_release(base, "A", wheelhouse=True, venv="real")
    apy = venv_python(base, "A")
    mk_release(base, "B", noted=apy)
    up._write_state(str(base), {"current": "B", "previous": "A", "pending": None, "failed": []})
    path, sha = make_archive(tmp_path, "A", wheelhouse=True)
    before, state = snapshot(base / "releases"), up.read_state(str(base))
    for _ in range(2):
        out = stage_from(apy, base, path, sha, "A")                      # l'enfant de B tourne avec ce venv
        assert "STAGE-FAILED" in out and "used by" in out, out
    with pytest.raises(up.UpdateError, match="used by"):
        up.stage(str(base), path, sha, "A", str(apy), force=True)
    assert snapshot(base / "releases") == before and up.read_state(str(base)) == state
    assert (a / "venv" / "pyvenv.cfg").is_file()
    for supervisor in (OLD, up):
        chosen = supervisor.choose(str(base))
        assert chosen.release_id == "B" and chosen.python == str(apy) and os.path.isfile(chosen.python)


# ========================================================= 4. re-stage : toujours reconstruite, sauf refus

@pytest.mark.parametrize("wheelhouse", [False, True])
def test_a_release_restaged_that_nothing_refers_to_is_rebuilt_not_reused(tmp_path, monkeypatch, wheelhouse):
    base = make_base(tmp_path)
    mk_release(base, "R0")
    confirmed(base, "R0")
    d = mk_release(base, "A", wheelhouse=wheelhouse, venv="real" if wheelhouse else None)
    if wheelhouse:
        (d / "venv" / ".syntraf-installed").write_text("")             # ce que l'ancien code jugeait « intact »
    (d / "reste").write_text("présent")
    calls = []
    monkeypatch.setattr(up, "_run", fake_run(calls))
    path, sha = make_archive(tmp_path, "A", wheelhouse=wheelhouse)
    assert up.stage(str(base), path, sha, "A", sys.executable) == str(d)
    assert not (d / "reste").exists()
    assert (d / "syntraf.py").read_text() == "print('archive')\n"
    assert len(pip_calls(calls)) == (1 if wheelhouse else 0)
    assert not (d / ".python").exists()
    state = up.read_state(str(base))
    assert (state["current"], state["previous"], state["pending"]["id"]) == ("A", "R0", "A")


# ====================================================== 5. relève du superviseur : la cause dans le message

def _powershell_down(tmp_path, monkeypatch):
    from test_supervisor_lot23 import child_env, make_install
    import test_supervisor_lot23 as l23
    base = make_install(tmp_path)
    env = child_env(base, **{l23.ENV_RESTARTER: None})
    monkeypatch.setattr(up.os, "name", "nt")
    for name in ("_RESTARTERS", "_RESTARTER_RETRY", "_RESTARTER_FAILURES"):
        monkeypatch.setattr(up, name, {})
    monkeypatch.setattr(up, "_POWERSHELL_GAVE_UP", set())
    monkeypatch.setattr(up, "_UPGRADE_NOTES", set())
    return base, env


def test_the_no_restarter_message_names_powershell_when_it_is_the_cause(tmp_path, monkeypatch, caplog):
    import subprocess as sp
    from test_supervisor_lot23 import T0, upgrade
    base, env = _powershell_down(tmp_path, monkeypatch)

    def always_timeout(script, timeout=30, env=None):
        raise sp.TimeoutExpired("powershell.exe", timeout)

    monkeypatch.setattr(up, "_powershell", always_timeout)
    caplog.set_level("INFO")
    for tick in range(up.RESTARTER_MAX_FAILURES + 3):
        upgrade(base, now=T0 + 10_000 + up.RESTARTER_RETRY_S * tick, environ=env)
    notes = [r.getMessage() for r in caplog.records if "REINSTALLATION NEEDED" in r.getMessage()]
    assert len(notes) == 1 and "POWERSHELL" in notes[0] and "NOTHING WOULD RESTART IT" not in notes[0]


def test_the_no_restarter_message_stays_when_there_is_really_no_task(tmp_path, monkeypatch, caplog):
    import types
    from test_supervisor_lot23 import T0, upgrade
    base, env = _powershell_down(tmp_path, monkeypatch)
    monkeypatch.setattr(up, "_powershell", lambda script, timeout=30, env=None: types.SimpleNamespace(
        returncode=0, stderr="", stdout=json.dumps([{"Name": "x", "Execute": "C:\\x.exe"}])))
    caplog.set_level("INFO")
    upgrade(base, now=T0 + 10_000, environ=env)
    notes = [r.getMessage() for r in caplog.records if "REINSTALLATION NEEDED" in r.getMessage()]
    assert len(notes) == 1 and "NOTHING WOULD RESTART IT" in notes[0] and "POWERSHELL" not in notes[0]


def test_a_package_updated_apart_on_the_host_does_not_block_a_release_that_keeps_the_same_requirement(tmp_path, monkeypatch):
    """cryptography mis à jour séparément sur l'hôte (correctif de sécurité) : la release ne change pas l'exigence,
    elle ne doit pas être refusée ; une release qui CHANGE l'exigence vers une version absente l'est toujours."""
    base = tmp_path / "app"
    release = tmp_path / "rel"
    for d in (base, release):
        d.mkdir()
    (base / "requirements_client.txt").write_text("cryptography==50.0.2\n")
    monkeypatch.setattr(up, "_base_python", lambda b: "python-of-the-installation")
    monkeypatch.setattr(up, "_installed_distributions", lambda py: {"cryptography": "50.0.9"})
    (release / "requirements_client.txt").write_text("cryptography==50.0.2\n")
    up._check_installation_packages(str(release), str(base))  # même exigence que l'installation : accepté
    (release / "requirements_client.txt").write_text("cryptography==51.0.0\n")
    with pytest.raises(up.UpdateError):
        up._check_installation_packages(str(release), str(base))
