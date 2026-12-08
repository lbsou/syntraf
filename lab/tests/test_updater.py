"""Mise à jour d'un client (lib/st_updater.py) : installation d'une release à côté de la version en place, choix de
la version à démarrer, confirmation, retour arrière. Module sans dépendance : tourne dans lab/.venv.
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_release as rel  # noqa: E402
from lib import st_updater as up  # noqa: E402


def tree(root, files):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


@pytest.fixture
def base(tmp_path):
    """Installation en place du client (première installation, faite à la main)."""
    return tree(tmp_path / "base", {"syntraf.py": "print('v1')\n", "lib/st_x.py": "X = 1\n",
                                    "requirements_client.txt": "toml==0.10.2\n"})


@pytest.fixture(autouse=True)
def installation_packages(monkeypatch):
    """Paquets de l'interpréteur de l'installation (sans wheelhouse, la release tourne avec lui) : fixes, pas ceux de la
    machine qui lance les tests."""
    monkeypatch.setattr(up, "_installed_distributions", lambda python: {"toml": "0.10.2", "scapy": "2.8.0"})


def release(tmp_path, files=None):
    src = tree(tmp_path / "release_src", dict({"syntraf.py": "print('v2')\n", "lib/st_x.py": "X = 2\n",
                                               "requirements_client.txt": "toml==0.10.2\n"}, **(files or {})))
    return rel.build(str(src), str(tmp_path / "dist"), "0.46")


def test_staging_installs_the_release_beside_the_current_one(base, tmp_path):
    info = release(tmp_path)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").read_text() == "print('v2')\n"
    state = up.read_state(str(base))
    assert state["current"] == info["id"] and state["previous"] is None
    assert state["pending"]["id"] == info["id"] and state["pending"]["attempts"] == 0
    assert (base / "syntraf.py").read_text() == "print('v1')\n"  # la version en place n'est pas touchée


def test_a_corrupted_download_is_refused(base, tmp_path):
    info = release(tmp_path)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], "0" * 64, info["id"], python=sys.executable)
    assert up.read_state(str(base))["current"] is None


def test_a_release_asking_what_the_installation_has_needs_no_wheelhouse(tmp_path):
    # l'interpréteur de l'installation a déjà tout ce que la release demande : elle s'installe
    base = tree(tmp_path / "base2", {"syntraf.py": "print('v1')\n", "lib/st_x.py": "X = 1\n",
                                     "requirements_client.txt": "toml==0.10.2\n# commentaire\nscapy==2.8.0\n"})
    info = release(tmp_path, {"requirements_client.txt": "toml==0.10.2\n"})
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").read_text() == "print('v2')\n"


def test_changed_requirements_without_wheelhouse_are_refused(base, tmp_path):
    info = release(tmp_path, {"requirements_client.txt": "toml==0.10.2\nnewdep==1.0\n"})
    with pytest.raises(up.UpdateError) as err:
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert "wheelhouse" in str(err.value)


def test_a_wheelhouse_gets_its_own_venv_installed_offline(base, tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        if cmd[1:3] == ["-m", "venv"]:  # comme python -m venv : l'interpréteur du venv apparaît
            exe = Path(cmd[3], "Scripts", "python.exe") if os.name == "nt" else Path(cmd[3], "bin", "python")
            exe.parent.mkdir(parents=True)
            exe.write_text("")
    monkeypatch.setattr(up, "_run", fake_run)
    info = release(tmp_path, {"requirements_client.txt": "toml==0.10.2\nnewdep==1.0\n",
                              "wheelhouse/newdep-1.0-py3-none-any.whl": "wheel"})
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert calls[0][1:4] == ["-m", "venv", os.path.join(path, "venv")]
    assert "--no-index" in calls[1] and "--find-links" in calls[1]
    assert up.release_python(path).startswith(os.path.join(path, "venv"))


def test_choose_runs_the_current_release_and_counts_attempts(base, tmp_path):
    info = release(tmp_path)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    choice = up.choose(str(base), now=100.0)
    assert choice.release_id == info["id"] and choice.directory == path
    assert up.read_state(str(base))["pending"]["attempts"] == 1


def test_confirmed_release_stays(base, tmp_path):
    info = release(tmp_path)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.confirm(str(base), info["id"])
    assert up.read_state(str(base))["pending"] is None
    for _ in range(5):
        assert up.choose(str(base), now=1e12).release_id == info["id"]


def test_release_failing_to_confirm_is_rolled_back_after_its_attempts(base, tmp_path):
    info = release(tmp_path)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    for _ in range(up.MAX_ATTEMPTS):
        assert up.choose(str(base), now=0.0).release_id == info["id"]
    choice = up.choose(str(base), now=0.0)
    assert choice.release_id is None and choice.directory == str(base)  # retour à l'installation en place
    state = up.read_state(str(base))
    assert state["current"] is None and state["failed"][-1]["id"] == info["id"]


def test_release_not_confirmed_in_time_is_rolled_back(base, tmp_path):
    info = release(tmp_path)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.choose(str(base), now=1000.0)
    assert up.overdue(str(base), now=1000.0 + up.CONFIRM_GRACE_S + 1)
    up.rollback(str(base), reason="not confirmed in time")
    assert up.read_state(str(base))["current"] is None


def test_failed_release_is_not_retried_automatically(base, tmp_path):
    info = release(tmp_path)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.rollback(str(base), reason="test")
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable, force=True)


def test_rollback_from_a_second_release_returns_to_the_first(base, tmp_path):
    first = release(tmp_path)
    up.stage(str(base), first["path"], first["sha256"], first["id"], python=sys.executable)
    up.confirm(str(base), first["id"])
    second = release(tmp_path / "b", {"lib/st_x.py": "X = 3\n"})
    up.stage(str(base), second["path"], second["sha256"], second["id"], python=sys.executable)
    up.rollback(str(base), reason="test")
    assert up.read_state(str(base))["current"] == first["id"]


def test_old_releases_are_cleaned_but_current_and_previous_stay(base, tmp_path, monkeypatch):
    monkeypatch.setattr(up, "KEEP_RELEASES", 2)
    ids = []
    for i in range(4):
        info = release(tmp_path / str(i), {"lib/st_x.py": f"X = {i}\n"})
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
        up.confirm(str(base), info["id"])
        ids.append(info["id"])
    kept = sorted(d for d in os.listdir(base / "releases") if d != up.STATE_FILE)
    assert sorted(ids[-2:]) == kept


# ------------------------------------------------------------------- supervision, avec de vrais sous-processus

REPO = str(Path(__file__).resolve().parents[2])
CONFIRM = ("import os, sys; sys.path.insert(0, {repo!r}); from lib import st_updater as u; "
           "u.confirm(os.environ[u.ENV_BASE], os.environ[u.ENV_RELEASE])\n").format(repo=REPO)


def test_supervise_restarts_on_request_then_returns_the_exit_code(base, monkeypatch):
    monkeypatch.setattr(up, "MAX_ATTEMPTS", 3)
    (base / "syntraf.py").write_text(f"import os, sys\nm = {str(base / 'marker')!r}\n"
                                     "if not os.path.exists(m):\n    open(m, 'w').close()\n    sys.exit(75)\nsys.exit(0)\n")
    assert up.supervise(str(base), [], poll_s=0.05) == 0
    assert (base / "marker").exists()


def test_supervise_rolls_back_a_release_that_crashes_before_confirming(base, tmp_path):
    (base / "syntraf.py").write_text("import sys; sys.exit(0)\n")
    info = release(tmp_path, {"syntraf.py": "import sys; sys.exit(1)\n"})
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert up.supervise(str(base), [], poll_s=0.05) == 0          # l'installation en place a repris la main
    state = up.read_state(str(base))
    assert state["current"] is None and state["failed"][-1]["id"] == info["id"]


def test_supervise_keeps_a_release_that_confirms(base, tmp_path):
    info = release(tmp_path, {"syntraf.py": CONFIRM})
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert up.supervise(str(base), [], poll_s=0.05) == 0
    state = up.read_state(str(base))
    assert state["current"] == info["id"] and state["pending"] is None


def test_supervise_restarts_a_version_that_crashes_after_confirming(base, monkeypatch):
    # B224 (production, 2026-12-07) : la sonde confirmée a planté (exception, code 1) ; le superviseur sortait avec le
    # même code et la tâche planifiée Windows ne relance pas une tâche sortie en erreur : sonde arrêtée pour de bon
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    marker = base / "crashed_once"
    (base / "syntraf.py").write_text(f"import os, sys\nm = {str(marker)!r}\n"
                                     "if not os.path.exists(m):\n    open(m, 'w').close()\n    sys.exit(1)\nsys.exit(0)\n")
    assert up.supervise(str(base), [], poll_s=0.05) == 0          # relancée après le plantage, puis arrêt voulu
    assert marker.exists()


@pytest.mark.parametrize("code", [2, 78])   # arguments refusés (argparse), configuration refusée (EXIT_CONFIG)
def test_supervise_does_not_restart_a_deliberate_stop(base, monkeypatch, code):
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    starts = base / "starts"
    (base / "syntraf.py").write_text(f"import sys\nopen({str(starts)!r}, 'a').write('x')\nsys.exit({code})\n")
    assert up.EXIT_CONFIG == 78
    assert up.supervise(str(base), [], poll_s=0.05) == code
    assert starts.read_text() == "x"


CRASH_ONCE = "import os, sys\nm = {m!r}\nif not os.path.exists(m):\n    open(m, 'w').close()\n    sys.exit(1)\nsys.exit(0)\n"


def test_the_supervisor_writes_its_own_log_beside_syntraf(base, tmp_path, monkeypatch):
    # B230 : sous la tâche planifiée, stderr n'est lu par personne ; une boucle de plantages était invisible
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    (base / "syntraf.py").write_text(CRASH_ONCE.format(m=str(base / "crashed_once")))
    logs = tmp_path / "logs"
    handlers = list(up.log.handlers)
    assert up.supervise(str(base), ["-c", "x.toml", "-l", str(logs)], poll_s=0.05) == 0
    text = (logs / up.SUPERVISOR_LOG).read_text(encoding="utf-8")
    assert "stopped with code 1" in text and f"supervisor {up.SUPERVISOR_VERSION}" in text.lower(), text
    assert up.log.handlers == handlers                                 # rien ne reste accroché après la sortie


def test_a_state_error_does_not_kill_the_supervisor(base, monkeypatch):
    # B231 : une OSError d'état (disque plein, antivirus) juste après le plantage de l'enfant arrêtait le superviseur
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    marker = base / "crashed_once"
    (base / "syntraf.py").write_text(CRASH_ONCE.format(m=str(marker)))
    real, failures = up.choose, []

    def flaky(b, *a, **k):   # le choix de la version à relancer, après le plantage, échoue une fois
        if marker.exists() and not failures:
            failures.append(1)
            raise OSError(28, "No space left on device")
        return real(b, *a, **k)
    monkeypatch.setattr(up, "choose", flaky)
    assert up.supervise(str(base), [], poll_s=0.05) == 0
    assert failures == [1]


def confirmed_release(base, tmp_path, code, starts):
    """Release installée et confirmée dont syntraf.py note chaque démarrage puis sort avec CODE."""
    info = release(tmp_path, {"syntraf.py": f"import sys\nopen({str(starts)!r}, 'a').write('x')\nsys.exit({code})\n"})
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.confirm(str(base), info["id"])
    (base / "syntraf.py").write_text("import sys; sys.exit(0)\n")     # la version d'avant s'arrête normalement
    return info["id"]


def test_a_confirmed_release_that_keeps_crashing_is_rolled_back(base, tmp_path, monkeypatch):
    # B232 : relancée sans fin (300 s au plus), jamais rendue à la version précédente
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    starts = tmp_path / "starts"
    rid = confirmed_release(base, tmp_path, 1, starts)
    assert up.supervise(str(base), [], poll_s=0.05) == 0               # la version d'avant a repris la main
    assert len(starts.read_text()) == up.CRASH_ROLLBACK_AFTER
    state = up.read_state(str(base))
    assert state["current"] is None and state["failed"][-1]["id"] == rid
    assert "crashed" in state["failed"][-1]["reason"]


def test_a_temporary_refusal_is_retried_but_never_rolls_back(base, tmp_path, monkeypatch):
    # configuration illisible, instance déjà en marche : la release n'y est pour rien
    monkeypatch.setattr(up, "CRASH_RESTART_MIN_S", 0)
    starts = tmp_path / "starts"
    info = release(tmp_path, {"syntraf.py": f"import sys\np = {str(starts)!r}\nopen(p, 'a').write('x')\n"
                                            f"sys.exit({up.EXIT_RETRY_LATER} if len(open(p).read()) <= "
                                            f"{up.CRASH_ROLLBACK_AFTER + 1} else 0)\n"})
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    up.confirm(str(base), info["id"])
    assert up.EXIT_RETRY_LATER not in up.DELIBERATE_EXITS
    assert up.supervise(str(base), [], poll_s=0.05) == 0
    assert len(starts.read_text()) == up.CRASH_ROLLBACK_AFTER + 2
    assert up.read_state(str(base))["current"] == info["id"]


def test_crash_restart_delay_grows_and_resets_after_a_stable_run():
    first = up.crash_restart_delay(None, ran_s=1)
    assert first == up.CRASH_RESTART_MIN_S
    assert up.crash_restart_delay(first, ran_s=1) == min(2 * first, up.CRASH_RESTART_MAX_S)
    assert up.crash_restart_delay(up.CRASH_RESTART_MAX_S, ran_s=1) == up.CRASH_RESTART_MAX_S
    assert up.crash_restart_delay(up.CRASH_RESTART_MAX_S, ran_s=up.CRASH_STABLE_S) == up.CRASH_RESTART_MIN_S


def test_restart_request_stops_the_running_version_and_starts_the_new_one(base):
    import threading
    marker = base / "started_once"
    (base / "syntraf.py").write_text(
        f"import os, sys, time\nm = {str(marker)!r}\n"
        "if os.path.exists(m):\n    sys.exit(0)\nopen(m, 'w').close()\n"
        # comme syntraf.py (start_stop_watcher) : l'enfant, sans console sous Windows, s'arrête au fichier d'arrêt
        "stop = os.environ.get('SYNTRAF_STOP_FILE')\nend = time.time() + 60\n"
        "while time.time() < end and not (stop and os.path.exists(stop)):\n    time.sleep(0.05)\n")
    def restart_once_started():  # quand la première version tourne vraiment (pas un délai fixe : machine chargée)
        import time
        deadline = time.time() + 30
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.05)
        up.request_restart(str(base))
    threading.Thread(target=restart_once_started, daemon=True).start()
    t0 = __import__("time").time()
    assert up.supervise(str(base), [], poll_s=0.1) == 0
    assert __import__("time").time() - t0 < 30 and marker.exists()
    assert up.read_state(str(base)).get("restart") is not True
