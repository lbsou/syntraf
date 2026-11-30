"""Lot 21 : chaîne de mise à jour (superviseur, état, installation, GitHub). Chaque test échoue sur le code d'avant le
lot ; ils n'exigent ni réseau ni Docker (les cas propres à Windows sont ignorés ailleurs)."""
import io
import json
import logging
import os
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
from pathlib import Path

import pytest

REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
from lib import st_github_update as gu  # noqa: E402
from lib import st_release  # noqa: E402
from lib import st_updater as up  # noqa: E402


# ------------------------------------------------------------------------------------------------------ outils

def make_archive(folder, rid, wheel=False):
    path = os.path.join(str(folder), f"{rid}.tar.gz")
    with tarfile.open(path, "w:gz") as t:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        add("syntraf.py", b"print(1)\n")
        add("requirements_client.txt", b"")
        add("manifest.json", json.dumps({"id": rid, "version": "1", "has_wheelhouse": wheel}).encode())
    return path, st_release.file_sha256(path)


def stage(base, rid, python=sys.executable, **kw):
    path, sha = make_archive(os.path.dirname(str(base)), rid)
    return up.stage(str(base), path, sha, rid, python, **kw)


def age(base, name, seconds):
    path = os.path.join(str(base), "releases", name)
    t = time.time() - seconds
    os.utime(path, (t, t))


def mk_release(base, rid, body="", python_note=None):
    d = os.path.join(str(base), "releases", rid)
    os.makedirs(d)
    Path(d, "syntraf.py").write_text(textwrap.dedent(body))
    if python_note:
        Path(d, ".python").write_text(python_note)
    return d


@pytest.fixture
def base(tmp_path):
    path = tmp_path / "base"
    path.mkdir()
    return path


# ------------------------------------------------------------------------- 1. python d'une release disparue

def test_python_of_deleted_release(base):
    """Une release sans wheelhouse note le python du processus qui l'a installée : ce peut être le venv d'une
    release nettoyée depuis ; il ne doit plus être choisi."""
    d = mk_release(base, "B", python_note=str(base / "releases" / "A" / "venv" / "bin" / "python"))
    assert up.release_python(d) == sys.executable
    up._write_state(str(base), {"current": "B", "previous": None, "pending": None, "failed": []})
    assert os.path.exists(up.choose(str(base)).python)


def test_python_noted_and_present_is_kept(base, tmp_path):
    other = tmp_path / "python-ailleurs"
    other.write_text("x")
    d = mk_release(base, "B", python_note=str(other))
    assert up.release_python(d) == str(other)


def test_supervise_survives_a_release_that_cannot_be_launched(base, monkeypatch, capsys):
    """Un lancement qui échoue (FileNotFoundError, droits) compte comme un démarrage raté : retour arrière."""
    mk_release(base, "A", "import sys; sys.exit(0)\n")
    mk_release(base, "B", "import sys; sys.exit(0)\n")
    up._write_state(str(base), {"current": "B", "previous": "A", "failed": [],
                                "pending": {"id": "B", "since": None, "attempts": 0}})
    real, launched = up._start, []

    def start(cmd, env):
        launched.append(env[up.ENV_RELEASE])
        if env[up.ENV_RELEASE] == "B":
            raise FileNotFoundError(2, "no such file", cmd[0])
        return real(cmd, env)
    monkeypatch.setattr(up, "_start", start)
    assert up.supervise(str(base), [], poll_s=0.05) == 0
    assert launched == ["B"] * up.MAX_ATTEMPTS + ["A"]
    state = up.read_state(str(base))
    assert state["current"] == "A" and state["failed"][-1]["id"] == "B"


def test_supervise_returns_when_the_base_itself_cannot_be_launched(base, monkeypatch):
    (base / "syntraf.py").write_text("")

    def start(cmd, env):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(up, "_start", start)
    assert up.supervise(str(base), [], poll_s=0.05) != 0


# ---------------------------------------------------------------------------------------- 2. state.json, Windows

def test_win_read_during_replace(base, monkeypatch):
    """Windows : os.replace contre une lecture en cours lève PermissionError, en lecture comme en écriture."""
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    real_replace, calls = os.replace, {"n": 0}

    def replace(src, dst):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise PermissionError(13, "sharing violation")
        return real_replace(src, dst)
    monkeypatch.setattr(up.os, "replace", replace)
    up._write_state(str(base), {"current": "B", "previous": None, "pending": None, "failed": []})
    monkeypatch.undo()
    assert up.read_state(str(base))["current"] == "B"
    assert not [n for n in os.listdir(base / "releases") if n.endswith(".tmp")]


def test_write_state_gives_up_cleanly(base, monkeypatch):
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    monkeypatch.setattr(up.os, "replace", lambda s, d: (_ for _ in ()).throw(PermissionError(13, "locked")))
    with pytest.raises(PermissionError):
        up._write_state(str(base), {"current": "B"})
    monkeypatch.undo()
    assert not [n for n in os.listdir(base / "releases") if n.endswith(".tmp")]
    assert up.read_state(str(base))["current"] == "A"


def test_read_state_retries_a_locked_file(base, monkeypatch):
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    real_open, calls = open, {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise PermissionError(13, "sharing violation")
        return real_open(*a, **k)
    monkeypatch.setattr(up, "open", flaky, raising=False)
    assert up.read_state(str(base))["current"] == "A"


def test_supervise_poll_survives_an_unreadable_state(base, monkeypatch):
    """Un état illisible un instant ne tue pas le superviseur : le sondage suivant le relit."""
    (base / "syntraf.py").write_text("import time; time.sleep(0.6)\n")
    real, n = up.read_state, {"n": 0}

    def read(b):
        n["n"] += 1
        if n["n"] == 3:
            raise PermissionError(13, "locked")
        return real(b)
    monkeypatch.setattr(up, "read_state", read)
    assert up.supervise(str(base), [], poll_s=0.1) == 0
    assert n["n"] > 3


# ------------------------------------------------------------------------------------ 3. state.json inhabituel

@pytest.mark.parametrize("content", ["", '{"current": "A"', "[]", "null", '{"current":"A","failed":null}',
                                     '{"current":"A","pending":{"id":"A"}}', '{"current":"A","failed":["x"]}',
                                     '{"current":"A","pending":"A"}', '{"current":["A"]}'])
def test_odd_state(base, content):
    mk_release(base, "A")
    (base / "releases" / "state.json").write_text(content)
    state = up.read_state(str(base))
    assert isinstance(state["failed"], list) and all(isinstance(f, dict) for f in state["failed"])
    choice = up.choose(str(base))          # ne lève pas
    assert choice.release_id in (None, "A")
    stage(base, "N")                       # ni l'installation ni la confirmation
    assert up.confirm(str(base), "N")
    up.rollback(str(base), "essai")


def test_pending_without_attempts_is_counted(base):
    mk_release(base, "A")
    (base / "releases" / "state.json").write_text('{"current":"A","pending":{"id":"A"}}')
    assert up.choose(str(base)).release_id == "A"
    assert up.read_state(str(base))["pending"]["attempts"] == 1


@pytest.mark.parametrize("content", ["", '{"current": "A"'])
def test_unreadable_state_is_logged(base, content, caplog):
    (base / "releases").mkdir()
    (base / "releases" / "state.json").write_text(content)
    with caplog.at_level(logging.WARNING):
        assert up.read_state(str(base))["current"] is None
    assert "state.json" in caplog.text


def test_state_of_0_45_4x_is_read_unchanged(base):
    state = {"current": "C", "previous": "B", "restart": True,
             "pending": {"id": "C", "since": 1700000000.5, "attempts": 2},
             "failed": [{"id": "X", "reason": "not confirmed after 3 starts", "at": 1699999999.0}]}
    up._write_state(str(base), state)
    assert up.read_state(str(base)) == state


# --------------------------------------------------------------------------------------- 4. confirmation serveur

def test_server_confirm_oneshot(base, tmp_path, monkeypatch):
    """Un échec d'écriture une fois ne doit pas laisser la release « en attente » pour toujours."""
    import syntraf
    from lib.st_global import DefaultValues
    up._write_state(str(base), {"current": "R", "previous": "P", "failed": [],
                                "pending": {"id": "R", "since": 1, "attempts": 1}})
    monkeypatch.setenv("SYNTRAF_RELEASE_ID", "R")
    monkeypatch.setattr(DefaultValues, "SYNTRAF_INSTALL_DIR", base)
    monkeypatch.setattr(syntraf, "_SERVER_STARTED_AT", time.time() - 120)
    monkeypatch.setattr(syntraf, "_RELEASE_CONFIRMED", [])
    monkeypatch.setattr(gu.CHECKER, "maybe", lambda *a, **k: False)
    real, n = up._write_state, {"n": 0}

    def flaky(b, s):
        n["n"] += 1
        if n["n"] == 1:
            raise PermissionError(13, "sharing violation")
        return real(b, s)
    monkeypatch.setattr(up, "_write_state", flaky)
    for _ in range(3):
        syntraf.server_update_tick({})
    assert up.read_state(str(base))["pending"] is None


# ------------------------------------------------------------------------------- 5. previous jamais confirmée

def test_rollback_to_unconfirmed_previous(base):
    """B jamais confirmée puis C poussée : si C échoue, on revient à la dernière confirmée, pas à B."""
    mk_release(base, "A")
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    stage(base, "B")
    stage(base, "C")
    up.rollback(str(base), "C crashes")
    state = up.read_state(str(base))
    assert state["current"] == "A" and state["pending"] is None


def test_previous_moves_on_once_the_release_is_confirmed(base):
    mk_release(base, "A")
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    stage(base, "B")
    up.confirm(str(base), "B")
    stage(base, "C")
    assert up.read_state(str(base))["previous"] == "B"


# ------------------------------------------------------------------------------------------ 6. orphelins, cache

def test_orphans_kept(base):
    """Restes d'un arrêt brutal : retirés, sauf ceux d'une opération en cours (récents)."""
    r = base / "releases"
    r.mkdir()
    old = {"Z.tmp": "dir", "download-Z.tar.gz": "file", ".state-abc.tmp": "file"}
    for name, kind in old.items():
        (r / name).mkdir() if kind == "dir" else (r / name).write_text("x")
    (r / "Z.tmp" / "big").write_text("x")
    (r / "Y.tmp").mkdir()
    (r / "download-Y.tar.gz").write_text("x")
    (r / ".state-new.tmp").write_text("{")
    for name in old:
        age(base, name, 2 * 3600)
    for rid in "ABC":
        stage(base, rid)
    names = set(os.listdir(r))
    assert not names & set(old)
    assert {"Y.tmp", "download-Y.tar.gz", ".state-new.tmp"} <= names


def test_clean_removes_dist_cache(base):
    """releases/dist est le cache d'archives du serveur (st_release.builtin) : jamais nettoyé."""
    r = base / "releases"
    (r / "dist").mkdir(parents=True)
    (r / "dist" / "syntraf-X.tar.gz").write_text("x")
    age(base, "dist", 1000)
    for rid in "ABCDE":
        stage(base, rid)
        age(base, rid, 100)
    assert (r / "dist" / "syntraf-X.tar.gz").exists()


# --------------------------------------------------------------------------------------------- 7. restart périmé

def test_stale_restart_flag_double_count(base):
    """request_restart puis sortie : le drapeau resté vrai tuait le nouvel enfant au premier sondage."""
    (base / "syntraf.py").write_text(
        f"import time\nopen({str(base / 'starts.log')!r}, 'a').write('x')\ntime.sleep(1.0)\n")
    up._write_state(str(base), {"current": None, "previous": None, "pending": None, "failed": [], "restart": True})
    assert up.supervise(str(base), [], poll_s=0.1) == 0
    assert (base / "starts.log").read_text() == "x"
    assert up.read_state(str(base))["restart"] is False


# ---------------------------------------------------------------------------- 8. arrêt propre sans console

CHILD = r"""
import os, signal, sys, time
sys.path.insert(0, {repo!r})
from lib import st_updater
log = {log!r}
def h(s, f):
    open(log, 'a').write('graceful' + chr(10)); sys.exit(0)
for name in ('SIGINT', 'SIGTERM', 'SIGBREAK'):
    if hasattr(signal, name):
        signal.signal(getattr(signal, name), h)
st_updater.start_stop_watcher(poll_s=0.05)
open(log, 'a').write('started' + chr(10))
[time.sleep(0.1) for _ in range(300)]
"""


def test_stop_file_watcher_asks_the_child_to_stop(tmp_path):
    """L'enfant surveille le fichier d'arrêt que lui désigne le superviseur : un signal qui marche sans console."""
    log, flag = tmp_path / "child.log", tmp_path / "stop.flag"
    script = tmp_path / "child.py"
    script.write_text(CHILD.format(repo=REPO, log=str(log)))
    p = subprocess.Popen([sys.executable, str(script)], env=dict(os.environ, **{up.ENV_STOP: str(flag)}))
    try:
        deadline = time.time() + 20
        while not log.exists() and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.3)
        assert log.read_text().split() == ["started"]      # pas d'arrêt tant que le fichier n'existe pas
        flag.write_text("")
        assert p.wait(20) == 0
    finally:
        if p.poll() is None:
            p.kill()
    assert log.read_text().split() == ["started", "graceful"]


def test_watcher_is_inactive_without_the_environment_variable(monkeypatch):
    monkeypatch.delenv(up.ENV_STOP, raising=False)
    assert up.start_stop_watcher() is None


DRIVER = r"""
import sys
sys.path.insert(0, {repo!r})
from lib import st_updater
sys.exit(st_updater.supervise(sys.argv[1], [], poll_s=0.2))
"""


@pytest.mark.skipif(os.name != "nt", reason="Windows : service sans console")
def test_stop_without_console_is_graceful(tmp_path):
    base = tmp_path / "base"
    for rid in "AB":
        mk_release(base, rid, CHILD.format(repo=REPO, log=str(tmp_path / f"child-{rid}.log")))
    up._write_state(str(base), {"current": "A", "previous": None, "pending": None, "failed": []})
    driver = tmp_path / "drv.py"
    driver.write_text(DRIVER.format(repo=REPO))
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP    # comme une tâche planifiée SYSTEM
    p = subprocess.Popen([sys.executable, str(driver), str(base)], creationflags=flags, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        log_a, log_b = tmp_path / "child-A.log", tmp_path / "child-B.log"
        deadline = time.time() + 30
        while not log_a.exists() and time.time() < deadline:
            time.sleep(0.1)
        time.sleep(0.5)
        state = up.read_state(str(base))
        state.update(current="B", restart=True)
        up._write_state(str(base), state)
        deadline = time.time() + 40
        while not log_b.exists() and time.time() < deadline:
            time.sleep(0.1)
        assert log_b.exists()
        assert log_a.read_text().split() == ["started", "graceful"]
    finally:
        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)


def test_stop_falls_back_to_a_forced_kill_with_bounded_waits(monkeypatch):
    """Enfant qui ne répond à rien : arrêt forcé après l'attente, sans attente infinie ni exception."""
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                         **({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
                            else {"start_new_session": True}))
    try:
        t0 = time.time()
        up._stop(p, timeout=1)
        assert p.poll() is not None and time.time() - t0 < 20
    finally:
        if p.poll() is None:
            p.kill()


# ------------------------------------------------------------------------------------------- 9. GitHub

@pytest.mark.parametrize("body", [b"null", b"[]", b"3", b'"x"', b'{"tag_name": "0.9.9", "assets": {"a": 1}}',
                                  b'{"tag_name": "0.9.9", "assets": [1, "x"]}', b'{"tag_name": {"a": 1}}'])
def test_latest_odd_json(body):
    status = gu.check(lambda url: body, "0.1")        # « ne lève jamais »
    assert isinstance(status, dict) and "available" in status


def test_a_failed_check_is_retried_within_the_hour(monkeypatch):
    def broken(url, proxy=None):
        raise OSError("network down")
    monkeypatch.setattr(gu, "http_get", broken)
    checker = gu.Checker()
    assert checker.maybe({}, "0.1", now=1000.0)
    for _ in range(100):
        if not checker.running:
            break
        time.sleep(0.05)
    assert checker.status["error"]
    assert not checker.maybe({}, "0.1", now=1000.0 + 60)                    # pas en rafale
    assert checker.maybe({}, "0.1", now=1000.0 + gu.RETRY_AFTER_FAILURE_S + 1)   # mais bien avant 24 h
    assert gu.RETRY_AFTER_FAILURE_S <= 3600


def test_a_successful_check_waits_a_day(monkeypatch):
    monkeypatch.setattr(gu, "http_get", lambda url, proxy=None: b'{"tag_name": "v0.0.1", "assets": []}')
    checker = gu.Checker()
    assert checker.maybe({}, "0.1", now=1000.0)
    for _ in range(100):
        if not checker.running:
            break
        time.sleep(0.05)
    assert not checker.status["error"]
    assert not checker.maybe({}, "0.1", now=1000.0 + 7200)


# --------------------------------------------------------------------------------- 10. double clic, serveur

def test_restage_pending_release_deletes_dir(tmp_path):
    """Seconde demande pour la release déjà installée et en attente de bascule : rien n'est retéléchargé ni
    réinstallé (stage supprime le dossier que le superviseur va démarrer), la bascule est seulement redemandée."""
    import test_github_update as tg
    rid = "0.45.20+abc123"
    up._write_state(str(tmp_path), {"current": rid, "previous": "P", "failed": [],
                                    "pending": {"id": rid, "since": None, "attempts": 0}})
    fake, downloaded, staged, restarted = tg.release(), [], [], []

    def get(url):
        downloaded.append(url)
        return fake(url)
    out = gu.apply(get, "0.45.13", str(tmp_path), "py", keys=[tg.PUB],
                   stage=lambda *a, **k: staged.append(a), request_restart=lambda b: restarted.append(b))
    assert out == {"version": "0.45.20", "release": rid}
    assert not staged and restarted == [str(tmp_path)]
    assert not [u for u in downloaded if u.endswith(".tar.gz")]


def test_apply_installs_when_nothing_is_pending(tmp_path):
    import test_github_update as tg
    staged, restarted = [], []
    gu.apply(tg.release(), "0.45.13", str(tmp_path), "py", keys=[tg.PUB],
             stage=lambda *a, **k: staged.append(a), request_restart=lambda b: restarted.append(b))
    assert len(staged) == 1 and restarted == [str(tmp_path)]
