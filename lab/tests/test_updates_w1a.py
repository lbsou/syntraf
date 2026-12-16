"""Lot W1a (mise à jour sous Windows) : un fichier de release tenu sans partage (antivirus) ne détruit plus la release en
place (stage), ne laisse plus de dossier à moitié vide compté comme release (_clean), et ne fait plus tomber la session
quand la confirmation ne peut pas s'écrire (st_mesh). Le verrou est simulé : rmtree laisse le fichier verrouillé,
renommer un dossier qui le contient est refusé d'un bloc (PermissionError), comme sous Windows.
"""
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import st_updater as up  # noqa: E402
from test_updater import base, installation_packages, release  # noqa: E402,F401

LOCKED = "lib/locked.py"


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    waits = []
    monkeypatch.setattr(up.time, "sleep", lambda s: waits.append(s))
    return waits


class Lock:
    """Simule un fichier ouvert sans partage dans les dossiers dont le chemin satisfait MATCH(path)."""

    def __init__(self, monkeypatch, match):
        self.match, self.on = match, True
        real_rmtree, real_replace = up.shutil.rmtree, os.replace

        def rmtree(path, ignore_errors=False, **kw):
            if self.on and self.match(str(path)):
                for root, dirs, files in os.walk(path, topdown=False):
                    for f in files:
                        if os.path.join(root, f) != os.path.join(str(path), *LOCKED.split("/")):
                            os.remove(os.path.join(root, f))
                    for d in dirs:
                        try:
                            os.rmdir(os.path.join(root, d))
                        except OSError:
                            pass
                if not ignore_errors:
                    raise PermissionError(5, "Accès refusé", str(path))
                return None
            return real_rmtree(path, ignore_errors=ignore_errors, **kw)

        def replace(src, dst):
            if self.on and self.match(str(src)) and os.path.exists(os.path.join(str(src), *LOCKED.split("/"))):
                raise PermissionError(5, "Accès refusé", str(src))
            return real_replace(src, dst)
        monkeypatch.setattr(up.shutil, "rmtree", rmtree)
        monkeypatch.setattr(up.os, "replace", replace)


def files_of(folder):
    return sorted(os.path.relpath(os.path.join(r, f), folder) for r, _, fs in os.walk(folder) for f in fs)


def staged(base, tmp_path, **files):
    info = release(tmp_path, files or None)
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    return info, path


# ------------------------------------------------------------------------------------------- A : stage

def test_a_locked_file_in_the_release_in_place_does_not_destroy_it(base, tmp_path, monkeypatch):
    info, path = staged(base, tmp_path)
    Path(path, "lib", "locked.py").write_text("tenu par l'antivirus\n")
    before = files_of(path)
    Lock(monkeypatch, lambda p: os.path.normcase(p) == os.path.normcase(path))
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert files_of(path) == before and Path(path, "syntraf.py").read_text() == "print('v2')\n"
    assert up.read_state(str(base))["current"] == info["id"]


def test_a_failed_move_into_place_puts_the_previous_release_back(base, tmp_path, monkeypatch):
    info, path = staged(base, tmp_path)
    Path(path, "marker.txt").write_text("ancienne copie\n")
    real = os.replace

    def replace(src, dst):
        if os.path.normcase(str(src)) == os.path.normcase(path + ".tmp"):
            raise PermissionError(5, "Accès refusé", src)
        return real(src, dst)
    monkeypatch.setattr(up.os, "replace", replace)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "marker.txt").read_text() == "ancienne copie\n" and Path(path, "syntraf.py").is_file()
    assert not Path(path + ".tmp").exists()


def test_a_failing_venv_puts_the_previous_release_back(base, tmp_path, monkeypatch):
    def fake_run(cmd):
        if cmd[1:3] == ["-m", "venv"]:
            exe = Path(cmd[3], "Scripts", "python.exe") if os.name == "nt" else Path(cmd[3], "bin", "python")
            exe.parent.mkdir(parents=True)
            exe.write_text("")
    monkeypatch.setattr(up, "_run", fake_run)
    wheel = {"requirements_client.txt": "toml==0.10.2\nnewdep==1.0\n", "wheelhouse/newdep-1.0-py3-none-any.whl": "w"}
    info, path = staged(base, tmp_path, **wheel)
    Path(path, "marker.txt").write_text("ancienne copie\n")

    def broken(cmd):
        if "pip" in cmd:
            raise RuntimeError("pip a échoué")
        fake_run(cmd)
    monkeypatch.setattr(up, "_run", broken)
    with pytest.raises(up.UpdateError):
        up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "marker.txt").read_text() == "ancienne copie\n" and Path(path, "syntraf.py").is_file()


def test_a_successful_restage_leaves_exactly_the_new_copy(base, tmp_path):
    info, path = staged(base, tmp_path)
    Path(path, "marker.txt").write_text("ancienne copie\n")
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert not Path(path, "marker.txt").exists() and Path(path, "syntraf.py").is_file()
    assert [d for d in os.listdir(base / "releases") if d.endswith(".tmp")] == []


@pytest.mark.skipif(os.name != "nt", reason="verrou Windows réel")
def test_a_really_locked_file_keeps_the_release_in_place(base, tmp_path):
    import ctypes
    from ctypes import wintypes
    info, path = staged(base, tmp_path)
    locked = os.path.join(path, "lib", "st_x.py")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    handle = k32.CreateFileW(locked, 0x80000000, 0, None, 3, 0x80, None)   # lecture, share=0
    assert handle not in (None, wintypes.HANDLE(-1).value)
    try:
        before = files_of(path)
        up.DIR_RETRY_BUDGET_S, saved = 0.0, up.DIR_RETRY_BUDGET_S
        try:
            with pytest.raises(up.UpdateError):
                up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
        finally:
            up.DIR_RETRY_BUDGET_S = saved
        assert files_of(path) == before
    finally:
        k32.CloseHandle(handle)


# ------------------------------------------------------------------------------------------- B : _clean

def make_release(base, rid, age):
    folder = Path(base, "releases", rid)
    (folder / "lib").mkdir(parents=True)
    (folder / "syntraf.py").write_text("x\n")
    (folder / "lib" / "locked.py").write_text("x\n")
    t = time.time() - age
    os.utime(folder, (t, t))
    return folder


def state_of(current=None, previous=None):
    return {"current": current, "previous": previous, "pending": None, "failed": []}


def test_a_half_removed_release_folder_is_not_a_release_and_goes_when_unlocked(base, monkeypatch):
    monkeypatch.setattr(up, "KEEP_RELEASES", 2)
    make_release(base, "r1", 300), make_release(base, "r2", 200)
    half = Path(base, "releases", "r0")           # reste d'un ancien rmtree : plus de syntraf.py, un fichier tenu
    (half / "lib").mkdir(parents=True)
    (half / "lib" / "locked.py").write_text("x\n")
    lock = Lock(monkeypatch, lambda p: os.path.basename(p) == "r0" or ".del-" in os.path.basename(p))
    up._clean(str(base), state_of())
    assert Path(base, "releases", "r1").is_dir() and Path(base, "releases", "r2").is_dir()   # pas de place prise
    lock.on = False
    up._clean(str(base), state_of())
    assert not half.exists()
    assert [d for d in os.listdir(base / "releases") if d != up.STATE_FILE] == ["r1", "r2"]


def test_a_locked_old_release_is_left_whole_then_removed_and_its_id_can_be_pushed_again(base, tmp_path, monkeypatch):
    monkeypatch.setattr(up, "KEEP_RELEASES", 1)
    info = release(tmp_path)
    old = make_release(base, info["id"], 500)
    make_release(base, "recent", 10)
    lock = Lock(monkeypatch, lambda p: os.path.basename(p).startswith(info["id"]))
    up._clean(str(base), state_of(current="recent"))
    assert old.is_dir() and files_of(old) == sorted(["syntraf.py", os.path.join("lib", "locked.py")])  # intacte
    lock.on = False
    up._clean(str(base), state_of(current="recent"))
    assert not old.exists()


def test_leftovers_of_a_removal_are_never_releases_and_do_not_block_the_same_id(base, tmp_path, monkeypatch):
    monkeypatch.setattr(up, "KEEP_RELEASES", 1)
    info = release(tmp_path)
    old = make_release(base, info["id"], 500)
    make_release(base, "recent", 10)
    real_rmtree = up.shutil.rmtree

    def rmtree(path, ignore_errors=False, **kw):      # rien supprimé dans les restes (fichier tenu)
        if ".del-" in os.path.basename(str(path)):
            return None
        return real_rmtree(path, ignore_errors=ignore_errors, **kw)
    monkeypatch.setattr(up.shutil, "rmtree", rmtree)
    up._clean(str(base), state_of(current="recent"))
    names = os.listdir(base / "releases")
    assert not old.exists() and [d for d in names if d.startswith(info["id"])] and \
        all(d.endswith(".tmp") for d in names if d.startswith(info["id"]))
    # le même identifiant se re-pousse alors que le reste est toujours là
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").read_text() == "print('v2')\n"
    # le reste n'est jamais conservé comme release, même au-delà de KEEP_RELEASES
    monkeypatch.setattr(up.shutil, "rmtree", real_rmtree)
    up._clean(str(base), up.read_state(str(base)))
    assert [d for d in os.listdir(base / "releases") if ".del-" in d] == []


def test_current_previous_and_pending_are_never_removed(base, monkeypatch):
    monkeypatch.setattr(up, "KEEP_RELEASES", 1)
    for i, rid in enumerate(["a", "b", "c", "d", "e"]):
        make_release(base, rid, 1000 - i * 100)
    state = state_of(current="a", previous="b")
    state["pending"] = {"id": "c", "since": None, "attempts": 0}
    up._clean(str(base), state)
    assert sorted(d for d in os.listdir(base / "releases") if d != up.STATE_FILE) == ["a", "b", "c", "e"]


# ------------------------------------------------------------------------------------------- C : confirmation

def test_a_locked_state_file_does_not_drop_the_session_and_the_confirmation_is_retried(base, monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    info = release(base.parent)
    up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", base, raising=False)
    monkeypatch.setenv(up.ENV_RELEASE, info["id"])
    monkeypatch.setattr(st_mesh, "_confirm_retry_at", None, raising=False)
    logs = []

    class Log:
        def __getattr__(self, level):
            return lambda msg, *a, **k: logs.append((level, msg))
    monkeypatch.setattr(st_mesh, "client_log", Log())
    real_write, locked = up._write_state, [True]

    def write(b, state):
        if locked[0]:
            raise PermissionError(13, "Permission denied", "state.json")
        return real_write(b, state)
    monkeypatch.setattr(up, "_write_state", write)

    st_mesh.client_confirm_release()                      # ne lève pas
    st_mesh.client_retry_confirmation()                   # pas encore l'heure : rien
    st_mesh._confirm_retry_at = 0
    st_mesh.client_retry_confirmation()                   # encore verrouillé : pas de nouveau WARNING
    assert [lv for lv, _ in logs].count("warning") == 1
    assert up.read_state(str(base))["pending"] is not None
    locked[0] = False
    st_mesh._confirm_retry_at = 0
    st_mesh.client_retry_confirmation()
    assert up.read_state(str(base))["pending"] is None and st_mesh._confirm_retry_at is None
