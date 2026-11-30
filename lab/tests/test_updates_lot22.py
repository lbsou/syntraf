"""Lot 22 : le superviseur d'une installation (lib/st_updater.supervise, choose, release_python) n'est jamais remplacé
par une mise à jour à distance. Seul le code de l'enfant (stage, _clean) est neuf : il doit empêcher qu'un .python
pointe dans le vide, même quand le superviseur est celui de 0.45.4x (python noté lancé sans vérifier qu'il existe)."""
import io
import json
import logging
import os
import sys
import tarfile
import time
from pathlib import Path

import pytest

REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
from lib import st_release  # noqa: E402
from lib import st_updater as up  # noqa: E402


def old_release_python(directory):
    """release_python du superviseur 0.45.46 (git show e465aa7:lib/st_updater.py), sans le repli du lot 21."""
    for candidate in (os.path.join(directory, "venv", "Scripts", "python.exe"),
                      os.path.join(directory, "venv", "bin", "python")):
        if os.path.isfile(candidate):
            return candidate
    try:
        with open(os.path.join(directory, ".python"), encoding="utf-8") as f:
            return f.read().strip() or sys.executable
    except FileNotFoundError:
        return sys.executable


def make_archive(folder, rid):
    path = os.path.join(str(folder), f"{rid}.tar.gz")
    with tarfile.open(path, "w:gz") as t:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        add("syntraf.py", b"print(1)\n")
        add("requirements_client.txt", b"")
        add("manifest.json", json.dumps({"id": rid, "version": "1", "has_wheelhouse": False}).encode())
    return path, st_release.file_sha256(path)


def stage(base, rid, python):
    path, sha = make_archive(os.path.dirname(str(base)), rid)
    return up.stage(str(base), path, sha, rid, python)


def mk_release(base, rid, age_s, noted=None, venv=False):
    """Release factice ; venv=True : un « python » de venv (fichier) ; noted : contenu de .python."""
    d = base / "releases" / rid
    d.mkdir(parents=True)
    (d / "syntraf.py").write_text("print(1)\n")
    if venv:
        exe = d / "venv" / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
        exe.parent.mkdir(parents=True)
        exe.write_text("x")
    if noted:
        (d / ".python").write_text(str(noted))
    t = time.time() - age_s
    os.utime(d, (t, t))
    return d


def venv_python(base, rid):
    name = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    return base / "releases" / rid / "venv" / name[0] / name[1]


def state(base, current, previous=None):
    up._write_state(str(base), {"current": current, "previous": previous, "pending": None, "failed": []})
    return up.read_state(str(base))


@pytest.fixture
def base(tmp_path):
    path = tmp_path / "base"
    path.mkdir()
    return path


def test_clean_keeps_a_release_whose_venv_is_noted_by_a_kept_one(base):
    mk_release(base, "A", 1000, venv=True)
    mk_release(base, "B", 900)
    mk_release(base, "C", 800, noted=venv_python(base, "A"))
    mk_release(base, "D", 100)
    st = state(base, "D", "C")
    up._clean(str(base), st)
    assert (base / "releases" / "A").is_dir()
    assert os.path.isfile(up.release_python(str(base / "releases" / "C")))


def test_clean_deletes_an_unreferenced_release(base):
    mk_release(base, "A", 1000, venv=True)
    for rid, age in (("B", 900), ("C", 800), ("D", 100)):
        mk_release(base, rid, age)
    up._clean(str(base), state(base, "D", "C"))
    assert not (base / "releases" / "A").exists()


def test_clean_repairs_a_noted_python_that_is_gone(base, caplog):
    gone = base / "releases" / "A" / "venv" / "bin" / "python"
    mk_release(base, "B", 900)
    mk_release(base, "C", 800, noted=gone)
    mk_release(base, "D", 100, noted=base / "ailleurs" / "python")
    with caplog.at_level(logging.WARNING, logger="syntraf"):
        up._clean(str(base), state(base, "D", "C"))
    for rid in ("C", "D"):
        assert os.path.isfile(up.release_python(str(base / "releases" / rid)))
        assert not (base / "releases" / rid / ".python").exists()
    assert "repaired" in caplog.text


def test_old_supervisor_never_picks_a_missing_python(base, monkeypatch):
    """Superviseur 0.45.46 (release_python sans repli) sur A (venv), B, C (.python de C vers le venv de A) : après les
    installations de D, E, F par le code neuf, le python qu'il choisit existe à chaque étape."""
    monkeypatch.setattr(up, "release_python", old_release_python)
    mk_release(base, "A", 1000, venv=True)
    mk_release(base, "B", 900)
    mk_release(base, "C", 800, noted=venv_python(base, "A"))
    state(base, "C", "B")
    running = str(venv_python(base, "A"))   # l'enfant tourne avec le python du venv de A
    chosen = up.choose(str(base))
    assert os.path.isfile(chosen.python)
    for rid in ("D", "E", "F", "G"):
        stage(base, rid, running)
        chosen = up.choose(str(base))
        assert chosen.release_id == rid
        assert os.path.isfile(chosen.python), f"{rid}: {chosen.python}"
        up.confirm(str(base), rid)
        running = chosen.python
