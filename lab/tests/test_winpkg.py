"""winpkg (paquet de sonde Windows en cache), déploiement dans la VM et labctl win."""
import hashlib
import types

import pytest

import labctl
from lablib import winpkg, winvm


def tree(tmp_path):
    (tmp_path / "lib").mkdir(parents=True)
    (tmp_path / "lib" / "st_x.py").write_text("A = 1\n")
    (tmp_path / "syntraf.py").write_text("print('x')\n")
    (tmp_path / "packaging" / "templates").mkdir(parents=True)
    (tmp_path / "packaging" / "templates" / "install.ps1").write_text("# v1\n")
    (tmp_path / "packaging" / "build_packages.py").write_text("# b\n")
    return tmp_path


def test_cache_key_changes_when_a_shipped_file_changes(tmp_path):
    root = tree(tmp_path)
    d1 = winpkg.tree_digest(root)
    (root / "lib" / "st_x.py").write_text("A = 2\n")
    d2 = winpkg.tree_digest(root)
    (root / "packaging" / "templates" / "install.ps1").write_text("# v2\n")
    d3 = winpkg.tree_digest(root)
    assert len({d1, d2, d3}) == 3


def test_probe_zip_reuses_cache(tmp_path, monkeypatch):
    root = tree(tmp_path / "src")
    monkeypatch.setattr(winpkg, "CACHE", tmp_path / "cache")
    builds = []

    def build(src, out):
        builds.append(out)
        fake_zip(out)

    first = winpkg.probe_zip(root, build=build)
    assert winpkg.probe_zip(root, build=build) == first and first.name.endswith("windows-x86_64.zip")
    assert len(builds) == 1


def fake_zip(out, complete=True, version="9.9.9"):
    import zipfile
    out.mkdir(parents=True, exist_ok=True)
    top = f"syntraf-probe-{version}-windows-x86_64"
    with zipfile.ZipFile(out / f"{top}.zip", "w") as z:
        z.writestr(f"{top}/install.ps1", "# i")
        if complete:
            for name in ("payload/ROLE", "payload/python.tar.gz", "payload/app/syntraf.py", "payload/bin/iperf3v.exe"):
                z.writestr(f"{top}/{name}", "x")


def test_failed_build_leaves_nothing_the_cache_would_reuse(tmp_path, monkeypatch):
    # relecture finale : build() ouvre le zip avant wheels() ; Docker en panne laissait un zip de 7 fichiers, réutilisé
    root = tree(tmp_path / "src")
    monkeypatch.setattr(winpkg, "CACHE", tmp_path / "cache")

    def broken(src, out):
        fake_zip(out, complete=False)
        raise RuntimeError("docker en panne")

    with pytest.raises(RuntimeError):
        winpkg.probe_zip(root, build=broken)
    builds = []
    winpkg.probe_zip(root, build=lambda src, out: (builds.append(out), fake_zip(out)))
    assert len(builds) == 1


def test_incomplete_zip_in_cache_is_rebuilt(tmp_path, monkeypatch):
    root = tree(tmp_path / "src")
    monkeypatch.setattr(winpkg, "CACHE", tmp_path / "cache")
    fake_zip(winpkg.CACHE / winpkg.tree_digest(root)[:16], complete=False)   # laissé par une version d'avant
    builds = []
    hit = winpkg.probe_zip(root, build=lambda src, out: (builds.append(out), fake_zip(out)))
    assert len(builds) == 1 and winpkg._complete(hit)


def test_cache_keeps_only_the_latest_tree_packages(tmp_path, monkeypatch):
    # ~31 Mo par paquet, un par commit : le disque C: s'est déjà rempli (CLAUDE.md)
    monkeypatch.setattr(winpkg, "CACHE", tmp_path / "cache")
    import os, time
    for i, name in enumerate(("aaaa", "bbbb", "cccc", "dddd")):
        fake_zip(winpkg.CACHE / name)
        os.utime(winpkg.CACHE / name, (time.time() - 100 + i, time.time() - 100 + i))
    fake_zip(winpkg.CACHE / "releases" / "v0.45.1")
    root = tree(tmp_path / "src")
    winpkg.probe_zip(root, build=lambda src, out: fake_zip(out))
    kept = sorted(p.name for p in winpkg.CACHE.iterdir())
    assert kept == sorted(["dddd", winpkg.tree_digest(root)[:16], "releases"])


def test_previous_release_rejects_bad_sha(tmp_path, monkeypatch):
    monkeypatch.setattr(winpkg, "CACHE", tmp_path)
    name = "syntraf-probe-1.0.0-windows-x86_64.zip"

    def download(tag, names, dest):
        (dest / name).write_bytes(b"contenu")
        (dest / "SHA256SUMS").write_text(f"{hashlib.sha256(b'autre').hexdigest()}  {name}\n")

    with pytest.raises(RuntimeError, match="empreinte"):
        winpkg.previous_release_zip(tag="v1.0.0", download=download)
    assert not (tmp_path / "releases" / "v1.0.0" / name).exists()


def test_previous_release_accepts_matching_sha(tmp_path, monkeypatch):
    monkeypatch.setattr(winpkg, "CACHE", tmp_path)
    name = "syntraf-probe-1.0.0-windows-x86_64.zip"

    def download(tag, names, dest):
        (dest / name).write_bytes(b"contenu")
        (dest / "SHA256SUMS").write_text(f"{hashlib.sha256(b'contenu').hexdigest()}  {name}\n")

    assert winpkg.previous_release_zip(tag="v1.0.0", download=download).name == name


def test_deploy_package_never_logs_the_token(tmp_path, monkeypatch):
    zip_path = tmp_path / "syntraf-probe-9.9.9-windows-x86_64.zip"
    zip_path.write_bytes(b"zip")
    scripts, logs = [], []
    monkeypatch.setattr(winvm, "put", lambda local, remote, **kw: None)
    monkeypatch.setattr(winvm, "ps", lambda script, **kw: scripts.append(script) or "SYNTRAF probe 9.9.9 installé.")
    monkeypatch.setattr(winvm, "lab_token", lambda: "TOKEN-SECRET-123")
    winvm.deploy_package(zip_path, log=logs.append)
    assert any("TOKEN-SECRET-123" in s for s in scripts)  # passé à install.ps1
    assert logs and not any("TOKEN-SECRET-123" in line for line in logs)


def test_labctl_win_status_offline(monkeypatch, capsys):
    monkeypatch.setattr(winvm, "reachable", lambda *a, **kw: False)
    assert labctl.cmd_win(types.SimpleNamespace(win_cmd="status")) == 0
    assert "VM éteinte" in capsys.readouterr().out


def test_tree_release_id_is_the_client_release_the_probe_announces(tmp_path):
    root = tree(tmp_path)
    (root / "lib" / "st_global.py").write_text('class DefaultValues:\n    SYNTRAF_VERSION = "9.8.7"\n')
    st_release = winpkg._st_release(winpkg.ROOT)
    assert winpkg.tree_release_id(root) == st_release.release_id(str(root), "9.8.7", "client")
