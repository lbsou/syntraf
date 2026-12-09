"""Paquets iperf3v par plateforme (lib/st_iperf3_bundle.py) : index du serveur, binaire géré, binaire effectif,
installation dans le dossier d'une release (sous-dossier versionné + pointeur)."""
import hashlib
import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_iperf3_bundle as b  # noqa: E402

V = "3.22.1-v4"
EXE = "iperf3v.exe" if os.name == "nt" else "iperf3v"


def make_bundle(path, files=None):
    files = files if files is not None else {EXE: b"binary", "cygwin1.dll": b"dll"}
    with tarfile.open(path, "w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    data = Path(path).read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def make_index(directory, platform="linux-x86_64", corrupt=False):
    directory.mkdir(parents=True, exist_ok=True)
    name = f"iperf3v-{V}-{platform}.tar.gz"
    sha, size = make_bundle(directory / name)
    index = {"version": V, "bundles": {platform: {"file": name, "sha256": "0" * 64 if corrupt else sha, "size": size}}}
    (directory / "index.json").write_text(json.dumps(index))
    return sha, size


@pytest.fixture
def good_version(monkeypatch):
    monkeypatch.setattr(b, "binary_version", lambda binary, timeout=10: V)
    monkeypatch.setattr(b, "binary_supports", lambda binary, timeout=10: True)


def test_platform_names():
    assert b.platform_name("Linux", "x86_64") == "linux-x86_64"
    assert b.platform_name("Linux", "AMD64") == "linux-x86_64"
    assert b.platform_name("Windows", "AMD64") == "windows-x86_64"
    assert b.platform_name("Darwin", "arm64") == "macos-arm64"


def test_an_unknown_platform_has_no_bundle():
    assert b.platform_name("Linux", "aarch64") is None and b.platform_name("FreeBSD", "amd64") is None


def test_the_version_is_read_from_iperf3_output():
    assert b.parse_version("iperf 3.22.1-v4 (cJSON 1.7.15)\nLinux x 6.6") == "3.22.1-v4"
    assert b.parse_version("garbage") is None


def test_an_index_with_a_wrong_digest_is_ignored(tmp_path):
    make_index(tmp_path / "iperf3v", corrupt=True)
    assert b.read_index(tmp_path / "iperf3v") is None


def test_an_index_with_a_missing_file_or_bad_json_is_ignored(tmp_path):
    d = tmp_path / "iperf3v"
    make_index(d)
    for f in d.glob("*.tar.gz"):
        f.unlink()
    assert b.read_index(d) is None
    (d / "index.json").write_text("{not json")
    assert b.read_index(d) is None


def test_the_server_prefers_the_running_release_then_the_installation(tmp_path):
    root, install = tmp_path / "releases" / "r1", tmp_path / "app"
    make_index(install / "iperf3v")
    directory, index = b.server_index(root, install)
    assert Path(directory) == install / "iperf3v" and index["version"] == V
    make_index(root / "iperf3v", platform="windows-x86_64")
    directory, index = b.server_index(root, install)
    assert Path(directory) == root / "iperf3v" and "windows-x86_64" in index["bundles"]
    assert b.server_index(tmp_path / "x", tmp_path / "y") == (None, None)


def test_the_signed_message_names_version_and_platform():
    assert b.message_name(V, "linux-x86_64") == "iperf3v-3.22.1-v4-linux-x86_64"


def test_managed_is_the_installation_binary_only(tmp_path):
    install = tmp_path / "app"
    install.mkdir()
    managed = b.managed_path(install)
    assert managed == tmp_path / "bin" / EXE
    managed.parent.mkdir()
    managed.write_bytes(b"x")
    assert b.is_managed(str(managed), install)
    assert not b.is_managed("/usr/bin/iperf3", install)
    assert not b.is_managed(str(tmp_path / "other" / EXE), install)
    for value in ("DISABLE", "", None):
        assert not b.is_managed(value, install)
    if os.name != "nt":
        link = tmp_path / "link"
        link.symlink_to(managed)
        assert b.is_managed(str(link), install)


def test_the_effective_binary_is_the_release_one_when_managed(tmp_path, good_version):
    install, release = tmp_path / "app", tmp_path / "app" / "releases" / "r1"
    managed = b.managed_path(install)
    managed.parent.mkdir(parents=True)
    managed.write_bytes(b"x")
    assert b.effective_binary(str(managed), install, release) == str(managed)  # rien d'installé
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    path = b.install(str(archive), release, sha, V)
    assert b.effective_binary(str(managed), install, release) == path
    assert b.effective_binary("/usr/bin/iperf3", install, release) == "/usr/bin/iperf3"  # non géré : jamais changé


def test_install_refuses_a_path_outside_and_links(tmp_path, good_version):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive, {"../evil": b"x", EXE: b"b"})
    with pytest.raises(b.BundleError):
        b.install(str(archive), tmp_path / "r", sha, V)
    archive2 = tmp_path / "b.tar.gz"
    with tarfile.open(archive2, "w:gz") as t:
        info = tarfile.TarInfo(EXE)
        info.type, info.linkname = tarfile.SYMTYPE, "/bin/sh"
        t.addfile(info)
    sha2 = hashlib.sha256(archive2.read_bytes()).hexdigest()
    with pytest.raises(b.BundleError):
        b.install(str(archive2), tmp_path / "r", sha2, V)
    assert b.current(tmp_path / "r") is None


def test_install_refuses_a_wrong_digest(tmp_path, good_version):
    archive = tmp_path / "a.tar.gz"
    make_bundle(archive)
    with pytest.raises(b.BundleError):
        b.install(str(archive), tmp_path / "r", "0" * 64, V)


def test_install_refuses_a_binary_of_another_version(tmp_path, monkeypatch):
    monkeypatch.setattr(b, "binary_version", lambda binary, timeout=10: "3.22.1-v2")
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    with pytest.raises(b.BundleError):
        b.install(str(archive), tmp_path / "r", sha, V)
    assert b.current(tmp_path / "r") is None
    assert not list((tmp_path / "r" / "iperf3v").glob("*")) if (tmp_path / "r" / "iperf3v").exists() else True


def test_install_switches_the_pointer_only_when_complete(tmp_path, good_version):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    path = b.install(str(archive), tmp_path / "r", sha, V)
    cur = b.current(tmp_path / "r")
    assert cur["sha256"] == sha and cur["version"] == V and Path(path).is_file()
    assert Path(path).parent.name == sha[:12] and (Path(path).parent / "cygwin1.dll").is_file()


def test_copy_from_the_running_release(tmp_path, good_version):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    b.install(str(archive), tmp_path / "r1", sha, V)
    assert b.copy_from(tmp_path / "r1", tmp_path / "r2", sha)
    assert b.current(tmp_path / "r2")["sha256"] == sha
    assert not b.copy_from(tmp_path / "r1", tmp_path / "r3", "f" * 64)  # autre bundle : rien
    assert b.current(tmp_path / "r3") is None


def test_cleanup_keeps_the_current_dir_and_ignores_refusals(tmp_path, good_version, monkeypatch):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    b.install(str(archive), tmp_path / "r", sha, V)
    old = tmp_path / "r" / "iperf3v" / "aaaaaaaaaaaa"
    old.mkdir()
    (old / EXE).write_bytes(b"old")
    locked = tmp_path / "r" / "iperf3v" / "bbbbbbbbbbbb"
    locked.mkdir()
    real = b.shutil.rmtree

    def rmtree(path, *a, **k):
        if Path(path) == locked:
            raise PermissionError("in use")
        return real(path, *a, **k)
    monkeypatch.setattr(b.shutil, "rmtree", rmtree)
    b.cleanup(tmp_path / "r")
    assert not old.exists() and locked.exists() and b.current(tmp_path / "r")["sha256"] == sha


def test_install_refuses_a_binary_without_the_options_syntraf_needs(tmp_path, good_version, monkeypatch):
    # relecture opus (P1) : --version juste mais sans --timestamps / --rsa-private-key-path (iperf3 sans OpenSSL) :
    # la sonde ne passerait plus la validation de sa configuration et s'arrêterait en boucle
    monkeypatch.setattr(b, "binary_supports", lambda binary, timeout=10: False)
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    with pytest.raises(b.BundleError):
        b.install(str(archive), tmp_path / "r", sha, V)
    assert b.current(tmp_path / "r") is None


def test_the_needed_options_are_read_from_the_help():
    assert b.REQUIRED_OPTIONS == ("--timestamps", "--rsa-private-key-path")
    assert b.supports_help("... --timestamps ... --rsa-private-key-path ...")
    assert not b.supports_help("... --timestamps ...") and not b.supports_help(None)


def test_a_failed_bundle_is_remembered_by_digest(tmp_path):
    rel = tmp_path / "r"
    assert not b.is_failed(rel, "a" * 64)
    b.mark_failed(rel, "a" * 64, "wrong version")
    assert b.is_failed(rel, "a" * 64) and not b.is_failed(rel, "c" * 64)


def test_the_binaries_of_every_release_are_listed(tmp_path, good_version):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    install = tmp_path / "app"
    p1 = b.install(str(archive), install / "releases" / "r1", sha, V)
    p2 = b.install(str(archive), install / "releases" / "r2", sha, V)
    assert sorted(b.release_binaries(install)) == sorted([p1, p2])
    assert b.release_binaries(tmp_path / "nothing") == []


def test_install_waits_for_a_file_held_open_by_the_antivirus(tmp_path, good_version, monkeypatch):
    """Windows : le dossier fraîchement extrait reste ouvert un instant (antivirus qui analyse le binaire neuf) et le
    renommage est refusé (WinError 5, vu dans la suite). L'installation réessaie au lieu d'abandonner le bundle."""
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    real, refusals = os.replace, []

    def replace(src, dst):
        if len(refusals) < 2 and ".tmp-" in str(src):
            refusals.append(src)
            raise PermissionError(5, "Accès refusé", str(src))
        return real(src, dst)
    monkeypatch.setattr(b.os, "replace", replace)
    monkeypatch.setattr(b.time, "sleep", lambda s: None)
    path = b.install(str(archive), tmp_path / "rel", sha, V)
    assert len(refusals) == 2 and os.path.exists(path)
    assert b.current(tmp_path / "rel")["binary"] == path


def test_install_gives_up_with_a_bundle_error_when_the_file_stays_open(tmp_path, good_version, monkeypatch):
    archive = tmp_path / "a.tar.gz"
    sha, _ = make_bundle(archive)
    real = os.replace

    def replace(src, dst):
        if ".tmp-" in str(src):
            raise PermissionError(5, "Accès refusé", str(src))
        return real(src, dst)
    monkeypatch.setattr(b.os, "replace", replace)
    monkeypatch.setattr(b.time, "sleep", lambda s: None)
    with pytest.raises(b.BundleError, match="antivirus"):
        b.install(str(archive), tmp_path / "rel", sha, V)
    assert b.current(tmp_path / "rel") is None
