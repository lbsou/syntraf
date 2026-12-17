"""Packages d'installation hors ligne (packaging/build_packages.py) : scripts prêts à l'emploi sur chaque système."""
import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_packages", ROOT / "packaging" / "build_packages.py")
bp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bp)


def test_shell_scripts_get_unix_line_endings_and_the_execute_bit(tmp_path):
    src = tmp_path / "install.sh"
    src.write_bytes(b"#!/bin/sh\r\necho ok\r\n")
    a = bp.Archive(tmp_path / "p.tar.gz", "pkg")
    a.add_file("install.sh", src, 0o755)
    a.close()
    with tarfile.open(tmp_path / "p.tar.gz") as t:
        m = t.getmember("pkg/install.sh")
        assert m.mode == 0o755 and b"\r" not in t.extractfile(m).read()


def test_powershell_scripts_get_a_utf8_bom_for_windows_powershell(tmp_path):
    src = tmp_path / "install.ps1"
    src.write_text("Write-Host \"installé\"\n", encoding="utf-8")
    a = bp.Archive(tmp_path / "p.zip", "pkg")
    a.add_file("install.ps1", src)
    a.close()
    data = zipfile.ZipFile(tmp_path / "p.zip").read("pkg/install.ps1")
    assert data.startswith(b"\xef\xbb\xbf") and "installé".encode() in data


def test_cmd_launchers_bypass_the_execution_policy_with_crlf(tmp_path):
    """Un .ps1 extrait d'un zip téléchargé est refusé (non signé) : install.cmd le lance avec -ExecutionPolicy Bypass."""
    a = bp.Archive(tmp_path / "p.zip", "pkg")
    for name in ("install", "uninstall"):
        a.add_file(f"{name}.cmd", ROOT / "packaging" / "templates" / f"{name}.cmd")
    a.close()
    for name in ("install", "uninstall"):
        data = zipfile.ZipFile(tmp_path / "p.zip").read(f"pkg/{name}.cmd")
        assert data.isascii() and data.count(b"\n") == data.count(b"\r\n") > 0
        assert f'-ExecutionPolicy Bypass -File "%~dp0{name}.ps1" %*'.encode() in data


def test_targets_and_templates():
    assert set(bp.TARGETS) == {"linux-x86_64", "linux-musl-x86_64", "windows-x86_64", "macos-arm64"}
    for name in ("install.sh", "uninstall.sh", "install.ps1", "uninstall.ps1", "install.cmd", "uninstall.cmd",
                 "README.txt"):
        assert (ROOT / "packaging" / "templates" / name).is_file()
    install = (ROOT / "packaging" / "templates" / "install.sh").read_text(encoding="utf-8")
    assert "--no-index" in install and "SYNTRAF_BASE_DIR" in install  # hors ligne ; données hors du code


def test_the_provisioned_datasource_is_the_one_the_dashboards_use():
    """Le serveur installe Grafana relié à VictoriaMetrics : l'uid provisionné doit être celui des tableaux de bord."""
    import json
    uids = {m for _, data in bp.dashboards() for m in __import__("re").findall(r'"uid": "([^"]+)"', data.decode())
            if m.startswith("syntraf-vm")}
    assert uids == {"syntraf-vm"}
    for name in ("install.sh", "install.ps1"):
        text = (ROOT / "packaging" / "templates" / name).read_text(encoding="utf-8")
        assert "uid: syntraf-vm" in text and "url: http://127.0.0.1:8428" in text
        assert '"syntraf.json"' not in text and "syntraf.json" in text  # tableau d'accueil
    assert [n for n, _ in bp.dashboards()][0] == "syntraf.json"
    json.loads(dict(bp.dashboards())["syntraf.json"])


def test_a_fresh_server_gets_the_suggested_profiles():
    """install.sh et install.ps1 écrivent les profils suggérés (mêmes valeurs que SUGGESTED_PROFILES)."""
    import re
    import sys
    sys.path.insert(0, str(ROOT))
    from lib.st_mesh_group_ops import SUGGESTED_PROFILES
    for name in ("install.sh", "install.ps1"):
        text = (ROOT / "packaging" / "templates" / name).read_text(encoding="utf-8")
        text = re.sub(r"^\s*echo(?: '(.*)')?\r?$", r"\1", text, flags=re.M)  # install.sh : echo '...'
        blocks =re.findall(r"\[\[IPERF3_PROFILE\]\]((?:\s*\w+ = \"[^\"\n]*\")+)", text)
        found = [dict(re.findall(r"(\w+) = \"([^\"\n]*)\"", b)) for b in blocks]
        assert found == [{k: str(v) for k, v in p.items()} for p in SUGGESTED_PROFILES], name


def test_the_linux_probe_runs_on_glibc_2_17():
    """RHEL/CentOS 7 : la sonde ne doit embarquer aucun wheel manylinux_2_28 (pip prend le premier tag qui convient)."""
    probe = bp.platforms_of("linux-x86_64", "probe")
    assert probe[0] == "manylinux2014_x86_64" and not any("2_28" in p for p in probe)
    assert bp.TARGETS["linux-x86_64"]["glibc"] == {"probe": "2.17", "server": "2.28"}
    assert bp.platforms_of("windows-x86_64", "probe") == ["win_amd64"]


def test_archive_entries_are_not_dated_1970(tmp_path):
    a = bp.Archive(tmp_path / "p.tar.gz", "pkg")
    a.add_bytes("x.txt", b"x")
    a.close()
    with tarfile.open(tmp_path / "p.tar.gz") as t:
        assert t.getmembers()[0].mtime > 1_600_000_000


def test_iperf3v_release_assets_are_checked_against_their_sha256sums(tmp_path, monkeypatch):
    """Binaires iperf3v téléchargés (Windows, macOS) : refusés si leur empreinte n'est pas celle de SHA256SUMS."""
    import hashlib
    import pytest
    asset = tmp_path / "iperf3v-x-macos-arm64.tar.gz"
    asset.write_bytes(b"binaire")
    sums = tmp_path / "SHA256SUMS"
    monkeypatch.setattr(bp, "fetch", lambda url, name: sums if name.endswith("SHA256SUMS") else asset)
    sums.write_text(f"{hashlib.sha256(b'binaire').hexdigest()}  {asset.name}\n")
    assert bp.iperf3v_asset(asset.name) == asset
    sums.write_text(f"{'0' * 64}  {asset.name}\n")
    with pytest.raises(SystemExit):
        bp.iperf3v_asset(asset.name)


def test_the_macos_package_lifts_the_quarantine():
    # iperf3v macOS : TARGETS["macos-arm64"]["iperf"] = "macos" dès que la release v3.22.1-v3 est publiée
    assert bp.TARGETS["macos-arm64"]["iperf"] in (None, "macos")
    install = (ROOT / "packaging" / "templates" / "install.sh").read_text(encoding="utf-8")
    assert "com.apple.quarantine" in install  # archive téléchargée par un navigateur : binaire bloqué sinon


# ---------------------------------------------------------------- bundles iperf3v (livraison par la mise à jour)

def fake_fork_release(tmp_path, monkeypatch, notices=True):
    """Archives de la release du fork (Linux, Windows, macOS) et leur SHA256SUMS, servies par un faux fetch. Chaque
    archive porte, comme la vraie, LICENSE et PATCHLOG ; THIRD_PARTY_NOTICES.txt depuis v3.22.1-v6 (notices)."""
    import hashlib
    v = bp.IPERF3V_TAG[1:]
    files = {}

    def docs(plat):
        out = [("LICENSE", b"BSD " + plat.encode()), ("PATCHLOG", b"p")]
        return out + ([("THIRD_PARTY_NOTICES.txt", b"TPN " + plat.encode())] if notices else [])

    for plat, binary, data in (("linux-x86_64", "bin/iperf3v", b"LINUX"), ("macos-arm64", "bin/iperf3v", b"MAC")):
        path = tmp_path / f"iperf3v-{v}-{plat}.tar.gz"
        with tarfile.open(path, "w:gz") as t:
            for name, content in [(binary, data)] + docs(plat):
                info = tarfile.TarInfo(f"iperf3v-{v}-{plat}/{name}")
                info.size = len(content)
                t.addfile(info, io.BytesIO(content))
        files[path.name] = path
    win = tmp_path / f"iperf3v-{v}-windows-x86_64.zip"
    with zipfile.ZipFile(win, "w") as z:
        z.writestr(f"iperf3v-{v}-windows-x86_64/iperf3v.exe", b"WIN")
        z.writestr(f"iperf3v-{v}-windows-x86_64/cygwin1.dll", b"DLL")
        for name, content in docs("windows-x86_64"):
            z.writestr(f"iperf3v-{v}-windows-x86_64/{name}", content)
    files[win.name] = win
    sums = tmp_path / "SHA256SUMS"
    sums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {n}\n" for n, p in files.items()))
    monkeypatch.setattr(bp, "fetch", lambda url, name: sums if name.endswith("SHA256SUMS") else files[name])
    monkeypatch.setattr(bp, "CACHE", tmp_path / "cache")
    return v


def members(path):
    with tarfile.open(path) as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


def test_bundles_come_from_the_fork_release_with_checked_digests(tmp_path, monkeypatch):
    v = fake_fork_release(tmp_path, monkeypatch)
    version, bundles = bp.iperf3v_bundles()
    assert version == v and set(bundles) == {"linux-x86_64", "windows-x86_64", "macos-arm64"}
    assert members(bundles["linux-x86_64"]) == {"iperf3v": b"LINUX", "LICENSE": b"BSD linux-x86_64",
                                                "THIRD_PARTY_NOTICES.txt": b"TPN linux-x86_64"}
    assert members(bundles["windows-x86_64"]) == {"iperf3v.exe": b"WIN", "cygwin1.dll": b"DLL",
                                                  "LICENSE": b"BSD windows-x86_64",
                                                  "THIRD_PARTY_NOTICES.txt": b"TPN windows-x86_64"}
    assert members(bundles["macos-arm64"]) == {"iperf3v": b"MAC", "LICENSE": b"BSD macos-arm64",
                                               "THIRD_PARTY_NOTICES.txt": b"TPN macos-arm64"}
    again = bp.iperf3v_bundles()[1]  # reproductible : même empreinte à chaque construction
    assert all(again[p].read_bytes() == bundles[p].read_bytes() for p in bundles)


def test_a_bundle_index_lists_file_digest_and_size(tmp_path, monkeypatch):
    import hashlib
    fake_fork_release(tmp_path, monkeypatch)
    version, bundles = bp.iperf3v_bundles()
    index = bp.bundle_index(version, bundles)
    entry = index["bundles"]["windows-x86_64"]
    data = bundles["windows-x86_64"].read_bytes()
    assert index["version"] == version and entry == {"file": bundles["windows-x86_64"].name,
                                                     "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def test_the_server_package_carries_every_platform_bundle_and_its_index(tmp_path, monkeypatch):
    import json
    fake_fork_release(tmp_path, monkeypatch)
    entries = dict(bp.bundle_payload())
    index = json.loads(entries["payload/app/iperf3v/index.json"])
    assert set(index["bundles"]) == {"linux-x86_64", "windows-x86_64", "macos-arm64"}
    for entry in index["bundles"].values():
        assert f"payload/app/iperf3v/{entry['file']}" in entries


def test_the_linux_probe_package_takes_its_binary_from_the_bundle(tmp_path, monkeypatch):
    fake_fork_release(tmp_path, monkeypatch)
    assert bp.iperf3v_linux_binary() == b"LINUX"


def test_the_bundles_have_their_own_signed_manifest(tmp_path, monkeypatch):
    import json
    import pytest
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ed25519
    fake_fork_release(tmp_path, monkeypatch)
    monkeypatch.setattr(bp, "DIST", tmp_path / "dist")
    (tmp_path / "dist").mkdir()
    key = ed25519.Ed25519PrivateKey.generate()
    bp.publish_bundles("0.45.200", key)
    manifest = json.loads((tmp_path / "dist" / "syntraf-iperf3v-0.45.200.json").read_bytes())
    assert manifest["syntraf_version"] == "0.45.200" and set(manifest["bundles"]) == {"linux-x86_64", "windows-x86_64", "macos-arm64"}
    assert (tmp_path / "dist" / "syntraf-iperf3v-0.45.200.json.sig").is_file()
    assert all((tmp_path / "dist" / e["file"]).is_file() for e in manifest["bundles"].values())


# ---------------------------------------------------------------- licences des composants tiers

def test_a_bundle_without_the_fork_notices_still_keeps_the_iperf3_license(tmp_path, monkeypatch, capsys):
    """Release du fork antérieure à v3.22.1-v6 : pas de THIRD_PARTY_NOTICES.txt ; LICENSE reste, avec un avertissement."""
    monkeypatch.setattr(bp, "IPERF3V_NOTICES_REQUIRED", False)  # retour à une release antérieure
    fake_fork_release(tmp_path, monkeypatch, notices=False)
    _, bundles = bp.iperf3v_bundles()
    assert set(members(bundles["linux-x86_64"])) == {"iperf3v", "LICENSE"}
    assert "THIRD_PARTY_NOTICES.txt" in capsys.readouterr().out


def fake_python_full(tmp_path, monkeypatch, triple):
    """Archive « full » de python-build-standalone (licences seulement) et son SHA256SUMS, servies par un faux fetch."""
    import hashlib
    name = f"cpython-{bp.PY_VERSION}+{bp.PY_BUILD}-{triple}-debug-full.tar.zst"
    path = tmp_path / name
    with tarfile.open(path, "w:zst") as t:
        for member, data in (("python/licenses/LICENSE.cpython.txt", b"PSF"),
                             ("python/licenses/LICENSE.openssl-3.txt", b"APACHE"),
                             ("python/install/bin/python3", b"ELF")):
            info = tarfile.TarInfo(member)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    sums = tmp_path / "PBS-SHA256SUMS"
    sums.write_text(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    fetched = []
    monkeypatch.setattr(bp, "fetch", lambda url, n: fetched.append(n) or (sums if n.endswith("SHA256SUMS") else path))
    monkeypatch.setattr(bp, "CACHE", tmp_path / "cache")
    return fetched


def test_python_licenses_come_from_the_full_archive_of_the_same_build(tmp_path, monkeypatch):
    """install_only n'a que la licence de CPython : celles d'OpenSSL, libffi, sqlite... sont dans l'archive full."""
    fetched = fake_python_full(tmp_path, monkeypatch, "x86_64-unknown-linux-gnu")
    lic = bp.python_licenses("linux-x86_64")
    assert lic == {"LICENSE.cpython.txt": b"PSF", "LICENSE.openssl-3.txt": b"APACHE"}
    fetched.clear()
    assert bp.python_licenses("linux-x86_64") == lic and fetched == []  # en cache : plus rien à télécharger


def test_python_licenses_survive_a_rename_briefly_refused_by_windows(tmp_path, monkeypatch):
    """Sous Windows, un antivirus qui lit les licences tout juste écrites fait refuser le renommage du dossier .part
    (WinError 5, vu deux fois dans la suite le 2026-12-16) : la construction réessaie au lieu d'échouer."""
    import pathlib
    fake_python_full(tmp_path, monkeypatch, "x86_64-unknown-linux-gnu")
    monkeypatch.setattr(bp.time, "sleep", lambda s: None)
    real, refused = pathlib.Path.rename, []

    def rename(self, target):
        if self.name.endswith(".part") and len(refused) < 2:
            refused.append(self.name)
            raise PermissionError(5, "Accès refusé", str(self))
        return real(self, target)
    monkeypatch.setattr(pathlib.Path, "rename", rename)
    assert bp.python_licenses("linux-x86_64") == {"LICENSE.cpython.txt": b"PSF", "LICENSE.openssl-3.txt": b"APACHE"}
    assert len(refused) == 2


def test_python_licenses_refuse_an_archive_with_the_wrong_digest(tmp_path, monkeypatch):
    import pytest
    fake_python_full(tmp_path, monkeypatch, "x86_64-unknown-linux-gnu")
    (tmp_path / "PBS-SHA256SUMS").write_text(f"{'0' * 64}  cpython-{bp.PY_VERSION}+{bp.PY_BUILD}-x86_64-unknown-linux-gnu-debug-full.tar.zst\n")
    with pytest.raises(SystemExit):
        bp.python_licenses("linux-x86_64")


def notice_entries(tmp_path, monkeypatch, target, role, notices=True):
    fake_fork_release(tmp_path, monkeypatch, notices=notices)
    fork_fetch = bp.fetch
    pbs = tmp_path / "pbs"
    pbs.mkdir()
    fake_python_full(pbs, monkeypatch, bp.TARGETS[target]["python"])
    pbs_fetch = bp.fetch
    vm_license = tmp_path / "vm-LICENSE"
    vm_license.write_bytes(b"VM APACHE")

    def fetch(url, name):
        if "python-build-standalone" in url:
            return pbs_fetch(url, name)
        if "VictoriaMetrics" in url:
            return vm_license
        return fork_fetch(url, name)

    monkeypatch.setattr(bp, "fetch", fetch)
    monkeypatch.setattr(bp, "CACHE", tmp_path / "cache")
    return dict(bp.third_party_files(target, role, ["Flask-3.1.3-py3-none-any.whl", "gevent-26.9.0-cp314-x.whl"]))


def test_the_notice_lines_fit_in_116_columns_except_unbreakable_urls(tmp_path, monkeypatch):
    """Phrases ajoutées selon la plateforme ou le rôle : remises en forme comme le reste (lisible dans un terminal)."""
    for target, role in (("windows-x86_64", "probe"), ("windows-x86_64", "server")):
        (tmp_path / role).mkdir()
        notice = notice_entries(tmp_path / role, monkeypatch, target, role)["THIRD_PARTY_NOTICES.txt"]
        for line in notice.decode().splitlines():
            assert len(line) <= 116 or "https://" in line, line
            assert not line.startswith("  ") or not line[2:3].isspace(), line


def test_the_server_package_carries_every_third_party_license_and_where_to_get_the_sources(tmp_path, monkeypatch):
    files = notice_entries(tmp_path, monkeypatch, "linux-x86_64", "server")
    notice = files["THIRD_PARTY_NOTICES.txt"].decode()
    for expected in (f"Grafana OSS {bp.GRAFANA_VERSION}", "GNU Affero General Public License",
                     f"https://github.com/grafana/grafana/tree/v{bp.GRAFANA_VERSION}",  # source correspondant (AGPL §6)
                     f"VictoriaMetrics {bp.VM_VERSION}", f"https://github.com/lbsou/iperf3v/releases/tag/{bp.IPERF3V_TAG}",
                     f"python-build-standalone {bp.PY_BUILD}", "Flask 3.1.3", "gevent 26.9.0",
                     "lib/webui/static/THIRD_PARTY_LICENSES.txt"):
        assert expected in notice, expected
    assert files["licenses/victoriametrics/LICENSE"] == b"VM APACHE"
    for plat in ("linux-x86_64", "windows-x86_64", "macos-arm64"):  # le serveur livre les bundles des trois
        assert files[f"licenses/iperf3v/{plat}/LICENSE"] == f"BSD {plat}".encode()
        assert files[f"licenses/iperf3v/{plat}/THIRD_PARTY_NOTICES.txt"] == f"TPN {plat}".encode()
    assert "licenses/iperf3v/<platform>/THIRD_PARTY_NOTICES.txt" in notice
    assert files["licenses/python/LICENSE.openssl-3.txt"] == b"APACHE"


def test_the_probe_package_lists_neither_grafana_nor_victoriametrics(tmp_path, monkeypatch):
    files = notice_entries(tmp_path, monkeypatch, "windows-x86_64", "probe")
    notice = files["THIRD_PARTY_NOTICES.txt"].decode()
    assert "Grafana" not in notice and "VictoriaMetrics" not in notice and "lib/webui" not in notice
    assert "cygwin1.dll" in notice and "vcruntime140" in notice  # source jointe à la release du fork (LGPL)
    assert files["licenses/iperf3v/windows-x86_64/LICENSE"] == b"BSD windows-x86_64"
    assert not any(name.startswith(("licenses/iperf3v/linux", "licenses/iperf3v/macos")) for name in files)
    assert not any(name.startswith("licenses/victoriametrics") for name in files)


def test_the_package_notices_are_written_next_to_the_readme_and_installed_with_the_code(tmp_path, monkeypatch):
    import inspect
    src = inspect.getsource(bp.build)
    assert 'a.add_bytes("THIRD_PARTY_NOTICES.txt"' in src and 'f"payload/app/{name}"' in src
    readme = (ROOT / "packaging" / "templates" / "README.txt").read_text(encoding="utf-8")
    assert "THIRD_PARTY_NOTICES.txt" in readme


def test_every_web_library_is_declared_with_its_license():
    """Chaque bibliothèque tierce de l'interface (tout ce qui n'est pas st_* ni st.*) figure dans THIRD_PARTY_LICENSES.txt
    et garde un en-tête de licence ; une bibliothèque ajoutée sans déclaration fait échouer ce test."""
    static = ROOT / "lib" / "webui" / "static"
    declared = (static / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
    paths = [line.split()[0] for line in declared.splitlines() if line.startswith(("bootstrap", "cytoscape", "fontawesome",
                                                                                    "jquery", "js/", "tableexport"))]
    for f in static.rglob("*"):
        rel = f.relative_to(static).as_posix()
        if not f.is_file() or f.name.startswith(("st_", "st.")) or rel.startswith("i18n/") or rel in (
                "favicon.svg", "THIRD_PARTY_LICENSES.txt"):
            continue
        assert any(rel.startswith(p) for p in paths), f"{rel} : bibliothèque non déclarée"
        if rel.endswith(".min.js"):
            head = f.read_bytes()[:600].decode("utf-8", "replace").lower()
            assert "licen" in head or "copyright" in head, f"{rel} : pas d'en-tête de licence"


def test_without_the_fork_notices_the_notice_promises_neither_them_nor_the_cygwin_source(tmp_path, monkeypatch):
    """Release du fork sans THIRD_PARTY_NOTICES.txt (avant v3.22.1-v6) : la notice n'affirme rien de faux."""
    monkeypatch.setattr(bp, "IPERF3V_NOTICES_REQUIRED", False)
    files = notice_entries(tmp_path, monkeypatch, "windows-x86_64", "probe", notices=False)
    notice = files["THIRD_PARTY_NOTICES.txt"].decode()
    assert "attached to the release" not in notice and "THIRD_PARTY_NOTICES.txt." not in notice
    assert files["licenses/iperf3v/windows-x86_64/LICENSE"] == b"BSD windows-x86_64"


def test_missing_fork_notices_stop_the_build_once_required(tmp_path, monkeypatch):
    import pytest
    fake_fork_release(tmp_path, monkeypatch, notices=False)
    monkeypatch.setattr(bp, "IPERF3V_NOTICES_REQUIRED", True)
    with pytest.raises(SystemExit):
        bp.iperf3v_bundles()


def test_a_python_without_zstd_falls_back_on_the_zstd_tool(tmp_path, monkeypatch):
    """Le Python de la CI peut être construit sans compression.zstd : l'outil zstd lit l'archive, sinon arrêt net."""
    import shutil
    import sys
    import pytest
    fake_python_full(tmp_path, monkeypatch, "x86_64-unknown-linux-gnu")
    archive = next(tmp_path.glob("*.tar.zst"))
    monkeypatch.setitem(sys.modules, "compression.zstd", None)  # import compression.zstd : ImportError
    if shutil.which("zstd"):
        assert dict(bp._zst_members(archive, "python/licenses/"))["LICENSE.cpython.txt"] == b"PSF"
    monkeypatch.setattr(bp.shutil, "which", lambda name: None)
    with pytest.raises(SystemExit):
        bp._zst_members(archive, "python/licenses/")


def test_sha256sums_has_unix_line_endings(tmp_path, monkeypatch):
    # Joint à la release GitHub : en CRLF (construction sous Windows), « sha256sum -c » échoue sous Linux
    monkeypatch.setattr(bp, "DIST", tmp_path)
    for name in ("a.tar.gz", "b.zip"):
        (tmp_path / name).write_bytes(name.encode())
        bp.record_sum(tmp_path / name)
    data = (tmp_path / "SHA256SUMS").read_bytes()
    assert b"\r" not in data and data.count(b"\n") == 2
    import hashlib
    assert data.startswith(hashlib.sha256(b"a.tar.gz").hexdigest().encode() + b"  a.tar.gz\n")


def test_the_server_notice_names_no_web_library_the_package_no_longer_carries(tmp_path, monkeypatch):
    """d3, dc.js et crossfilter retirés de l'interface (page Clients) : la notice les citait encore, avec la licence
    Apache-2.0 et « sauf un commentaire d'en-tête » (celui ajouté à crossfilter)."""
    notice = notice_entries(tmp_path, monkeypatch, "linux-x86_64", "server")["THIRD_PARTY_NOTICES.txt"].decode()
    for gone in ("D3", "dc.js", "crossfilter", "Apache-2.0, CC BY", "license header comment"):
        assert gone not in notice, gone
    # le thème Bootswatch est modifié (import Google Fonts retiré) : la notice et THIRD_PARTY_LICENSES le disent
    flat = " ".join(notice.split())
    assert "SYNTRAF changes none of it except the Bootswatch theme" in flat and "Google Fonts" in flat
    licenses = (bp.ROOT / "lib/webui/static/THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
    assert "modified by SYNTRAF: Google Fonts import removed" in " ".join(licenses.split())
    css = (bp.ROOT / "lib/webui/static/bootstrap5/bootswatch_darkly_5.min.css").read_text(encoding="utf-8")
    assert "fonts.googleapis" not in css


# --- Roues des paquets d'installation : cryptography 51.0.1 exigé, 50.0.2 livré (0.45.387 et 0.45.392) ---
# Le cache des roues ne dépendait que de la plateforme : après le changement d'exigence, il resservait les roues
# 50.0.2, et « pip install --no-index -r requirements.txt » (install.sh, install.ps1) ne trouvait pas 51.0.1.

def test_the_pinned_requirements_of_a_role_follow_the_included_files(tmp_path, monkeypatch):
    (tmp_path / "requirements_client.txt").write_text("psutil==7.2.2\n# note\ncryptography==50.0.2\n")
    (tmp_path / "requirements_server.txt").write_text("-r requirements_client.txt\nFlask==3.1.3\ninfluxdb_client==1.50.0\n")
    monkeypatch.setattr(bp, "ROOT", tmp_path)
    assert bp.pinned("probe") == {"psutil": "7.2.2", "cryptography": "50.0.2"}
    assert bp.pinned("server") == {"psutil": "7.2.2", "cryptography": "50.0.2", "flask": "3.1.3",
                                   "influxdb-client": "1.50.0"}


def test_a_pinned_requirement_without_its_wheel_is_reported(tmp_path, monkeypatch):
    (tmp_path / "requirements_client.txt").write_text("psutil==7.2.2\ntoml==0.10.2\ncryptography==51.0.1\n")
    monkeypatch.setattr(bp, "ROOT", tmp_path)
    files = [Path(n) for n in ("cryptography-50.0.2-cp311-abi3-win_amd64.whl", "psutil-7.2.2-cp37-abi3-win_amd64.whl",
                               "toml-0.10.2-py2.py3-none-any.whl")]
    assert bp.missing_wheels(files, "probe") == ["cryptography==51.0.1"]
    files[0] = Path("cryptography-51.0.1-cp311-abi3-win_amd64.whl")
    assert bp.missing_wheels(files, "probe") == []


def test_the_wheel_cache_changes_with_the_requirements(tmp_path, monkeypatch):
    (tmp_path / "requirements_client.txt").write_text("cryptography==50.0.2\n")
    monkeypatch.setattr(bp, "ROOT", tmp_path)
    monkeypatch.setattr(bp, "CACHE", tmp_path / "cache")
    calls = []

    def fake_run(cmd, **kw):  # pip download : une roue factice dans le dossier demandé
        dest = Path(cmd[cmd.index("--dest") + 1])
        calls.append(dest)
        (dest / "x-1.0-py3-none-any.whl").write_bytes(b"x")
    monkeypatch.setattr(bp.subprocess, "run", fake_run)
    first = bp.wheels("windows-x86_64", "probe")
    assert bp.wheels("windows-x86_64", "probe") == first and len(calls) == 1  # même exigences : cache
    (tmp_path / "requirements_client.txt").write_text("cryptography==51.0.1\n")
    second = bp.wheels("windows-x86_64", "probe")
    assert second != first and len(calls) == 2  # exigence changée : nouveau téléchargement
