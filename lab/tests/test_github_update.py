"""Mise à jour du serveur depuis les releases GitHub (lib/st_github_update.py) : vérification, signature du projet,
installation par le superviseur (st_updater) avec retour arrière automatique."""
import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from lib import st_github_update as gu  # noqa: E402

KEY = ed25519.Ed25519PrivateKey.generate()
PUB = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
ARCHIVE = b"release archive bytes"
API = "https://api.github.com/repos/lbsou/syntraf/releases/latest"


def release(version="0.45.20", signed=True, archive=ARCHIVE, key=KEY):
    """Un faux GitHub : {url: octets}."""
    rid = f"{version}+abc123"
    manifest = gu.manifest_bytes({"version": version, "id": rid, "file": f"syntraf-{rid}.tar.gz",
                                  "sha256": hashlib.sha256(ARCHIVE).hexdigest(), "size": len(ARCHIVE),
                                  "profile": "full"})
    base = f"https://github.com/lbsou/syntraf/releases/download/v{version}/"
    assets = [{"name": f"syntraf-{rid}.tar.gz", "browser_download_url": base + f"syntraf-{rid}.tar.gz"}]
    files = {base + f"syntraf-{rid}.tar.gz": archive}
    if signed:
        files[base + f"syntraf-release-{version}.json"] = manifest
        files[base + f"syntraf-release-{version}.json.sig"] = gu.sign(manifest, key).encode()
        assets += [{"name": f"syntraf-release-{version}.json", "browser_download_url": base + f"syntraf-release-{version}.json"},
                   {"name": f"syntraf-release-{version}.json.sig", "browser_download_url": base + f"syntraf-release-{version}.json.sig"}]
    files[API] = json.dumps({"tag_name": f"v{version}", "html_url": f"https://github.com/lbsou/syntraf/releases/tag/v{version}",
                             "published_at": "2026-11-25T10:00:00Z", "assets": assets}).encode()

    def http_get(url):
        if url not in files:
            raise OSError(f"404 {url}")
        return files[url]
    return http_get


def test_versions_compare_numerically():
    assert gu.parse_version("v0.45.10") == (0, 45, 10)
    assert gu.is_newer("0.45.10", "0.45.9") and not gu.is_newer("0.45.9", "0.45.10")
    assert not gu.is_newer("0.45.13", "0.45.13")


def test_a_signed_manifest_verifies_and_any_change_is_refused():
    m = gu.manifest_bytes({"version": "1.0.0", "id": "1.0.0+x", "file": "syntraf-1.0.0+x.tar.gz", "sha256": "a" * 64, "size": 1,
                           "profile": "full"})
    sig = gu.sign(m, KEY)
    assert gu.verify(m, sig, [PUB])["version"] == "1.0.0"
    with pytest.raises(gu.UpdateError):
        gu.verify(m.replace(b"1.0.0", b"9.9.9"), sig, [PUB])
    other = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(gu.UpdateError):
        gu.verify(m, gu.sign(m, other), [PUB])


def test_a_newer_signed_release_is_offered():
    st = gu.check(release(), "0.45.13", keys=[PUB])
    assert st["available"] is True and st["latest"] == "0.45.20" and st["current"] == "0.45.13"
    assert st["url"].endswith("/v0.45.20") and st["error"] is None


def test_an_unsigned_release_is_never_offered():
    st = gu.check(release(signed=False), "0.45.13", keys=[PUB])
    assert st["available"] is False and "signed" in st["note"]


def test_the_same_version_is_up_to_date():
    st = gu.check(release(version="0.45.13"), "0.45.13", keys=[PUB])
    assert st["available"] is False and st["latest"] == "0.45.13"


def test_github_unreachable_is_reported_not_raised():
    def down(url):
        raise OSError("network unreachable")
    st = gu.check(down, "0.45.13", keys=[PUB])
    assert st["available"] is False and "unreachable" in st["error"]


def test_apply_downloads_verifies_then_lets_the_supervisor_switch(tmp_path):
    staged, restarted = [], []
    out = gu.apply(release(), "0.45.13", str(tmp_path), "/opt/python3", keys=[PUB],
                   stage=lambda base, path, sha, rid, py: staged.append((base, Path(path).read_bytes(), sha, rid, py)),
                   request_restart=lambda base: restarted.append(base))
    assert out == {"version": "0.45.20", "release": "0.45.20+abc123"}
    assert staged == [(str(tmp_path), ARCHIVE, hashlib.sha256(ARCHIVE).hexdigest(), "0.45.20+abc123", "/opt/python3")]
    assert restarted == [str(tmp_path)]


def test_apply_refuses_a_release_signed_by_another_key(tmp_path):
    with pytest.raises(gu.UpdateError):
        gu.apply(release(key=ed25519.Ed25519PrivateKey.generate()), "0.45.13", str(tmp_path), "py", keys=[PUB],
                 stage=lambda *a: pytest.fail("staged"), request_restart=lambda b: pytest.fail("restarted"))


def test_apply_refuses_an_archive_that_does_not_match_its_signed_digest(tmp_path):
    with pytest.raises(gu.UpdateError):
        gu.apply(release(archive=b"tampered"), "0.45.13", str(tmp_path), "py", keys=[PUB],
                 stage=lambda *a: pytest.fail("staged"), request_restart=lambda b: pytest.fail("restarted"))


def test_apply_never_goes_back_to_an_older_version(tmp_path):
    with pytest.raises(gu.UpdateError):
        gu.apply(release(version="0.45.10"), "0.45.13", str(tmp_path), "py", keys=[PUB],
                 stage=lambda *a: pytest.fail("staged"), request_restart=lambda b: pytest.fail("restarted"))


def test_the_project_key_is_built_in():
    assert gu.PUBLIC_KEYS and all("BEGIN PUBLIC KEY" in k for k in gu.PUBLIC_KEYS)
    assert base64  # (import gardé)


def test_a_proxy_url_is_validated():
    for ok in ("http://proxy.example:3128", "http://user:p%40ss@10.0.0.1:8080", "https://proxy.example"):
        assert gu.valid_proxy(ok), ok
    for bad in ("proxy:3128", "ftp://proxy:21", "http://", "http://proxy:99999", "socks5://proxy:1080"):
        assert not gu.valid_proxy(bad), bad


def test_the_proxy_password_is_never_shown():
    assert gu.mask_proxy("http://user:secret@proxy:3128") == "http://user:***@proxy:3128"
    assert gu.mask_proxy("http://proxy:3128") == "http://proxy:3128"
    assert gu.mask_proxy("") == ""


def test_requests_go_through_the_configured_proxy():
    import urllib.request
    handlers = [h for h in gu.opener("http://user:pw@proxy.example:3128").handlers
                if isinstance(h, urllib.request.ProxyHandler)]
    assert handlers and handlers[0].proxies == {"http": "http://user:pw@proxy.example:3128",
                                                "https": "http://user:pw@proxy.example:3128"}


def test_the_checker_uses_the_proxy_of_the_settings(monkeypatch):
    seen = []
    monkeypatch.setattr(gu, "http_get", lambda url, proxy=None: seen.append(proxy) or (_ for _ in ()).throw(OSError("refused")))
    st = gu.Checker().run_now({"GLOBAL": {"UPDATE_PROXY": "http://u:secret@proxy.example:3128"}}, "0.45.14")
    assert seen == ["http://u:secret@proxy.example:3128"]
    assert "secret" not in st["error"] and "proxy.example:3128" in st["error"]
    assert st["proxy"] == "http://u:***@proxy.example:3128"


# ---------------------------------------------------------------- bundles iperf3v joints à la release

BUNDLE = b"iperf3v linux bundle bytes"


def with_bundles(get, version="0.45.20", signed=True, bundle=BUNDLE, key=KEY, syntraf_version=None):
    """Ajoute à un faux GitHub les bundles et leur manifeste signé (syntraf-iperf3v-<version>.json)."""
    import json as _json
    base = f"https://github.com/lbsou/syntraf/releases/download/v{version}/"
    name = "iperf3v-3.22.1-v4-linux-x86_64.tar.gz"
    manifest = gu.bundles_manifest_bytes({"syntraf_version": syntraf_version or version, "iperf3v_version": "3.22.1-v4",
                                          "bundles": {"linux-x86_64": {"file": name, "size": len(BUNDLE),
                                                                       "sha256": hashlib.sha256(BUNDLE).hexdigest()}}})
    extra = {base + name: bundle, base + f"syntraf-iperf3v-{version}.json": manifest}
    if signed:
        extra[base + f"syntraf-iperf3v-{version}.json.sig"] = gu.sign(manifest, key).encode()
    api = _json.loads(get(API))
    api["assets"] += [{"name": u.rsplit("/", 1)[1], "browser_download_url": u} for u in extra]
    extra[API] = _json.dumps(api).encode()

    def http_get(url):
        return extra[url] if url in extra else get(url)
    return http_get


def apply_with(tmp_path, get):
    out = gu.apply(get, "0.45.13", str(tmp_path), "/opt/python3", keys=[PUB],
                   stage=lambda base, path, sha, rid, py: None, request_restart=lambda base: None)
    return out, tmp_path / "releases" / "0.45.20+abc123" / "iperf3v"


def test_a_github_update_stores_the_bundles_beside_the_staged_release(tmp_path):
    out, folder = apply_with(tmp_path, with_bundles(release()))
    assert out["release"] == "0.45.20+abc123"
    index = json.loads((folder / "index.json").read_text())
    assert index["version"] == "3.22.1-v4" and (folder / index["bundles"]["linux-x86_64"]["file"]).read_bytes() == BUNDLE


def test_a_bad_bundle_does_not_stop_the_server_update(tmp_path):
    out, folder = apply_with(tmp_path, with_bundles(release(), bundle=b"tampered"))
    assert out["release"] == "0.45.20+abc123" and not (folder / "index.json").exists()


def test_unsigned_or_foreign_bundles_are_ignored(tmp_path):
    other = ed25519.Ed25519PrivateKey.generate()
    for get in (with_bundles(release(), signed=False), with_bundles(release(), key=other),
                with_bundles(release(), syntraf_version="0.45.19")):
        out, folder = apply_with(tmp_path, get)
        assert out["release"] == "0.45.20+abc123" and not (folder / "index.json").exists()


def test_a_release_without_bundles_changes_nothing(tmp_path):
    out, folder = apply_with(tmp_path, release())
    assert out["release"] == "0.45.20+abc123" and not folder.exists()


def test_the_release_manifest_keeps_its_fields_for_older_servers():
    assert gu.MANIFEST_FIELDS == ("version", "id", "file", "sha256", "size", "profile")
