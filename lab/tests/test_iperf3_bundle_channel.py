"""Livraison d'iperf3v, côté serveur : annonce du bundle de la plateforme de chaque sonde (signé par la clé du
serveur), à l'acceptation et dans UPDATE, et téléchargement par morceaux (GET_IPERF3V_CHUNK).

Tourne dans l'image du lab (dépendances de SYNTRAF)."""
import base64
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import lib.st_process_and_thread  # noqa: F401 - ordre d'import du serveur
    from lib import st_channel_guard, st_identity, st_iperf3_bundle, st_mesh
    from lib.st_global import DefaultValues
    from test_update_channel import keys  # noqa: F401 - fixture
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

V = "3.22.1-v4"


def bundle_bytes(size=300_000):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as t:
        data = bytes(range(256)) * (size // 256)
        info = tarfile.TarInfo("iperf3v")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return raw.getvalue()


@pytest.fixture
def server_bundles(tmp_path, monkeypatch):
    """Code du serveur (release en service) avec un dossier iperf3v/ : un bundle Linux."""
    root = tmp_path / "server_code"
    folder = root / "iperf3v"
    folder.mkdir(parents=True)
    data = bundle_bytes()
    name = f"iperf3v-{V}-linux-x86_64.tar.gz"
    (folder / name).write_bytes(data)
    entry = {"file": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    (folder / "index.json").write_text(json.dumps({"version": V, "bundles": {"linux-x86_64": entry}}))
    monkeypatch.setattr(DefaultValues, "SYNTRAF_ROOT_DIR", root)
    monkeypatch.setattr(DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path / "install_code")
    monkeypatch.setattr(st_mesh, "RELEASE_CHUNK_BYTES", 64 * 1024)
    return data, entry


def test_a_probe_gets_the_bundle_of_its_platform_only(server_bundles, keys):
    data, entry = server_bundles
    offer = st_mesh.server_iperf3v_offer(None, "linux-x86_64")
    assert offer["PLATFORM"] == "linux-x86_64" and offer["VERSION"] == V
    assert offer["SHA256"] == entry["sha256"] and offer["SIZE"] == entry["size"]
    assert st_mesh.server_iperf3v_offer(None, "windows-x86_64") is None


def test_an_unknown_or_missing_platform_gets_nothing(server_bundles, keys):
    for platform in (None, "", "linux-arm64", 42, "../x"):
        assert st_mesh.server_iperf3v_offer(None, platform) is None


def test_a_server_without_bundles_offers_nothing(tmp_path, keys, monkeypatch):
    monkeypatch.setattr(DefaultValues, "SYNTRAF_ROOT_DIR", tmp_path / "a")
    monkeypatch.setattr(DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path / "b")
    assert st_mesh.server_iperf3v_offer(None, "linux-x86_64") is None


def test_the_offer_is_signed_by_the_server_key(server_bundles, keys):
    offer = st_mesh.server_iperf3v_offer(None, "linux-x86_64")
    pem = keys[1]["CLIENT"]["_SERVER_PUBLIC_PEM"]
    name = st_iperf3_bundle.message_name(V, "linux-x86_64")
    assert st_identity.verify_release(pem, name, offer["SHA256"], offer["SIZE"], offer["SIGNATURE"])
    assert not st_identity.verify_release(pem, st_iperf3_bundle.message_name(V, "windows-x86_64"), offer["SHA256"],
                                          offer["SIZE"], offer["SIGNATURE"])


def test_update_carries_the_offer(keys, monkeypatch):
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c: sent.append((c, p)))
    offer = {"PLATFORM": "linux-x86_64", "VERSION": V, "SHA256": "a" * 64, "SIZE": 1, "SIGNATURE": "s"}
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [{"ACTION": "UPDATE", "RELEASE": "r", "SHA256": "s",
                                                            "SIZE": 1, "IPERF3V": offer}]}, "sock")
    assert sent[0][0] == "UPDATE" and sent[0][1]["IPERF3V"] == offer


def test_chunks_rebuild_the_bundle(server_bundles, monkeypatch):
    data, entry = server_bundles
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c: sent.append((c, p)))
    got, offset = b"", 0
    while True:
        st_mesh.server_send_iperf3v_chunk("sock", {"PLATFORM": "linux-x86_64", "SHA256": entry["sha256"], "OFFSET": offset})
        command, payload = sent.pop()
        assert command == "IPERF3V_CHUNK" and "ERROR" not in payload
        piece = base64.b64decode(payload["DATA"])
        got += piece
        offset += len(piece)
        if payload["EOF"]:
            break
    assert got == data


def test_chunks_refuse_an_unknown_digest_or_platform(server_bundles, monkeypatch):
    data, entry = server_bundles
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c: sent.append((c, p)))
    for payload in ({"PLATFORM": "linux-x86_64", "SHA256": "0" * 64, "OFFSET": 0},
                    {"PLATFORM": "windows-x86_64", "SHA256": entry["sha256"], "OFFSET": 0},
                    {"PLATFORM": "linux-x86_64", "SHA256": entry["sha256"], "OFFSET": -5},
                    {"PLATFORM": "linux-x86_64", "SHA256": entry["sha256"], "OFFSET": "x"}):
        st_mesh.server_send_iperf3v_chunk("sock", payload)
        command, answer = sent.pop()
        assert command == "IPERF3V_CHUNK" and answer.get("ERROR")


def test_the_guard_accepts_get_iperf3v_chunk_and_wants_an_object():
    ok = {"COMMAND": "GET_IPERF3V_CHUNK", "PAYLOAD": {"PLATFORM": "linux-x86_64", "SHA256": "a" * 64, "OFFSET": 0}}
    assert st_channel_guard.message_error(ok) is None
    assert st_channel_guard.message_error({"COMMAND": "GET_IPERF3V_CHUNK", "PAYLOAD": "x"})


def test_platform_and_iperf3_version_are_kept_on_the_client():
    from lib.st_obj_cc_client import cc_client
    obj = cc_client("NEW", None, "", False, "NODE_A")
    st_mesh.note_probe_iperf3(obj, {"PLATFORM": "linux-x86_64", "IPERF3_VERSION": V})
    assert obj.platform == "linux-x86_64" and obj.iperf3_version == V
    st_mesh.note_probe_iperf3(obj, {"PLATFORM": "../evil", "IPERF3_VERSION": "x" * 500})
    assert obj.platform is None and len(obj.iperf3_version) <= 40
    st_mesh.note_probe_iperf3(obj, {})  # sonde ancienne
    assert obj.platform is None and obj.iperf3_version is None


def test_the_acceptance_message_carries_the_offer(server_bundles, keys, monkeypatch):
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c: sent.append((c, p)))
    st_mesh.server_send_acceptance("sock", None, "linux-x86_64")
    command, payload = sent[0]
    assert command == "AUTHENTICATION SUCCESSFUL" and payload["IPERF3V"]["PLATFORM"] == "linux-x86_64"
    sent.clear()
    st_mesh.server_send_acceptance("sock", None, None)  # plateforme inconnue : pas d'offre, seulement les capacités
    assert sent == [("AUTHENTICATION SUCCESSFUL", {"CAPABILITIES": ["PMTU", "TARGETS"]})]


def test_the_known_client_takes_the_platform_and_iperf3_version_of_its_session():
    # trouvé au lab : la fiche du client (dict_of_clients) ne recevait pas ces champs de la session ; la page Mises à
    # jour affichait « — » et UPDATE partait sans l'offre du bundle
    from lib.st_obj_cc_client import cc_client
    known, session = cc_client("NEW", None, "", False, "NODE_A"), cc_client("CONNECTED", None, "", False, "NODE_A")
    st_mesh.note_probe_iperf3(session, {"PLATFORM": "linux-x86_64", "IPERF3_VERSION": V})
    session.release_id, session.capabilities = "r2", {"LIVE_CONFIG"}
    st_mesh.adopt_session_fields(known, session)
    assert (known.platform, known.iperf3_version) == ("linux-x86_64", V)
    assert known.release_id == "r2" and known.capabilities == {"LIVE_CONFIG"} and known.status == "CONNECTED"
