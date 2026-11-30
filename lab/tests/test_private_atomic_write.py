"""Écriture des fichiers sensibles (clés privées, versions de configuration) : un échec en cours d'écriture ne doit
jamais laisser un fichier vide ou tronqué à la place de l'ancien, ni un temporaire orphelin. Tourne dans l'image du
lab pour les parties qui utilisent cryptography."""
import datetime as dt
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_files  # noqa: E402

OLD = b"ANCIENNE CLE"


def only(directory):
    return sorted(p.name for p in Path(directory).iterdir())


class Boom(Exception):
    pass


def test_atomic_write_creates_the_file_with_private_rights(tmp_path):
    target = tmp_path / "secret.pem"
    st_files.write_private_atomic(target, b"abc")
    assert target.read_bytes() == b"abc"
    assert only(tmp_path) == ["secret.pem"]
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_accepts_text(tmp_path):
    target = tmp_path / "v.toml"
    st_files.write_private_atomic(target, "é = 1\n")
    assert target.read_text(encoding="utf-8") == "é = 1\n"


def test_atomic_write_failure_keeps_the_old_file_and_leaves_no_temporary(tmp_path, monkeypatch):
    target = tmp_path / "secret.pem"
    target.write_bytes(OLD)
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disque plein")))
    with pytest.raises(OSError):
        st_files.write_private_atomic(target, b"NOUVELLE")
    assert target.read_bytes() == OLD
    assert only(tmp_path) == ["secret.pem"]


def test_atomic_write_of_wrong_type_keeps_the_old_file(tmp_path):
    target = tmp_path / "secret.pem"
    target.write_bytes(OLD)
    with pytest.raises(TypeError):
        st_files.write_private_atomic(target, 12345)
    assert target.read_bytes() == OLD
    assert only(tmp_path) == ["secret.pem"]


# ---------------------------------------------------------------------------------- appelants

class StrKey:
    """Clé dont private_bytes renvoie un type invalide : f.write() échoue, après l'ouverture du fichier."""
    def __init__(self, real):
        self.real = real

    def private_bytes(self, *a, **k):
        return 12345  # ni octets ni texte

    def public_key(self):
        return self.real.public_key()


def no_encryption_fails(module):
    """Remplace serialization.NoEncryption (appelé au moment d'écrire la clé) par une erreur."""
    import types
    ns = types.SimpleNamespace(**{n: getattr(module.serialization, n) for n in dir(module.serialization)
                                  if not n.startswith("__")})
    ns.NoEncryption = lambda: (_ for _ in ()).throw(Boom("sérialisation impossible"))
    return ns


def test_config_snapshot_failure_leaves_no_truncated_version(tmp_path):
    from lib import st_config_store as store
    config = tmp_path / "config.toml"
    config.write_text("A = 1\n")
    with pytest.raises(TypeError):
        store._snapshot(str(config), 12345, dt.datetime.now(dt.timezone.utc))
    history = Path(store.history_dir(str(config)))
    assert not history.exists() or only(history) == []


def test_gen_rsa_iperf3_failure_keeps_the_old_private_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from lib import st_crypto
    import logging
    key_file = tmp_path / "private_key_iperf.pem"
    key_file.write_bytes(OLD)
    real = st_crypto.rsa.generate_private_key
    monkeypatch.setattr(st_crypto.rsa, "generate_private_key", lambda *a, **k: StrKey(real(public_exponent=65537,
                                                                                         key_size=2048)))
    st_crypto.gen_rsa_iperf3(logging.getLogger("t"), {"GLOBAL": {"IPERF3_RSA_KEY_DIRECTORY": str(tmp_path)},
                                                      "SERVER": {}})
    assert key_file.read_bytes() == OLD
    assert only(tmp_path) == ["private_key_iperf.pem"]


def test_gen_cert_failure_keeps_the_old_private_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from lib import st_crypto
    import logging
    key_file = tmp_path / "private_key_srv.pem"
    key_file.write_bytes(OLD)
    monkeypatch.setattr(st_crypto, "serialization", no_encryption_fails(st_crypto))
    # la fin de gen_cert met à jour la configuration : sans objet ici
    for name in ("write_public_key_to_config_file", "write_private_key_path_to_config_file",
                 "write_certificate_path_to_config_file"):
        monkeypatch.setattr(st_crypto, name, lambda *a, **k: True)
    st_crypto.gen_cert(logging.getLogger("t"), str(tmp_path), "srv", {}, {}, "SERVER")
    assert key_file.read_bytes() == OLD
    assert only(tmp_path) == ["private_key_srv.pem"]


def test_ensure_self_signed_failure_keeps_the_old_private_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from lib import st_crypto
    key_file = tmp_path / "private_key_x.pem"
    key_file.write_bytes(OLD)  # clé présente, certificat absent : le certificat est régénéré
    monkeypatch.setattr(st_crypto, "serialization", no_encryption_fails(st_crypto))
    with pytest.raises(Boom):
        st_crypto.ensure_self_signed(str(tmp_path), "x")
    assert key_file.read_bytes() == OLD
    assert only(tmp_path) == ["private_key_x.pem"]


def test_certstore_create_csr_failure_keeps_the_old_pending_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from lib import st_certs
    store = st_certs.CertStore(str(tmp_path))
    store.create_csr("webui", "srv.example", ["srv.example"])
    key_path = Path(store.pending_key_path("webui"))
    old = key_path.read_bytes()
    monkeypatch.setattr(st_certs, "_key_pem", lambda key: (_ for _ in ()).throw(Boom("sérialisation impossible")))
    with pytest.raises(Boom):
        store.create_csr("webui", "srv.example", ["srv.example"])
    assert key_path.read_bytes() == old
    assert not [n for n in only(key_path.parent) if n.endswith(".tmp")]


def test_certstore_install_failure_keeps_the_old_installed_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from lib import st_certs
    store = st_certs.CertStore(str(tmp_path))
    cert_file, key_file = store.installed_paths("webui")
    os.makedirs(os.path.dirname(key_file), exist_ok=True)
    Path(key_file).write_bytes(OLD)
    Path(cert_file).write_bytes(b"ANCIEN CERTIFICAT")
    monkeypatch.setattr(store, "check", lambda service, pem: ([], 12345))  # clé de type invalide : échec à l'écriture
    with pytest.raises(TypeError):
        store.install("webui", "peu importe")
    assert Path(key_file).read_bytes() == OLD
    assert Path(cert_file).read_bytes() == b"ANCIEN CERTIFICAT"


def test_mesh_save_credentials_failure_keeps_the_old_files(tmp_path, monkeypatch):
    """Clé privée iperf3 du client et credentials.csv (lib/st_mesh.py) : écriture atomique."""
    pytest.importorskip("gevent")
    from lib import st_mesh
    key, creds = tmp_path / "private_key_iperf_client.pem", tmp_path / "credentials.csv"
    key.write_bytes(OLD)
    creds.write_text("ancien,hash")
    data = {"PAYLOAD": {"CLIENT": {"RSA_KEY_LISTENERS": "NOUVELLE CLE", "RSA_KEY_CONNECTORS": "PUB"}}}
    config = {"GLOBAL": {"IPERF3_RSA_KEY_DIRECTORY": str(tmp_path)},
              "CLIENT": {"IPERF3_USERNAME": "u", "IPERF3_HASH": "h"}}
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disque plein")))
    try:
        st_mesh.save_credentials(data, config)
    except OSError:
        pass
    assert key.read_bytes() == OLD
    assert creds.read_text() == "ancien,hash"
    assert not [n for n in only(tmp_path) if n.endswith(".tmp")]
