"""Livraison d'iperf3v, côté sonde : annonce de la plateforme et de la version, binaire effectif, bundle rangé avec la
release avant la bascule, rattrapage à la connexion. Les messages sonde → serveur sont relayés en mémoire.

Tourne dans l'image du lab (dépendances de SYNTRAF)."""
import hashlib
import io
import json
import random
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import lib.st_process_and_thread  # noqa: F401 - ordre d'import du serveur
    from lib import st_children, st_conf_validation, st_iperf3_bundle, st_mesh, st_updater
    from lib.st_global import DefaultValues
    from lib.st_sockutil import ProtocolViolation
    from test_update_channel import keys, server_release, update_command  # noqa: F401 - fixtures
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

V = "3.22.1-v4"
PLATFORM = "linux-x86_64"


def bundle_bytes():
    """Bundle de plusieurs morceaux de 64 Kio (contenu peu compressible)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as t:
        for name, data in (("iperf3v", b"\x7fELF" + bytes(64)),
                           ("noise.dll", random.Random(7).randbytes(300_000))):  # incompressible
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return raw.getvalue()


@pytest.fixture
def env(server_release, keys, monkeypatch):
    """Serveur avec un bundle Linux ; sonde Linux gérée (binaire de l'installation) ; clé du serveur."""
    info, client = server_release
    folder = Path(DefaultValues.SYNTRAF_ROOT_DIR) / "iperf3v"
    folder.mkdir(parents=True, exist_ok=True)
    data = bundle_bytes()
    archive = folder / f"iperf3v-{V}-{PLATFORM}.tar.gz"
    archive.write_bytes(data)
    entry = {"file": archive.name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    (folder / "index.json").write_text(json.dumps({"version": V, "bundles": {PLATFORM: entry}}))
    monkeypatch.setattr(st_iperf3_bundle, "platform_name", lambda system=None, machine=None: PLATFORM)
    monkeypatch.setattr(st_iperf3_bundle, "binary_version", lambda binary, timeout=10: V)
    monkeypatch.setattr(st_iperf3_bundle, "binary_supports", lambda binary, timeout=10: True)
    monkeypatch.setattr(st_iperf3_bundle, "_binary_name", lambda system=None: "iperf3v")
    managed = st_iperf3_bundle.managed_path(client)
    managed.parent.mkdir(parents=True, exist_ok=True)
    managed.write_bytes(b"installed iperf3v")
    config = {"CLIENT": dict(keys[1]["CLIENT"]), "GLOBAL": {"IPERF3_BINARY_PATH": str(managed)}}
    offer = st_mesh.server_iperf3v_offer(None, PLATFORM)
    assert offer
    monkeypatch.setattr(st_mesh, "_RUNNING_RELEASE", ["0.0+running"])
    return SimpleNamespace(info=info, client=client, config=config, offer=offer, key=keys[0], archive=archive,
                           managed=str(managed))


def relay(monkeypatch, fail_at=None):
    """sock_send de la sonde → gestionnaires du serveur ; renvoie (comptes rendus, morceaux iperf3v demandés)."""
    answers, statuses, asked = [], [], []

    def send(sock, payload, command):
        if command == "GET_RELEASE_CHUNK":
            st_mesh.server_send_release_chunk("server-side", payload)
        elif command == "GET_IPERF3V_CHUNK":
            asked.append(payload)
            if fail_at is not None and len(asked) >= fail_at:
                raise ProtocolViolation("cut in the middle of a chunk")
            st_mesh.server_send_iperf3v_chunk("server-side", payload)
        elif command == "UPDATE_STATUS":
            statuses.append(payload)
        elif sock == "server-side":
            answers.append({"COMMAND": command, "PAYLOAD": payload})

    monkeypatch.setattr(st_mesh, "sock_send", send)
    monkeypatch.setattr(st_mesh, "sock_rcv", lambda sock, *a, **k: answers.pop(0))
    return statuses, asked


def running(env, monkeypatch, supervised=True):
    """La sonde tourne dans releases/0.0+running (dossier de sa release en service, désignée par le superviseur)."""
    d = env.client / "releases" / "0.0+running"
    d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv(st_updater.ENV_RELEASE, "0.0+running")
    if supervised:
        monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    else:
        monkeypatch.delenv(st_updater.ENV_CHILD, raising=False)
    return d


# ------------------------------------------------------------------------------------------- annonce et effectif

def test_the_probe_announces_its_platform_and_iperf3_version(env):
    assert st_mesh.client_iperf3_identity(env.config) == {"PLATFORM": PLATFORM, "IPERF3_VERSION": V}


def test_the_acceptance_offer_is_kept_and_a_server_without_offer_changes_nothing(env):
    st_mesh.client_note_acceptance(env.config, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": {"IPERF3V": env.offer}})
    assert env.config["CLIENT"]["_IPERF3V_OFFER"] == env.offer
    st_mesh.client_note_acceptance(env.config, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": None})
    assert env.config["CLIENT"]["_IPERF3V_OFFER"] is None


def test_the_configuration_uses_the_release_binary_when_managed(env, monkeypatch):
    rel = running(env, monkeypatch)
    for check in ("is_iperf3_support_timestamp", "is_iperf3_support_ssl"):  # binaire factice : contrôles acceptés
        monkeypatch.setattr(st_conf_validation, check, lambda c, binary: True)
    path = st_iperf3_bundle.install(str(env.archive), rel, env.offer["SHA256"], V)
    g = {"IPERF3_BINARY_PATH": env.managed}
    for _ in range(2):  # relu à chaque validation : même résultat
        st_conf_validation.apply_effective_iperf3({"CLIENT": {}, "GLOBAL": g})
        assert g["IPERF3_BINARY_PATH"] == path and g["_IPERF3_CONFIGURED"] == env.managed
    server = {"IPERF3_BINARY_PATH": env.managed}
    st_conf_validation.apply_effective_iperf3({"SERVER": {}, "GLOBAL": server})  # le serveur n'est jamais touché
    assert server == {"IPERF3_BINARY_PATH": env.managed}


@pytest.mark.parametrize("path", ["/usr/bin/iperf3", "DISABLE", ""])
def test_an_unmanaged_binary_is_never_replaced_nor_downloaded(env, monkeypatch, path):
    running(env, monkeypatch)
    env.config["GLOBAL"] = {"IPERF3_BINARY_PATH": path}
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    _, asked = relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked == []
    g = {"IPERF3_BINARY_PATH": path}
    st_conf_validation.apply_effective_iperf3({"CLIENT": {}, "GLOBAL": g})
    assert g["IPERF3_BINARY_PATH"] == path


# ------------------------------------------------------------------------------- avec la release (commande UPDATE)

def test_an_update_puts_the_bundle_in_the_new_release_before_switching(env, monkeypatch):
    running(env, monkeypatch)
    statuses, asked = relay(monkeypatch)
    st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key, IPERF3V=env.offer))
    cur = st_iperf3_bundle.current(env.client / "releases" / env.info["id"])
    assert cur and cur["sha256"] == env.offer["SHA256"] and len(asked) > 1
    assert statuses[-1] == {"RELEASE": env.info["id"], "STATE": "STAGED", "MESSAGE": "installed, switching"}
    assert st_updater.read_state(str(env.client))["restart"] is True


def test_the_same_bundle_is_copied_from_the_running_release(env, monkeypatch):
    rel = running(env, monkeypatch)
    st_iperf3_bundle.install(str(env.archive), rel, env.offer["SHA256"], V)
    statuses, asked = relay(monkeypatch)
    st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key, IPERF3V=env.offer))
    assert asked == [] and st_iperf3_bundle.current(env.client / "releases" / env.info["id"])["sha256"] == env.offer["SHA256"]


def test_a_failed_bundle_does_not_stop_the_update_and_is_reported(env, monkeypatch):
    running(env, monkeypatch)
    statuses, asked = relay(monkeypatch)
    bad = dict(env.offer, SHA256="f" * 64)  # la signature ne couvre plus cette empreinte
    st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key, IPERF3V=bad))
    assert statuses[-1]["STATE"] == "STAGED" and "iperf3v" in statuses[-1]["MESSAGE"]
    assert st_updater.read_state(str(env.client))["restart"] is True and asked == []
    assert st_iperf3_bundle.current(env.client / "releases" / env.info["id"]) is None


def test_an_update_without_offer_is_unchanged(env, monkeypatch):
    running(env, monkeypatch)
    statuses, asked = relay(monkeypatch)
    st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key))
    assert statuses[-1]["MESSAGE"] == "installed, switching" and asked == []


# -------------------------------------------------------------------------------------------- rattrapage

def test_catch_up_downloads_into_the_running_release_and_asks_a_restart(env, monkeypatch):
    rel = running(env, monkeypatch)
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    _, asked = relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is True
    assert len(asked) > 1 and st_iperf3_bundle.current(rel)["sha256"] == env.offer["SHA256"]
    assert st_updater.read_state(str(env.client))["restart"] is True
    assert not list((env.client / "releases").glob("download-*"))


def test_catch_up_does_nothing_when_the_release_already_has_this_bundle(env, monkeypatch):
    running(env, monkeypatch)
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is True
    _, asked = relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked == []


def test_catch_up_needs_the_supervisor_and_a_release_dir(env, monkeypatch):
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    _, asked = relay(monkeypatch)
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.delenv(st_updater.ENV_RELEASE, raising=False)  # code de l'installation : pas de release désignée
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False
    running(env, monkeypatch, supervised=False)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked == []


def test_an_interrupted_download_leaves_no_file_and_closes_the_session(env, monkeypatch):
    rel = running(env, monkeypatch)
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    relay(monkeypatch, fail_at=2)
    with pytest.raises(ProtocolViolation):
        st_mesh.client_iperf3v_catch_up(env.config, "client-side")
    assert st_iperf3_bundle.current(rel) is None and not list((env.client / "releases").glob("download-*"))


def test_a_bad_signature_another_platform_or_a_huge_size_is_refused(env, monkeypatch):
    running(env, monkeypatch)
    for bad in (dict(env.offer, SHA256="f" * 64), dict(env.offer, PLATFORM="windows-x86_64"),
                dict(env.offer, SIZE=10 ** 9), dict(env.offer, SIGNATURE=None), "garbage"):
        env.config["CLIENT"]["_IPERF3V_OFFER"] = bad
        _, asked = relay(monkeypatch)
        assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked == []


def test_strays_of_both_binaries_are_found(monkeypatch, tmp_path):
    import psutil
    a, b = tmp_path / "a", tmp_path / "b"

    class P:
        def __init__(self, pid, exe):
            self.pid, self.info = pid, {"pid": pid, "exe": str(exe)}
    pids = [10 ** 7 + n for n in range(3)]  # jamais le PID du test (exclu par strays)
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: [P(pids[0], a), P(pids[1], b), P(pids[2], tmp_path / "c")])
    monkeypatch.setattr(st_children, "is_orphan", lambda p: True)
    assert sorted(p.pid for p in st_children.strays([str(a), str(b), None])) == pids[:2]
    assert [p.pid for p in st_children.strays(str(a))] == pids[:1]


# ------------------------------------------------------------------------------------- relecture opus (correctifs)

def test_a_delivered_binary_that_fails_the_checks_falls_back_to_the_installation_one(env, monkeypatch):
    # P1 : un binaire livré refusé par la validation arrêtait la sonde en boucle ; elle garde celui de l'installation
    rel = running(env, monkeypatch)
    path = st_iperf3_bundle.install(str(env.archive), rel, env.offer["SHA256"], V)
    monkeypatch.setattr(st_conf_validation, "is_iperf3_support_timestamp", lambda c, binary: binary != path)
    g = {"IPERF3_BINARY_PATH": env.managed}
    st_conf_validation.apply_effective_iperf3({"CLIENT": {}, "GLOBAL": g})
    assert g["IPERF3_BINARY_PATH"] == env.managed and st_iperf3_bundle.is_failed(rel, env.offer["SHA256"])


def test_a_bundle_that_fails_is_not_downloaded_again_at_each_connection(env, monkeypatch):
    # P3 : une installation qui échoue toujours retéléchargeait tout le bundle à chaque connexion
    running(env, monkeypatch)
    monkeypatch.setattr(st_iperf3_bundle, "binary_version", lambda binary, timeout=10: "3.22.1-v9")
    env.config["CLIENT"]["_IPERF3V_OFFER"] = env.offer
    _, asked = relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked
    _, asked = relay(monkeypatch)
    assert st_mesh.client_iperf3v_catch_up(env.config, "client-side") is False and asked == []


def closed_relay(monkeypatch, status_fails=False):
    """Le serveur ferme la session pendant le bundle (réponse None) ; le compte rendu peut échouer (OSError)."""
    answers, statuses = [], []

    def send(sock, payload, command):
        if command == "GET_RELEASE_CHUNK":
            st_mesh.server_send_release_chunk("server-side", payload)
        elif command == "GET_IPERF3V_CHUNK":
            answers.append(None)
        elif command == "UPDATE_STATUS":
            if status_fails:
                raise BrokenPipeError("closed")
            statuses.append(payload)
        elif sock == "server-side":
            answers.append({"COMMAND": command, "PAYLOAD": payload})
    monkeypatch.setattr(st_mesh, "sock_send", send)
    monkeypatch.setattr(st_mesh, "sock_rcv", lambda sock, *a, **k: answers.pop(0))
    return statuses


@pytest.mark.parametrize("status_fails", [False, True])
def test_a_session_closed_during_the_bundle_of_an_update_still_switches(env, monkeypatch, status_fails):
    # P3 : réponse None traitée comme un échec ordinaire, puis BrokenPipe sur STAGED : release installée sans bascule
    running(env, monkeypatch)
    statuses = closed_relay(monkeypatch, status_fails)
    with pytest.raises(ProtocolViolation):
        st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key, IPERF3V=env.offer))
    state = st_updater.read_state(str(env.client))
    assert state["current"] == env.info["id"] and state["restart"] is True
    assert status_fails or statuses[-1]["STATE"] == "STAGED"


def test_a_lost_staged_report_still_switches(env, monkeypatch):
    running(env, monkeypatch)
    relay(monkeypatch)
    real = st_mesh.sock_send

    def send(sock, payload, command):
        if command == "UPDATE_STATUS":
            raise BrokenPipeError("closed")
        return real(sock, payload, command)
    monkeypatch.setattr(st_mesh, "sock_send", send)
    st_mesh.client_command_update(env.config, "client-side", update_command(env.info, env.key))
    assert st_updater.read_state(str(env.client))["restart"] is True


def test_a_delivered_binary_that_cannot_run_falls_back_instead_of_stopping_the_probe(env, monkeypatch):
    rel = running(env, monkeypatch)
    st_iperf3_bundle.install(str(env.archive), rel, env.offer["SHA256"], V)  # binaire factice : Exec format error
    g = {"IPERF3_BINARY_PATH": env.managed}
    st_conf_validation.apply_effective_iperf3({"CLIENT": {}, "GLOBAL": g})
    assert g["IPERF3_BINARY_PATH"] == env.managed and st_iperf3_bundle.is_failed(rel, env.offer["SHA256"])
