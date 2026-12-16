"""Lot 23 : le superviseur de l'installation n'est jamais remplacé par une mise à jour à distance, et l'échéance de
confirmation (CONFIRM_GRACE_S) est calculée par lui, ancien ou nouveau, depuis pending.since de state.json.

A (S014) : l'échéance ne doit courir que si le serveur est joignable. L'ENFANT (donc efficace sous un ancien superviseur)
avance pending.since quand la connexion échoue au niveau réseau, et pas pour une erreur TLS ou d'authentification.
B : relève automatique du superviseur par un enfant confirmé (SUPERVISOR_VERSION, essai préalable, remplacement,
relance par le service). Le superviseur de référence est celui de 0.45.46 (lab/tests/data/st_updater_0_45_46.py :
git show e465aa7:lib/st_updater.py)."""
import errno
import importlib.util
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest

REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
from lib import st_release  # noqa: E402
from lib import st_updater as up  # noqa: E402

OLD_FILE = Path(__file__).resolve().parent / "data" / "st_updater_0_45_46.py"
LIB = os.path.join(REPO, "lib")
T0 = 1_000_000.0
# Variables d'environnement de la relève (littérales : un test rouge échoue, il n'empêche pas la collecte)
ENV_RESTARTER = "SYNTRAF_SUPERVISOR_RESTARTER"
ENV_UPGRADE_AFTER = "SYNTRAF_SUPERVISOR_UPGRADE_AFTER_S"
ENV_SUPERVISOR_VERSION = "SYNTRAF_SUPERVISOR_VERSION"
ENV_HANDOVER_AT = "SYNTRAF_SUPERVISOR_HANDOVER_AT"


def load_old():
    spec = importlib.util.spec_from_file_location("st_updater_0_45_46", OLD_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OLD = load_old()


def write_state(base, **fields):
    folder = Path(base) / "releases"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "state.json").write_text(json.dumps(fields, indent=1), encoding="utf-8")


def raw_state(base):
    return json.loads((Path(base) / "releases" / "state.json").read_text(encoding="utf-8"))


def counter(base):
    """Compteur de relève (releases/supervisor_upgrade.json, hors de state.json : le superviseur v1 réécrit celui-ci
    avec ses 5 champs) ; None s'il n'existe pas."""
    path = Path(base) / "releases" / "supervisor_upgrade.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


@pytest.fixture
def restore_signals():
    saved = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)}
    yield
    for n, h in saved.items():
        signal.signal(n, h)


# ======================================================================================== A : échéance et réseau

def pending_base(tmp_path, since=T0):
    write_state(tmp_path, current="r2", previous="r1", pending={"id": "r2", "since": since, "attempts": 1},
                failed=[])
    return str(tmp_path)


@pytest.mark.parametrize("module", [up, OLD], ids=["superviseur-actuel", "superviseur-0.45.46"])
def test_pending_without_network_is_not_overdue_for_24_hours(tmp_path, module):
    """Une release pending sans réseau n'est pas « overdue » après 600 s, ni après des heures ; elle l'est 24 h après
    le premier report."""
    base = pending_base(tmp_path)
    assert module.overdue(base, now=T0 + 601)      # sans report, l'échéance court (comportement inchangé)
    write_state(base, current="r2", previous="r1", pending={"id": "r2", "since": T0, "attempts": 1}, failed=[])
    now = T0
    while now < T0 + up.MAX_NETWORK_HOLD_S:
        now += 60
        up.hold_confirmation(base, "r2", now=now)      # la connexion échoue, une fois par minute
        assert not module.overdue(base, now=now + 599)
    assert raw_state(base)["pending"]["held_since"] == T0 + 60          # le premier report est conservé
    # le garde-fou : plus de report 24 h après le premier ; l'échéance court alors
    assert not up.hold_confirmation(base, "r2", now=T0 + 60 + up.MAX_NETWORK_HOLD_S + 61)
    assert module.overdue(base, now=T0 + 60 + up.MAX_NETWORK_HOLD_S + 61 + 601)


def test_hold_is_at_most_once_a_minute_and_touches_only_pending_times(tmp_path):
    write_state(tmp_path, current="r2", previous="r1", restart=True, failed=[{"id": "x", "reason": "y", "at": 1}],
                pending={"id": "r2", "since": T0, "attempts": 2, "note": "garde"},
                supervisor_upgrade={"to": 2, "attempts": 1, "at": 5}, inconnu={"a": 1})
    before = raw_state(tmp_path)
    assert not up.hold_confirmation(str(tmp_path), "r2", now=T0 + 59)
    assert raw_state(tmp_path) == before
    assert up.hold_confirmation(str(tmp_path), "r2", now=T0 + 60)
    assert not up.hold_confirmation(str(tmp_path), "r2", now=T0 + 119)
    after = raw_state(tmp_path)
    expected = json.loads(json.dumps(before))
    expected["pending"].update(since=T0 + 60, held_since=T0 + 60)
    assert after == expected
    assert up.hold_confirmation(str(tmp_path), "r2", now=T0 + 400)
    assert raw_state(tmp_path)["pending"]["since"] == T0 + 400
    assert raw_state(tmp_path)["pending"]["held_since"] == T0 + 60


def test_hold_ignores_another_release_or_no_pending(tmp_path):
    base = pending_base(tmp_path)
    assert not up.hold_confirmation(base, "autre", now=T0 + 500)
    write_state(tmp_path, current="r2", previous="r1", pending=None, failed=[])
    assert not up.hold_confirmation(str(tmp_path), "r2", now=T0 + 500)
    assert raw_state(tmp_path)["pending"] is None
    assert not up.hold_confirmation(str(tmp_path / "absent"), "r2", now=T0 + 500)   # pas de state.json : rien créé
    assert not (tmp_path / "absent").exists()


def test_old_supervisor_keeps_the_postponed_deadline_and_loses_new_fields_harmlessly(tmp_path):
    """Compatibilité state.json : l'ancien read_state garde pending.held_since ; il ignore (et, s'il réécrit l'état,
    perd) les champs qu'il ne connaît pas ; le compteur de relève, lui, est dans un fichier à part."""
    write_state(tmp_path, current="r2", previous="r1", pending={"id": "r2", "since": T0, "attempts": 1},
                failed=[], inconnu={"a": 1})
    (tmp_path / "releases" / "supervisor_upgrade.json").write_text('{"to": 2, "attempts": 1, "at": 1}', encoding="utf-8")
    up.hold_confirmation(str(tmp_path), "r2", now=T0 + 100)
    state = OLD.read_state(str(tmp_path))
    assert state["pending"]["since"] == T0 + 100 and state["pending"]["held_since"] == T0 + 100
    OLD._write_state(str(tmp_path), state)                       # l'ancien superviseur réécrit l'état
    assert "inconnu" not in raw_state(tmp_path)
    assert counter(tmp_path) == {"to": 2, "attempts": 1, "at": 1}
    assert up.read_state(str(tmp_path))["pending"]["held_since"] == T0 + 100


def test_upgrade_counter_is_read_from_its_own_file(tmp_path):
    (tmp_path / "releases").mkdir()
    assert up._read_upgrade(str(tmp_path)) is None
    (tmp_path / "releases" / "supervisor_upgrade.json").write_text('{"to": 2, "attempts": 2, "at": 12.5}', encoding="utf-8")
    assert up._read_upgrade(str(tmp_path)) == {"to": 2, "attempts": 2, "at": 12.5}
    (tmp_path / "releases" / "supervisor_upgrade.json").write_text('"pas un objet"', encoding="utf-8")
    assert up._read_upgrade(str(tmp_path)) is None
    assert "supervisor_upgrade" not in up.read_state(str(tmp_path))


# ----------------------------------------------------------------- côté enfant : quelles erreurs reportent l'échéance

@pytest.fixture
def mesh(tmp_path, monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(up.ENV_RELEASE, "r2")
    monkeypatch.setattr(st_mesh.DefaultValues, "SYNTRAF_INSTALL_DIR", tmp_path)
    write_state(tmp_path, current="r2", previous="r1", pending={"id": "r2", "since": time.time() - 300, "attempts": 1},
                failed=[])
    return st_mesh


def config_for(host, port):
    return {"CLIENT": {"SERVER": host, "SERVER_PORT": str(port)}}


def since_of(tmp_path):
    return raw_state(tmp_path)["pending"]["since"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_connection_refused_postpones_the_deadline(mesh, tmp_path):
    before = since_of(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("127.0.0.1", free_port()))
    assert since_of(tmp_path) > before
    assert raw_state(tmp_path)["pending"]["held_since"] == since_of(tmp_path)


def test_unknown_server_name_postpones_the_deadline(mesh, tmp_path, monkeypatch):
    def unknown(name):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(mesh.socket, "gethostbyname", unknown)
    before = since_of(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("introuvable.invalid", 443))
    assert since_of(tmp_path) > before


def test_unreachable_network_postpones_the_deadline(mesh, tmp_path, monkeypatch):
    def unreachable(self, address):
        raise OSError(errno.ENETUNREACH, "Network is unreachable")
    monkeypatch.setattr(ssl.SSLSocket, "connect", unreachable)
    before = since_of(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("127.0.0.1", 9))
    assert since_of(tmp_path) > before


def test_connect_timeout_postpones_the_deadline(mesh, tmp_path, monkeypatch):
    def slow(self, address):
        raise TimeoutError("timed out")
    monkeypatch.setattr(ssl.SSLSocket, "connect", slow)
    before = since_of(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("127.0.0.1", 9))
    assert since_of(tmp_path) > before


def test_tls_error_does_not_postpone_the_deadline(mesh, tmp_path):
    """Le serveur répond (ici n'importe quoi, pas du TLS) : il est joignable, l'échéance court."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def answer():
        conn, _ = server.accept()
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        time.sleep(0.2)
        conn.close()

    threading.Thread(target=answer, daemon=True).start()
    before = raw_state(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("127.0.0.1", server.getsockname()[1]))
    server.close()
    assert raw_state(tmp_path) == before


def test_authentication_error_does_not_postpone_the_deadline(mesh, tmp_path, monkeypatch):
    class Conn:
        def close(self):
            pass
    monkeypatch.setattr(mesh, "client_sck_init", lambda config: Conn())
    monkeypatch.setattr(mesh, "client_send_auth", lambda config, utime, conn: False)
    monkeypatch.setattr(mesh, "client_apply_uid_file", lambda config: None)
    before = raw_state(tmp_path)
    mesh.client(config_for("127.0.0.1", 1), [False], {}, [], None, str(tmp_path / "config.toml"), None)
    assert raw_state(tmp_path) == before


@pytest.mark.parametrize("exc,expected", [
    (ConnectionRefusedError(), True), (TimeoutError("t"), True), (socket.gaierror(-2, "x"), True),
    (OSError(errno.ENETUNREACH, "x"), True), (OSError(errno.EHOSTUNREACH, "x"), True),
    (OSError(errno.ETIMEDOUT, "x"), True), (ssl.SSLError("tls"), False),
    (ssl.SSLCertVerificationError("cert"), False), (ConnectionResetError(), False),
    (OSError(errno.EACCES, "x"), False), (ValueError("x"), False)])
def test_which_connection_errors_count_as_network(exc, expected):
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    assert st_mesh.client_network_failure(exc) is expected


def test_hold_is_inert_outside_the_supervisor(mesh, tmp_path, monkeypatch):
    monkeypatch.delenv(up.ENV_CHILD)
    before = raw_state(tmp_path)
    with pytest.raises(SystemExit):
        mesh.client_sck_init(config_for("127.0.0.1", free_port()))
    assert raw_state(tmp_path) == before


# ============================================================================== B : relève du superviseur

def test_supervisor_version_is_read_from_the_text(tmp_path):
    assert up.SUPERVISOR_VERSION == 3 and up.EXIT_SUPERVISOR_UPGRADE == 76
    f = tmp_path / "st_updater.py"
    f.write_text('"""doc"""\nSUPERVISOR_VERSION = 7\nx = 1\n', encoding="utf-8")
    assert up.supervisor_version_of(str(f)) == 7
    f.write_text("SUPERVISOR_VERSION=3\r\n", encoding="utf-8")
    assert up.supervisor_version_of(str(f)) == 3
    f.write_text("EXIT_RESTART = 75\n    SUPERVISOR_VERSION = 9\n", encoding="utf-8")
    assert up.supervisor_version_of(str(f)) == 1                      # indenté : pas une définition de module
    assert up.supervisor_version_of(str(OLD_FILE)) == 1               # superviseur 0.45.46 : absent = 1
    assert up.supervisor_version_of(os.path.join(LIB, "st_updater.py")) == up.SUPERVISOR_VERSION
    assert up.supervisor_version_of(str(tmp_path / "absent.py")) is None


def make_install(tmp_path, confirmed=True, upgrade=None):
    """Installation « 0.45.46 » : lib/ avec le superviseur ancien, une release r2 confirmée dans releases/."""
    base = tmp_path / "app"
    (base / "lib").mkdir(parents=True)
    (base / "lib" / "__init__.py").write_text("", encoding="utf-8")
    (base / "lib" / "st_updater.py").write_bytes(OLD_FILE.read_bytes())
    (base / "lib" / "st_release.py").write_bytes(Path(LIB, "st_release.py").read_bytes())
    (base / "syntraf.py").write_text("print('base')\n", encoding="utf-8")
    (base / "releases" / "r2").mkdir(parents=True)
    fields = {"current": "r2", "previous": "r1", "pending": None if confirmed else {"id": "r2", "since": T0,
                                                                                    "attempts": 1}, "failed": []}
    write_state(base, **fields)
    if upgrade:
        (base / "releases" / "supervisor_upgrade.json").write_text(json.dumps(upgrade), encoding="utf-8")
    return base


def child_env(base, **extra):
    env = {up.ENV_CHILD: "1", up.ENV_RELEASE: "r2", up.ENV_BASE: str(base), ENV_RESTARTER: "1",
           ENV_UPGRADE_AFTER: "600"}
    env.update(extra)
    return {k: v for k, v in env.items() if v is not None}


def upgrade(base, now=T0 + 10_000, **kw):
    kw.setdefault("started", T0 + 10_000 - 700)
    kw.setdefault("source_dir", LIB)
    kw.setdefault("environ", child_env(base))
    return up.maybe_upgrade_supervisor(None, base=str(base), now=now, **kw)


def test_upgrade_replaces_both_files_with_backups_and_asks_for_the_restart(tmp_path):
    base = make_install(tmp_path)
    old_updater = (base / "lib" / "st_updater.py").read_bytes()
    old_release = (base / "lib" / "st_release.py").read_bytes()
    assert upgrade(base) is True
    for name in up.SUPERVISOR_FILES:
        assert (base / "lib" / name).read_bytes() == Path(LIB, name).read_bytes()
        assert (base / "lib" / (name + ".bak")).exists()
    assert (base / "lib" / "st_updater.py.bak").read_bytes() == old_updater
    assert (base / "lib" / "st_release.py.bak").read_bytes() == old_release
    assert up.supervisor_version_of(str(base / "lib" / "st_updater.py")) == up.SUPERVISOR_VERSION
    assert not [p for p in (base / "lib").iterdir() if p.name.endswith(".tmp")]
    state = raw_state(base)
    assert counter(base) == {"to": up.SUPERVISOR_VERSION, "attempts": 1, "at": T0 + 10_000}
    assert state["current"] == "r2" and state["pending"] is None
    # le nouveau superviseur l'annonce à l'enfant : versions égales, plus de relève
    assert upgrade(base, now=T0 + 99_999, environ=child_env(base, **{ENV_SUPERVISOR_VERSION: str(up.SUPERVISOR_VERSION)})) is False
    assert counter(base)["attempts"] == 1


def test_files_already_replaced_but_old_supervisor_still_running_only_asks_for_the_restart(tmp_path):
    base = make_install(tmp_path)
    for name in up.SUPERVISOR_FILES:
        (base / "lib" / name).write_bytes(Path(LIB, name).read_bytes())
    marker = b"# modifie a la main\n"
    (base / "lib" / "st_release.py").write_bytes((base / "lib" / "st_release.py").read_bytes() + marker)
    assert upgrade(base) is True                                  # le superviseur en marche est encore v1 (env absent)
    assert (base / "lib" / "st_release.py").read_bytes().endswith(marker)     # rien de recopié
    assert not list((base / "lib").glob("*.bak"))


@pytest.mark.parametrize("why,kwargs", [
    ("pas supervisé", {"environ": {k: v for k, v in child_env("x").items() if k != up.ENV_CHILD}}),
    ("pas de release en cours", {"environ": dict(child_env("x"), **{up.ENV_RELEASE: ""})}),
    ("en marche depuis trop peu", {"started": T0 + 10_000 - 599}),
    ("superviseur déjà à jour (posé par l'enfant)", {"environ": dict(child_env("x"), **{ENV_SUPERVISOR_VERSION: str(up.SUPERVISOR_VERSION)})}),
])
def test_upgrade_waits_for_its_conditions(tmp_path, why, kwargs):
    base = make_install(tmp_path)
    kwargs = dict(kwargs)
    if "environ" in kwargs:
        kwargs["environ"] = {k: (str(base) if k == up.ENV_BASE else v) for k, v in kwargs["environ"].items()}
    before = (base / "lib" / "st_updater.py").read_bytes(), raw_state(base)
    assert upgrade(base, **kwargs) is False, why
    assert ((base / "lib" / "st_updater.py").read_bytes(), raw_state(base)) == before


def test_upgrade_does_not_run_while_the_release_is_pending(tmp_path):
    base = make_install(tmp_path, confirmed=False)
    before = (base / "lib" / "st_updater.py").read_bytes()
    assert upgrade(base) is False
    assert (base / "lib" / "st_updater.py").read_bytes() == before and counter(base) is None


def test_upgrade_needs_a_restarter_and_says_so_once(tmp_path, caplog, monkeypatch):
    base = make_install(tmp_path)
    for name in ("INVOCATION_ID", "XPC_SERVICE_NAME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(up, "scheduled_task_for", lambda b: None)
    up._UPGRADE_NOTES.clear()
    env = child_env(base, **{ENV_RESTARTER: None})
    before = (base / "lib" / "st_updater.py").read_bytes()
    with caplog.at_level("WARNING", logger="syntraf.lib.st_updater"):
        assert upgrade(base, environ=env) is False
        assert upgrade(base, environ=env) is False
    assert (base / "lib" / "st_updater.py").read_bytes() == before and counter(base) is None
    notes = [r for r in caplog.records if "REINSTALLATION NEEDED" in r.getMessage().upper()]
    assert len(notes) == 1


@pytest.mark.skipif(os.name == "nt" or sys.platform == "darwin", reason="systemd : Linux")
def test_systemd_invocation_id_is_a_restarter(tmp_path, monkeypatch):
    """INVOCATION_ID ne suffit plus (lot 25, R4) : le superviseur doit être un service du système (parent PID 1 ou
    cgroup .service) ; sans INVOCATION_ID et sans service du système, personne ne relance."""
    monkeypatch.setattr(up, "_supervisor_pid", lambda base: 4242)
    monkeypatch.setattr(up, "_parent_pid", lambda pid: 1)    # lot 27 : le parent du superviseur doit être le PID 1
    monkeypatch.setattr(up, "_read_cgroup", lambda pid: "0::/system.slice/syntraf-probe.service\n")
    assert up._detect_restarter(str(tmp_path), {"INVOCATION_ID": "abc"}) == ("systemd", None)
    monkeypatch.setattr(up, "_read_cgroup", lambda pid: "0::/user.slice/user-1000.slice/session-2.scope\n")
    assert up._detect_restarter(str(tmp_path), {"INVOCATION_ID": "abc"}) is None
    assert up._detect_restarter(str(tmp_path), {}) is None


def test_launchd_label_is_a_restarter_but_not_an_interactive_session(tmp_path, monkeypatch):
    monkeypatch.setattr(up.sys, "platform", "darwin")
    monkeypatch.setattr(up.os, "name", "posix")
    assert up._detect_restarter("/x/app", {"XPC_SERVICE_NAME": "com.syntraf.probe"}) == ("launchd", "com.syntraf.probe")
    assert up._detect_restarter("/x/app", {"XPC_SERVICE_NAME": "0"}) is None
    assert up._detect_restarter("/x/app", {"XPC_SERVICE_NAME": "application.com.apple.Terminal.1"}) is None
    assert up._detect_restarter("/x/app", {}) is None


@pytest.mark.parametrize("upgrade_state,runs", [
    ({"to": up.SUPERVISOR_VERSION, "attempts": 3, "at": T0}, False),                      # 3 tentatives : fini
    ({"to": up.SUPERVISOR_VERSION, "attempts": 1, "at": T0 + 10_000 - 10}, False),        # trop tôt (< 1 h)
    ({"to": up.SUPERVISOR_VERSION, "attempts": 2, "at": T0 + 10_000 - 3601}, True),       # espacée : 3e tentative
    ({"to": 1, "attempts": 3, "at": T0 + 10_000 - 10}, True),         # tentatives d'une autre version : on repart
])
def test_upgrade_attempts_are_bounded_per_version(tmp_path, upgrade_state, runs):
    base = make_install(tmp_path, upgrade=upgrade_state)
    assert upgrade(base) is runs
    if runs:
        assert counter(base)["attempts"] == (upgrade_state["attempts"] + 1 if upgrade_state["to"] == up.SUPERVISOR_VERSION else 1)


def test_failed_trial_modifies_nothing_but_counts_the_attempt(tmp_path):
    base = make_install(tmp_path)
    broken = tmp_path / "release_lib"
    broken.mkdir()
    (broken / "st_release.py").write_bytes(Path(LIB, "st_release.py").read_bytes())
    (broken / "st_updater.py").write_text("SUPERVISOR_VERSION = 2\nraise RuntimeError('cassé')\n", encoding="utf-8")
    before = {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES}
    assert upgrade(base, source_dir=str(broken)) is False
    assert {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES} == before
    assert not list((base / "lib").glob("*.bak"))
    assert counter(base)["attempts"] == 1


def test_trial_timeout_modifies_nothing(tmp_path, monkeypatch):
    base = make_install(tmp_path)
    monkeypatch.setattr(up, "_TRIAL_CODE", "import time; time.sleep(30)")
    monkeypatch.setattr(up._trial, "__defaults__", (0.5,))
    before = (base / "lib" / "st_updater.py").read_bytes()
    assert upgrade(base) is False
    assert (base / "lib" / "st_updater.py").read_bytes() == before


def test_failure_while_replacing_restores_both_files(tmp_path, monkeypatch):
    base = make_install(tmp_path)
    real = os.replace

    def failing(src, dst, *a, **k):
        if os.path.basename(dst) == "st_updater.py":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(src, dst, *a, **k)

    # st_release remplacé d'abord, puis l'échec sur st_updater : st_release retrouve son contenu d'origine
    monkeypatch.setattr(up.os, "replace", failing)
    (base / "lib" / "st_release.py").write_text("# ancien st_release\n" + Path(LIB, "st_release.py").read_text(
        encoding="utf-8"), encoding="utf-8")
    before = {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES}
    assert upgrade(base) is False
    monkeypatch.undo()
    assert {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES} == before


def test_a_file_that_does_not_read_back_is_refused(tmp_path, monkeypatch):
    base = make_install(tmp_path)
    before = {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES}
    monkeypatch.setattr(up.st_release, "file_sha256", lambda path: "0" * 64)
    assert upgrade(base) is False
    assert {n: (base / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES} == before


def test_venv_python_of_a_release_is_not_the_supervisors_interpreter(tmp_path, monkeypatch):
    real = sys.executable
    base = make_install(tmp_path)
    assert up._base_python(str(base)) == real
    venv_python = base / "releases" / "r2" / "venv" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.write_text("", encoding="utf-8")
    monkeypatch.setattr(up.sys, "executable", str(venv_python))
    import psutil

    class Parent:
        def exe(self):
            return real

    monkeypatch.setattr(psutil, "Process", lambda pid=None: Parent())
    assert up._base_python(str(base)) == real            # l'interpréteur du superviseur (parent), pas le venv

    def gone(pid=None):
        raise psutil.NoSuchProcess(1)

    monkeypatch.setattr(psutil, "Process", gone)
    assert up._base_python(str(base)) is None            # introuvable : on renonce


# ---------------------------------------------------------------------------------------- Windows : tâche et assistant

def test_scheduled_task_is_found_by_its_launcher():
    launcher = "C:\\Program Files\\SYNTRAF\\syntraf-service.cmd"
    one = json.dumps({"Name": "SYNTRAF probe", "Execute": launcher})
    many = json.dumps([{"Name": "Autre", "Execute": "C:\\x.exe"},
                       {"Name": "SYNTRAF probe", "Execute": '"' + launcher.lower() + '"'}])
    for listing in (one, many):
        assert up._task_matching(listing, launcher) == "SYNTRAF probe"
    assert up._task_matching(json.dumps({"Name": "t", "Execute": "C:\\autre.cmd"}), launcher) is None
    assert up._task_matching("", launcher) is None and up._task_matching("pas du json", launcher) is None


def test_scheduled_task_listing_is_bounded_and_survives_powershell_errors(monkeypatch):
    def broken(script, **kw):
        raise OSError("powershell introuvable")
    monkeypatch.setattr(up, "_powershell", broken)
    assert up.scheduled_task_for("C:\\SYNTRAF\\app") is None


def test_windows_restarter_is_the_task_running_the_service_cmd(monkeypatch):
    monkeypatch.setattr(up.os, "name", "nt")
    seen = []
    monkeypatch.setattr(up, "scheduled_task_for", lambda base: seen.append(base) or "SYNTRAF probe")
    assert up._detect_restarter("C:\\SYNTRAF\\app", {}) == ("task", "SYNTRAF probe")
    monkeypatch.setattr(up, "scheduled_task_for", lambda base: None)
    assert up._detect_restarter("C:\\SYNTRAF\\app", {}) is None


def test_windows_upgrade_starts_the_helper_before_exiting_and_restores_if_it_cannot(tmp_path, monkeypatch):
    base = make_install(tmp_path)
    calls = []
    monkeypatch.setattr(up, "_detect_restarter", lambda b, e=None: ("task", "SYNTRAF probe"))
    monkeypatch.setattr(up, "_spawn_windows_helper", lambda task, pid, log_dir=None: calls.append((task, pid, log_dir)) or True)
    assert upgrade(base) is True
    assert calls == [("SYNTRAF probe", os.getppid(), None)]
    # l'assistant ne peut pas être lancé : fichiers d'origine, pas de sortie
    base2 = make_install(tmp_path / "b")
    before = {n: (base2 / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES}
    monkeypatch.setattr(up, "_spawn_windows_helper", lambda task, pid, log_dir=None: False)
    assert upgrade(base2) is False
    assert {n: (base2 / "lib" / n).read_bytes() for n in up.SUPERVISOR_FILES} == before


def test_helper_command_waits_for_the_supervisor_then_the_task(tmp_path):
    command = up._helper_command("C:\\logs\\h.ps1", "SYNTRAF probe", 4242, "C:\\logs\\h.log")
    assert "-SupervisorPid 4242" in command and '"SYNTRAF probe"' in command and "-WindowStyle Hidden" in command
    script = up._HELPER_SCRIPT
    assert "WaitForExit" in script and "'Running'" in script and "Start-ScheduledTask" in script
    assert f"[int]$WaitTaskS = {up.HELPER_WAIT_TASK_S}" in script and up.HELPER_WAIT_TASK_S <= 120


def test_helper_is_created_outside_the_job_by_wmi_and_logs_in_the_log_dir(tmp_path, monkeypatch):
    seen = {}

    class Done:
        returncode, stdout, stderr = 0, "", ""

    def fake(script, timeout=0, env=None):
        seen.update(script=script, env=env)
        return Done()

    monkeypatch.setattr(up, "_powershell", fake)
    assert up._spawn_windows_helper("SYNTRAF probe", 77, str(tmp_path)) is True
    assert "Win32_Process" in seen["script"]
    assert str(tmp_path / "supervisor-upgrade-helper.log") in seen["env"]["SYNTRAF_HELPER_COMMAND"]
    assert (tmp_path / "supervisor-upgrade-helper.ps1").read_text(encoding="utf-8-sig") == up._HELPER_SCRIPT


# --------------------------------------------------------------------------------- le superviseur reçoit le code 76

class FakeChild:
    def __init__(self, code):
        self.returncode, self.pid = code, 12345

    def poll(self):
        return self.returncode


def supervised_install(tmp_path, module):
    base = tmp_path / "app"
    release = base / "releases" / "r2"
    release.mkdir(parents=True)
    (release / "syntraf.py").write_text("", encoding="utf-8")
    write_state(base, current="r2", previous="r1", pending=None, failed=[])
    return base


def test_0_45_46_supervisor_exits_with_76_without_looping(tmp_path, monkeypatch, restore_signals):
    """Le superviseur de la base 0.45.46 : code ≠ 75 et pas de pending → il sort avec 76 ; le service le relance."""
    base = supervised_install(tmp_path, OLD)
    starts = []
    monkeypatch.setattr(OLD, "_start", lambda cmd, env: starts.append(env) or FakeChild(76))
    assert OLD.supervise(str(base), ["-c", "x"], poll_s=0) == 76
    assert len(starts) == 1


def test_new_supervisor_restarts_itself_on_76_and_tells_the_child_its_version(tmp_path, monkeypatch, restore_signals):
    base = supervised_install(tmp_path, up)
    monkeypatch.chdir(tmp_path)   # « -l logs » relatif : supervisor.log (B230) ici, pas dans le dépôt
    starts, execs = [], []
    monkeypatch.setattr(up, "_start", lambda cmd, env: starts.append(env) or FakeChild(76))

    class Exec(Exception):
        pass

    def fake_execv(path, args):
        execs.append((path, args))
        raise Exec

    monkeypatch.setattr(up.os, "execv", fake_execv)
    monkeypatch.setattr(up.os, "name", "posix")
    monkeypatch.delenv(ENV_HANDOVER_AT, raising=False)
    with pytest.raises(Exec):
        up.supervise(str(base), ["-c", "x", "-l", "logs"], poll_s=0)
    assert starts[0][ENV_SUPERVISOR_VERSION] == str(up.SUPERVISOR_VERSION)
    assert execs == [(sys.executable, [sys.executable, os.path.join(str(base), "syntraf.py"), "-c", "x", "-l", "logs"])]


def test_new_supervisor_does_not_restart_itself_in_a_loop(tmp_path, monkeypatch, restore_signals):
    base = supervised_install(tmp_path, up)
    codes = iter([76, 0])
    monkeypatch.setattr(up, "_start", lambda cmd, env: FakeChild(next(codes)))
    monkeypatch.setattr(up.os, "execv", lambda *a: pytest.fail("exec de nouveau"))
    monkeypatch.setattr(up.os, "name", "posix")
    monkeypatch.setenv(ENV_HANDOVER_AT, str(time.time()))     # une relance date de quelques secondes
    assert up.supervise(str(base), [], poll_s=0) == 0            # il relance la release et continue


def test_windows_handover_starts_the_helper_and_exits_76(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(up, "scheduled_task_for", lambda base: "SYNTRAF probe")
    monkeypatch.setattr(up, "_spawn_windows_helper", lambda task, pid, log_dir=None: calls.append((task, pid, log_dir)) or True)
    monkeypatch.delenv(ENV_HANDOVER_AT, raising=False)
    assert up._handover("C:\\SYNTRAF\\app", ["-c", "c.toml", "-l", "C:\\logs"], windows=True) == 76
    assert calls == [("SYNTRAF probe", os.getpid(), "C:\\logs")]
    monkeypatch.delenv(ENV_HANDOVER_AT, raising=False)
    monkeypatch.setattr(up, "_spawn_windows_helper", lambda *a, **k: False)
    assert up._handover("C:\\SYNTRAF\\app", [], windows=True) is None      # il continue de superviser


# ------------------------------------------------------------------------------------- accroche dans la surveillance

def test_tick_exits_with_76_when_the_upgrade_is_done(monkeypatch):
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(ENV_UPGRADE_AFTER, "0")
    monkeypatch.setattr(up, "maybe_upgrade_supervisor", lambda log_dir=None, **kw: True)
    up._TICK["next"] = 0
    with pytest.raises(SystemExit) as stop:
        up.supervisor_upgrade_tick("logs", every_s=0)
    assert stop.value.code == 76


def test_tick_waits_for_the_uptime_without_using_its_rate_limit(monkeypatch):
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(ENV_UPGRADE_AFTER, "600")
    monkeypatch.setattr(up, "_STARTED", time.time())   # âge du processus fixé : la suite dure plus de 600 s
    calls = []
    monkeypatch.setattr(up, "maybe_upgrade_supervisor", lambda log_dir=None, **kw: calls.append(1) or False)
    up._TICK["next"] = 0
    up.supervisor_upgrade_tick("logs", every_s=60)
    assert not calls and up._TICK["next"] == 0          # trop tôt : le prochain passage compte
    monkeypatch.setenv(ENV_UPGRADE_AFTER, "0")
    up.supervisor_upgrade_tick("logs", every_s=60)
    assert calls == [1]


def test_tick_never_raises_and_is_rate_limited(monkeypatch):
    monkeypatch.setenv(up.ENV_CHILD, "1")
    monkeypatch.setenv(ENV_UPGRADE_AFTER, "0")
    calls = []

    def boom(log_dir=None, **kw):
        calls.append(1)
        raise RuntimeError("panne")

    monkeypatch.setattr(up, "maybe_upgrade_supervisor", boom)
    up._TICK["next"] = 0
    up.supervisor_upgrade_tick("logs", every_s=60)
    up.supervisor_upgrade_tick("logs", every_s=60)
    assert len(calls) == 1


def test_watchdog_calls_the_tick_for_probe_and_server():
    text = Path(REPO, "syntraf.py").read_text(encoding="utf-8")
    loop = text[text.index("# WATCHDOG"):]
    lines = loop.splitlines()
    call = next(i for i, line in enumerate(lines) if "supervisor_upgrade_tick(" in line)
    assert lines[call].startswith("        st_updater.") and not lines[call].startswith("         ")   # hors du bloc serveur
    assert call > next(i for i, line in enumerate(lines) if "reach_tick(" in line)
    assert call < next(i for i, line in enumerate(lines) if "WATCHDOG_CHECK_RATE" in line and "sleep" in line)
