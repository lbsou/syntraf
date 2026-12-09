"""Session de la sonde → état lu par l'icône (lib/st_probe_status.py) : connexion, refus, perte, livraison des mesures,
écriture par le chien de garde. Sans réseau (sauf un port local fermé) : faux sockets, fonctions remplacées."""
import socket
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import lib.st_process_and_thread as pt  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh, st_probe_status
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


@pytest.fixture
def status(monkeypatch):
    s = st_probe_status.ProbeStatus(started_at=1000.0)
    monkeypatch.setattr(st_probe_status, "STATUS", s)
    return s


def test_an_unknown_server_name_is_the_problem(status, monkeypatch):
    def unresolvable(host):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    monkeypatch.setattr(st_mesh.socket, "gethostbyname", unresolvable)
    with pytest.raises(SystemExit):
        st_mesh.client_sck_init({"CLIENT": {"SERVER": "nx.invalid", "SERVER_PORT": "6531"}})
    assert status.snapshot()["problem"] == "server name not found: nx.invalid"


def test_a_refused_connection_is_the_problem(status):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()   # port fermé : connexion refusée
    with pytest.raises(SystemExit):
        st_mesh.client_sck_init({"CLIENT": {"SERVER": "127.0.0.1", "SERVER_PORT": str(port)}})
    assert status.snapshot()["problem"] == f"connection refused by 127.0.0.1:{port}"


def test_an_unreachable_server_is_the_problem(status, monkeypatch):
    class Sock:
        def __init__(self, *a, **k):
            pass

        def setsockopt(self, *a):
            pass

        def ioctl(self, *a):
            pass

    class Wrapped:
        def settimeout(self, t):
            pass

        def connect(self, address):
            raise TimeoutError("timed out")

    monkeypatch.setattr(st_mesh.socket, "socket", Sock)
    monkeypatch.setattr(st_mesh, "set_tcp_ka", lambda s, log: None)
    monkeypatch.setattr(st_mesh.ssl.SSLContext, "wrap_socket", lambda self, s, **k: Wrapped())
    monkeypatch.setattr(st_mesh, "client_hold_confirmation", lambda c=None: None)
    with pytest.raises(SystemExit):
        st_mesh.client_sck_init({"CLIENT": {"SERVER": "10.9.9.9", "SERVER_PORT": "6531"}})
    assert status.snapshot()["problem"] == "server 10.9.9.9:6531 unreachable: timed out"


@pytest.mark.parametrize("reason, problem", [
    ("PENDING APPROVAL", "waiting for an administrator to approve this probe on the server"),
    ("INVALID TOKEN", "refused by the server: INVALID TOKEN"),
])
def test_a_refusal_is_shown_with_its_reason(status, monkeypatch, reason, problem):
    monkeypatch.setattr(st_mesh, "sock_send", lambda *a, **k: None)
    monkeypatch.setattr(st_mesh, "client_rcv", lambda s: {"COMMAND": "AUTH_FAILED", "PAYLOAD": reason})
    monkeypatch.setattr(st_mesh, "client_token", lambda c: "t")
    monkeypatch.setattr(st_mesh, "client_key_proof", lambda c: None)
    monkeypatch.setattr(st_mesh, "client_iperf3_identity", lambda c: {})
    monkeypatch.setattr(st_mesh, "client_target_greeting", lambda c: {})
    monkeypatch.setattr(st_mesh, "client_no_inbound_greeting", lambda c: {})
    cfg = {"CLIENT": {"TOKEN": "t", "CLIENT_UID": "A", "PUBLIC_KEY": "k"}}
    assert st_mesh.client_send_auth(cfg, 0, None) is False
    s = status.snapshot()
    assert (s["state"], s["problem"]) == ("refused", problem)


def session(monkeypatch, awaiting, auth=True):
    class Conn:
        def close(self):
            pass

    noop = lambda *a, **k: None  # noqa: E731
    monkeypatch.setattr(st_mesh, "client_sck_init", lambda c: Conn())
    monkeypatch.setattr(st_mesh, "client_send_auth", lambda *a: auth)
    for name in ("client_receive_configuration", "client_confirm_release", "client_iperf3v_catch_up",
                 "client_send_system_infos", "client_send_heartbeat", "client_send_thread_status",
                 "client_send_system_stats", "client_send_logs"):
        monkeypatch.setattr(st_mesh, name, noop)
    monkeypatch.setattr(st_mesh.lib.st_process_and_thread, "get_obj_process_n_thread",
                        lambda *a: types.SimpleNamespace(last_activity=None))
    monkeypatch.setattr(st_mesh, "client_send_metrics", lambda *a: True)
    monkeypatch.setattr(st_mesh, "client_awaiting_command", awaiting)
    monkeypatch.setattr(st_mesh.time, "sleep", noop)
    config = {"CLIENT": {"SERVER": "x", "SERVER_PORT": "1", "TOKEN": "t", "CLIENT_UID": "AAAA"}}
    st_mesh.client(config, [False], {}, [], None, str(Path("c.toml")), None)


def test_a_session_is_connected_then_lost_with_its_reason(status, monkeypatch):
    seen = []

    def awaiting(conn):
        seen.append(status.snapshot()["state"])
        return None   # connexion fermée par le serveur

    session(monkeypatch, awaiting)
    s = status.snapshot()
    assert seen == ["connected"]
    assert (s["state"], s["problem"]) == ("disconnected", "connection closed by the server")


def test_a_dropped_connection_says_so(status, monkeypatch):
    def awaiting(conn):
        raise socket.timeout("timed out")

    session(monkeypatch, awaiting)
    s = status.snapshot()
    assert (s["state"], s["problem"]) == ("disconnected", "no answer from the server (timeout)")


def test_a_refused_session_stays_refused(status, monkeypatch):
    status.set_state("refused", problem="refused by the server: INVALID TOKEN")
    session(monkeypatch, lambda conn: None, auth=False)
    s = status.snapshot()
    assert (s["state"], s["problem"]) == ("refused", "refused by the server: INVALID TOKEN")


def test_a_failed_connection_after_a_refusal_replaces_it(status, monkeypatch):
    def unreachable(c):
        st_probe_status.STATUS.problem("server x:1 unreachable: timed out")
        raise SystemExit   # comme client_sck_init : fin de la tentative, le chien de garde réessaie

    status.set_state("refused", problem="refused by the server: INVALID TOKEN")
    monkeypatch.setattr(st_mesh, "client_sck_init", unreachable)
    with pytest.raises(SystemExit):
        st_mesh.client({"CLIENT": {"SERVER": "x", "SERVER_PORT": "1", "TOKEN": "t", "CLIENT_UID": "AAAA"}}, [False],
                       {}, [], None, str(Path("c.toml")), None)
    s = status.snapshot()
    assert (s["state"], s["problem"]) == ("disconnected", "server x:1 unreachable: timed out")


def test_a_confirmed_batch_of_measurements_is_noted(status, monkeypatch):
    monkeypatch.setattr(st_mesh, "sock_send", lambda *a, **k: None)
    monkeypatch.setattr(st_mesh, "client_rcv", lambda s: {"COMMAND": "SAVE_METRIC_ACK", "PAYLOAD": "OK"})
    queue = {"h1": {"m": 1}}
    cfg = {"CLIENT": {"SERVER": "x", "SERVER_PORT": "1"}}
    assert st_mesh.client_send_metrics(cfg, None, queue) is True
    assert queue == {} and status.snapshot()["delivered_at"] is not None


def test_the_watchdog_writes_the_status_first_and_whatever_fails_after(status, monkeypatch):
    """Audit 6 : l'écriture venait après la gestion des flux, dans le même try : au réveil, l'icône lisait d'abord un
    fichier ancien ; une exception persistante des flux l'empêchait pour toujours (« ne répond plus »)."""
    calls = []
    monkeypatch.setattr(status, "write", lambda config, threads, backlog, *a, **k: calls.append(("write", backlog)))

    def broken(*a, **k):
        calls.append(("listeners", None))
        raise RuntimeError("boom")
    monkeypatch.setattr(pt, "manage_listeners_process", broken)
    for name in ("manage_connectors_process", "manage_mesh"):
        monkeypatch.setattr(pt, name, lambda *a, **k: None)
    monkeypatch.setattr(pt, "launch_stats", lambda *a, **k: None)
    threads, queue = [], {"a": 1, "b": 2}
    pt.launch_and_respawn_workers({"CLIENT": {"CLIENT_UID": "A"}, "GLOBAL": {}}, None, threads, None, {}, queue, {}, {},
                                  {}, {}, "c.toml", None)
    assert calls == [("write", 2), ("listeners", None)]


def test_the_server_alone_writes_no_status(status, monkeypatch):
    calls = []
    monkeypatch.setattr(status, "write", lambda *a, **k: calls.append(a))
    for name in ("manage_listeners_process", "manage_connectors_process", "manage_mesh", "launch_stats"):
        monkeypatch.setattr(pt, name, lambda *a, **k: None)
    monkeypatch.setattr(pt.threading, "Thread", lambda *a, **k: types.SimpleNamespace(start=lambda: None, name=""))
    pt.launch_and_respawn_workers({"SERVER": {}, "GLOBAL": {}}, None, [types.SimpleNamespace(syntraf_instance_type=k) for k in ("STATS", "WEBUI", "COVARIANCE")],
                                  None, {}, {}, {}, {}, {}, {}, "c.toml", None)
    assert calls == []


def test_a_refused_session_that_times_out_keeps_the_refusal_reason(status, monkeypatch):
    """Audit 6 : « refusée par le serveur » avec « Problème : no answer from the server (timeout) »."""
    def timeout(*a):
        raise socket.timeout("timed out")
    session(monkeypatch, lambda conn: None)   # pose les remplacements (une session complète, sans intérêt ici)
    status.set_state("refused", problem="refused by the server: INVALID TOKEN")
    monkeypatch.setattr(st_mesh, "client_send_auth", timeout)
    st_mesh.client({"CLIENT": {"SERVER": "x", "SERVER_PORT": "1", "TOKEN": "t", "CLIENT_UID": "AAAA"}}, [False], {},
                   [], None, str(Path("c.toml")), None)
    s = status.snapshot()
    assert (s["state"], s["problem"]) == ("refused", "refused by the server: INVALID TOKEN")
