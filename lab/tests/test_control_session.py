"""Fin d'une session de contrôle quand la sonde en a déjà ouvert une autre.

Cas vu en production (W34650, portable qui change de réseau) : la sonde se reconnecte depuis une autre adresse avant
que le serveur ne voie mourir l'ancienne session. Quand celle-ci expirait (SOCKET TIMEOUT), elle marquait la sonde
déconnectée et programmait l'oubli de son adresse, alors que la nouvelle session mesurait : état « déconnectée » avec
des données qui arrivent, et pairs privés de destination (100 % de pertes vers elle).

Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import st_enrollment, st_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

from test_enrollment_channel import _self_signed, payload  # noqa: E402

UID = "LAPTOP"
OTHER = "OTHER"


@pytest.fixture
def control_server(tmp_path, monkeypatch):
    certfile, keyfile = _self_signed(tmp_path)
    monkeypatch.setattr(st_mesh, "DYNAMIC_UIDS", {UID, OTHER}, raising=False)
    monkeypatch.setattr(st_mesh, "DYNAMIC_IP_FORGET", st_mesh.ForgetScheduler())
    srv = st_mesh.SSLnThreadingTCPServer(("127.0.0.1", 0), st_mesh.Handler, certfile=certfile, keyfile=keyfile)
    srv._config = {"SERVER": {"TOKEN": {"site": "shared"}, "MESH_LISTENERS_PORT_RANGE": "15000-15100",
                              "RSA_KEY_LISTENERS": b"l", "RSA_KEY_CONNECTORS": b"c", "IPERF3_USERNAME": "u",
                              "IPERF3_PASSWORD": "p", "IPERF3_PASSWORD_HASH": "h"},
                   "GLOBAL": {"IPERF3_TIME_SKEW_THRESHOLD": 10}, "MESH_GROUP": [],
                   "SERVER_CLIENT": [{"UID": UID, "IP_ADDRESS": "0.0.0.0", "MESH_GROUP_UID_LIST": []},
                                     {"UID": OTHER, "IP_ADDRESS": "0.0.0.0", "MESH_GROUP_UID_LIST": []}]}
    srv.dict_of_clients, srv.dict_of_commands_for_network_clients = {}, {}
    srv.dict_by_node_generated_config, srv.conn_db, srv.threads_n_processes = {}, [], []
    srv.dict_of_client_pending_acceptance = st_enrollment.Enrollment(str(tmp_path / "p.json"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def connect(srv):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection(srv.server_address, timeout=5))
    s.settimeout(5)
    before = getattr(srv.dict_of_clients.get(UID), "session", None)
    auth = dict(payload("shared", uid=UID)["PAYLOAD"], TIMESTAMP=time.time())
    st_mesh.sock_send(s, auth, "AUTH")
    assert st_mesh.sock_rcv(s)["COMMAND"] == "AUTHENTICATION SUCCESSFUL"
    # la fiche de la sonde n'est rattachée à cette session qu'après la réponse : attendre qu'elle lui appartienne.
    # (Pour une seconde connexion, « UID connu » était déjà vrai : le test fermait parfois l'ancienne session avant
    # le rattachement, et elle marquait la sonde déconnectée.)
    assert wait_until(lambda: UID in srv.dict_of_clients and "127.0.0.1" not in srv.dict_of_clients
                      and getattr(srv.dict_of_clients[UID], "session", None) not in (None, before))
    return s


def session_thread(s):
    """Le fil du serveur qui sert cette connexion (nommé d'après l'adresse de la sonde)."""
    name = f"CONTROL CHANNEL CLIENT:{s.getsockname()}"
    return lambda: any(t.name == name for t in threading.enumerate())


def wait_until(condition, seconds=3.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return condition()


def test_an_old_session_that_ends_after_a_reconnection_leaves_the_probe_connected(control_server):
    old = connect(control_server)
    new = connect(control_server)
    try:
        probe = control_server.dict_of_clients[UID]
        status, reason = probe.status, probe.status_explanation
        assert "CONNECTED" in status and status != "DISCONNECTED"
        alive = session_thread(old)
        assert alive()
        old.close()  # l'ancienne session meurt après l'authentification de la nouvelle
        assert wait_until(lambda: not alive()), "la session fermée n'a pas pris fin"
        time.sleep(0.2)
        assert (probe.status, probe.status_explanation) == (status, reason)
        assert not st_mesh.DYNAMIC_IP_FORGET.should_forget(UID, st_mesh.DYNAMIC_IP_FORGET._next), \
            "l'oubli de l'adresse a été programmé par l'ancienne session"
    finally:
        new.close()


def test_the_current_session_that_ends_marks_the_probe_disconnected(control_server):
    s = connect(control_server)
    probe = control_server.dict_of_clients[UID]
    s.close()
    assert wait_until(lambda: probe.status == "DISCONNECTED")
    assert st_mesh.DYNAMIC_IP_FORGET.should_forget(UID, st_mesh.DYNAMIC_IP_FORGET._next)



# ------------------------------------------------------------------------------------------ revue du 29 novembre
def tls(srv):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection(srv.server_address, timeout=5))
    s.settimeout(5)
    return s


def send_auth(s, uid=UID):
    st_mesh.sock_send(s, dict(payload("shared", uid=uid)["PAYLOAD"], TIMESTAMP=time.time()), "AUTH")


def test_an_old_session_dying_during_the_new_authentication_does_not_forget_the_address(control_server, monkeypatch):
    """L'oubli de l'adresse était annulé par server_auth, mais la nouvelle session ne prenait la fiche qu'après :
    l'ancienne, morte entre les deux, programmait l'oubli (60 s plus tard) alors que la sonde mesurait."""
    forgotten = []
    monkeypatch.setattr(st_mesh.DefaultValues, "DYNAMIC_IP_FORGET_GRACE", 0.5)
    monkeypatch.setattr(st_mesh, "server_forget_dynamic_client_ip", lambda obj, *a: forgotten.append(obj.client_uid))
    old = connect(control_server)
    alive_old = session_thread(old)
    gate, inside = threading.Event(), threading.Event()
    real = st_mesh.validate_clock_skew

    def slow(*a, **k):  # dans server_auth de la nouvelle session, après l'annulation de l'oubli
        inside.set()
        gate.wait(5)
        return real(*a, **k)
    monkeypatch.setattr(st_mesh, "validate_clock_skew", slow)
    new = tls(control_server)
    try:
        send_auth(new)
        assert inside.wait(3)
        old.close()
        assert wait_until(lambda: not alive_old())
        gate.set()
        assert st_mesh.sock_rcv(new)["COMMAND"] == "AUTHENTICATION SUCCESSFUL"
        time.sleep(1.2)  # au-delà du délai de grâce raccourci
        assert forgotten == [], "adresse oubliée alors que la nouvelle session mesure"
        assert "CONNECTED" in control_server.dict_of_clients[UID].status
    finally:
        new.close()


def test_two_probes_behind_the_same_address_authenticate_each_as_itself(control_server, monkeypatch):
    """Avant l'authentification, une connexion était rangée sous la clé de son IP : la seconde écrasait la fiche
    de la première (identités échangées, ou KeyError et connexion coupée)."""
    a, b = tls(control_server), tls(control_server)
    try:
        gate, inside = threading.Event(), threading.Event()
        real = st_mesh.send_config
        first = []

        def slow(generated, client_uid, sckt, cfg):
            if not first:  # la première authentification attend que l'autre ait commencé la sienne
                first.append(client_uid)
                inside.set()
                gate.wait(5)
            return real(generated, client_uid, sckt, cfg)
        monkeypatch.setattr(st_mesh, "send_config", slow)
        send_auth(a, UID)
        assert inside.wait(3)
        send_auth(b, OTHER)
        time.sleep(0.3)
        gate.set()
        assert st_mesh.sock_rcv(a)["COMMAND"] == "AUTHENTICATION SUCCESSFUL"
        assert st_mesh.sock_rcv(b)["COMMAND"] == "AUTHENTICATION SUCCESSFUL"
        assert wait_until(lambda: {UID, OTHER} <= set(control_server.dict_of_clients))
        clients = control_server.dict_of_clients
        assert clients[UID].tcp_port == a.getsockname()[1]
        assert clients[OTHER].tcp_port == b.getsockname()[1]
    finally:
        a.close()
        b.close()


def test_a_client_renamed_while_connected_keeps_its_session_and_ends_disconnected(control_server):
    """Le fil de la session relisait la fiche sous l'ancien nom : KeyError à chaque message, nettoyage sauté,
    sonde affichée connectée pour toujours."""
    s = connect(control_server)
    alive = session_thread(s)
    objs = control_server.dict_of_clients
    obj = objs.pop(UID)                    # ce que fait rename_client (lib/st_mesh_group_ops.py)
    obj.client_uid = "RENAMED"
    objs.setdefault("RENAMED", obj)
    control_server.dict_of_commands_for_network_clients.setdefault("RENAMED", []).insert(
        0, {"ACTION": "SET_UID", "UID": "RENAMED"})
    st_mesh.sock_send(s, {}, "AWAITING_COMMAND")
    seen = []
    while "SET_UID" not in seen and len(seen) < 4:  # NEWCONFIG de l'authentification, puis la commande
        seen.append(st_mesh.sock_rcv(s)["COMMAND"])
    assert "SET_UID" in seen and alive(), seen
    s.close()
    assert wait_until(lambda: not alive())
    assert obj.status == "DISCONNECTED"


def test_a_second_auth_in_an_authenticated_session_is_refused_without_losing_the_client(control_server):
    s = connect(control_server)
    alive = session_thread(s)
    try:
        send_auth(s)
        assert wait_until(lambda: not alive()), "la session aurait dû être fermée"
        assert UID in control_server.dict_of_clients
        assert control_server.dict_of_clients[UID].status == "DISCONNECTED"
    finally:
        s.close()
