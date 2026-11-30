"""Fuzz du canal de contrôle (hypothesis) : cadrage des messages, règles de la garde, puis serveur TLS réel.

Attendu partout : rejet propre (ProtocolViolation / None / session fermée), jamais de blocage, d'allocation
démesurée ni d'exception inattendue ; le serveur reste sain. Graine fixe (derandomize) : tests déterministes.
"""
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import st_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)
from lib import st_channel_guard as guard  # noqa: E402
from lib.st_sockutil import ProtocolViolation, recv_exact, recv_message  # noqa: E402

# SYNTRAF_FUZZ_SCALE=10 : recherche plus longue (jamais en intégration continue) ; la graine reste fixe
SCALE = int(os.environ.get("SYNTRAF_FUZZ_SCALE", "1"))
FAST = settings(max_examples=300 * SCALE, derandomize=True, deadline=None, suppress_health_check=list(HealthCheck))


class ScriptedSocket:
    """Pair qui sert des octets par morceaux puis se ferme (recv() == b'')."""

    def __init__(self, data: bytes, chunk: int = 1 << 30):
        self.data, self.chunk, self.asked = bytearray(data), chunk, []
        self.timeout = None

    def settimeout(self, t):
        self.timeout = t

    def gettimeout(self):
        return self.timeout

    def recv(self, n):
        self.asked.append(n)
        out, self.data = bytes(self.data[:min(n, self.chunk)]), self.data[min(n, self.chunk):]
        return out

    def sendall(self, data):
        self.sent = bytes(data)


def frame(body: bytes, announced=None) -> bytes:
    return struct.pack(">l", len(body) if announced is None else announced) + body


# ------------------------------------------------------------------------------------------------ 1. cadrage
@FAST
@given(st.binary(max_size=300), st.integers(1, 7), st.integers(0, 400))
def test_recv_exact_never_returns_wrong_length(data, chunk, n):
    got = recv_exact(ScriptedSocket(data, chunk), n)
    assert got is None if len(data) < n else got == data[:n]


@FAST
@given(st.integers(-2 ** 31, 2 ** 31 - 1), st.binary(max_size=200), st.integers(0, 4096))
def test_recv_message_announced_length_is_bounded(announced, body, limit):
    s = ScriptedSocket(frame(body, announced))
    try:
        got = recv_message(s, limit)
    except ProtocolViolation:
        assert announced < 0 or announced > limit
        return
    assert 0 <= announced <= limit
    assert got is None if len(body) < announced else got == body[:announced]
    assert all(a <= max(limit, 4) for a in s.asked), "lecture démesurée demandée au socket"


@FAST
@given(st.binary(max_size=3))
def test_recv_message_truncated_header_is_a_close(head):
    assert recv_message(ScriptedSocket(head), 100) is None


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=5), c, max_size=4), max_leaves=12)


def _rcv():
    return st_mesh.sock_rcv


@FAST
@given(st.binary(max_size=300))
def test_sock_rcv_garbage_is_a_clean_rejection(body):
    """Octets quelconques : un dict, None (connexion fermée) ou ProtocolViolation ; rien d'autre."""
    try:
        got = _rcv()(ScriptedSocket(frame(body)), 1000)
    except ProtocolViolation:
        return
    assert got is None or isinstance(got, dict)


@FAST
@given(json_values)
def test_sock_rcv_non_object_json_is_rejected(value):
    body = json.dumps(value, allow_nan=True).encode()
    try:
        got = _rcv()(ScriptedSocket(frame(body)), 1 << 20)
    except ProtocolViolation:
        assert not isinstance(value, dict)
        return
    assert isinstance(value, dict) and got is not None


@pytest.mark.parametrize("body", [b"null", b"[]", b"1", b'"x"', b"\xff\xfe", b"", b"{", b"[" * 100000, b"\xef\xbb\xbf{}"],
                         ids=["null", "list", "int", "str", "bad-utf8", "empty", "unclosed", "deep-nesting", "bom"])
def test_sock_rcv_known_bad_bodies(body):
    try:
        got = _rcv()(ScriptedSocket(frame(body)), 1 << 20)
    except ProtocolViolation:
        return
    assert isinstance(got, dict)


@FAST
@given(json_values, st.text())
def test_sock_send_then_rcv_roundtrip(payload, command):
    s = ScriptedSocket(b"")
    st_mesh.sock_send(s, payload, command)
    got = st_mesh.sock_rcv(ScriptedSocket(s.sent), 1 << 24)
    assert got["COMMAND"] == command


# ------------------------------------------------------------------------------------------------ 2. garde
@FAST
@given(json_values, st.booleans())
def test_allowed_accepts_any_json_value_without_raising(command, authenticated):
    assert guard.allowed(command, authenticated) in (True, False)
    if not authenticated:
        assert guard.allowed(command, False) is (command == "AUTH")


@FAST
@given(json_values, json_values)
def test_authorized_points_accounting(points, uid):
    kept, dropped = guard.authorized_points(points, uid)
    assert isinstance(kept, list) and dropped >= 0
    assert len(kept) + dropped == (len(points) if isinstance(points, list) else 1)
    for p in kept:
        assert p["tags"]["SERVER"] == uid and p["measurement"] in guard.CLIENT_MEASUREMENTS


@FAST
@given(st.text(), st.integers(0, 300))
def test_clean_is_log_safe_and_bounded(text, limit):
    out = guard.clean(text, limit)
    assert "\n" not in out and "\r" not in out and len(out) <= limit + 1


def test_message_limits():
    assert guard.max_message_bytes(False) == guard.MAX_PREAUTH_BYTES < guard.max_message_bytes(True)
    s = ScriptedSocket(frame(b"{}", guard.MAX_PREAUTH_BYTES + 1))
    with pytest.raises(ProtocolViolation):
        recv_message(s, guard.max_message_bytes(False))


# ------------------------------------------------------------------------------------------------ 3. serveur TLS
import logging  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402

from lib import st_enrollment  # noqa: E402
from test_enrollment_channel import _self_signed, payload as auth_payload  # noqa: E402

UID = "LAPTOP"


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.bad, self.thread_errors = [], []

    def emit(self, record):
        # une trace d'erreur (exc_info) ou un « UNHANDLED » : une exception que le serveur n'avait pas prévue
        if record.exc_info or "UNHANDLED" in record.getMessage():
            self.bad.append(record.getMessage()[:300])


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("fuzz")
    mp = pytest.MonkeyPatch()
    certfile, keyfile = _self_signed(tmp)
    mp.setattr(st_mesh, "DYNAMIC_UIDS", {UID}, raising=False)
    mp.setattr(st_mesh, "DYNAMIC_IP_FORGET", st_mesh.ForgetScheduler())
    # états globaux du serveur : isolés, pour ne rien laisser aux autres tests (événements, adresses apprises...)
    import collections
    from lib import st_addresses, st_lifecycle, st_preauth, st_tcp_tests
    mp.setattr(st_lifecycle, "_PENDING", collections.deque(maxlen=1000))
    mp.setattr(st_addresses, "LEARNED", st_addresses.Learned())
    mp.setattr(st_preauth, "DROPS", st_preauth.PreauthDrops())
    mp.setattr(st_tcp_tests, "RESULTS", collections.deque(maxlen=500))
    srv = st_mesh.SSLnThreadingTCPServer(("127.0.0.1", 0), st_mesh.Handler, certfile=certfile, keyfile=keyfile)
    srv._config = {"SERVER": {"TOKEN": {"site": "shared"}, "MESH_LISTENERS_PORT_RANGE": "15000-15100",
                              "RSA_KEY_LISTENERS": b"l", "RSA_KEY_CONNECTORS": b"c", "IPERF3_USERNAME": "u",
                              "IPERF3_PASSWORD": "p", "IPERF3_PASSWORD_HASH": "h"},
                   "GLOBAL": {"IPERF3_TIME_SKEW_THRESHOLD": 10, "LOGDIR": str(tmp / "logs")}, "MESH_GROUP": [],
                   "SERVER_CLIENT": [{"UID": UID, "IP_ADDRESS": "0.0.0.0", "MESH_GROUP_UID_LIST": []}]}
    srv.dict_of_clients, srv.dict_of_commands_for_network_clients = {}, {}
    srv.dict_by_node_generated_config, srv.conn_db, srv.threads_n_processes = {}, [], []
    srv.dict_of_client_pending_acceptance = st_enrollment.Enrollment(str(tmp / "p.json"))
    srv.records = _Records()
    st_mesh.server_log.addHandler(srv.records)
    previous_hook = threading.excepthook
    threading.excepthook = lambda args: srv.records.thread_errors.append(repr(args.exc_value))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()
    st_mesh.server_log.removeHandler(srv.records)
    threading.excepthook = previous_hook
    mp.undo()


def _tls(srv):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection(srv.server_address, timeout=5))
    s.settimeout(5)
    return s


def _raw_send(s, obj):
    body = json.dumps(obj, allow_nan=True).encode()  # ensure_ascii : les substituts isolés passent en \udXXX
    try:
        s.sendall(frame(body))
    except (ssl.SSLError, ConnectionError):
        pass  # le serveur a déjà refusé (message trop long avant l'authentification) et fermé : c'est la réponse


def _read(s):
    """Un message du serveur, ou None s'il a fermé ; un blocage (timeout) est un défaut."""
    try:
        return st_mesh.sock_rcv(s)
    except socket.timeout as exc:
        raise AssertionError("le serveur ne répond ni ne ferme") from exc
    except (ssl.SSLError, OSError):
        return None


def _good_auth():
    return {"COMMAND": "AUTH", "PAYLOAD": dict(auth_payload("shared", uid=UID)["PAYLOAD"], TIMESTAMP=time.time())}


def _legit(srv):
    """Une sonde légitime s'authentifie encore (le serveur est vivant)."""
    s = _tls(srv)
    try:
        _raw_send(s, _good_auth())
        got = _read(s)
        assert got and got["COMMAND"] == "AUTHENTICATION SUCCESSFUL", got
    finally:
        s.close()


def _healthy(srv, before):
    time.sleep(0.02)
    assert not srv.records.thread_errors, srv.records.thread_errors
    assert len(srv.records.bad) == before, srv.records.bad[before:]
    _legit(srv)


SLOW = settings(max_examples=60 * SCALE, derandomize=True, deadline=None, suppress_health_check=list(HealthCheck))
hostile_text = (st.text(max_size=40) | st.text(max_size=3000)
                | st.sampled_from(["", "\n", "\x00", "A" * 70000, "\ud800", "../../etc/passwd", "UNKNOWN",
                                   "127.0.0.1", "a\nb\r\nc", "\x1b[31m"]))
leaf = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True, allow_infinity=True) | hostile_text
hostile = st.recursive(leaf, lambda c: st.lists(c, max_size=4)
                       | st.dictionaries(hostile_text.filter(lambda t: len(t) < 50), c, max_size=4), max_leaves=10)


@st.composite
def auth_payloads(draw):
    base = dict(auth_payload("shared", uid=UID)["PAYLOAD"], TIMESTAMP=time.time())
    base.update({"LOCAL_INTERFACES": [], "LOCAL_ADDRESSES": [], "CAPABILITIES": ["x"]})
    if draw(st.booleans()):
        return draw(hostile)  # PAYLOAD qui n'est pas un objet
    for key in list(base):
        action = draw(st.sampled_from(["keep", "keep", "drop", "replace"]))
        if action == "drop":
            del base[key]
        elif action == "replace":
            base[key] = draw(hostile)
    for _ in range(draw(st.integers(0, 3))):
        base[draw(st.sampled_from(["SYNTRAF_RELEASE", "UPDATE_FAILED", "KEY_PROOF", "LOCAL_ADDRESSES", "X"]))] = draw(hostile)
    return base


@settings(parent=SLOW)
@given(auth_payloads())
def test_hostile_auth_payload_is_refused_cleanly(server, pl):
    before = len(server.records.bad)
    s = _tls(server)
    try:
        _raw_send(s, {"COMMAND": "AUTH", "PAYLOAD": pl})
        _read(s)  # réponse (AUTH_FAILED, succès) ou fermeture : jamais de blocage
    finally:
        s.close()
    _healthy(server, before)


def _authed(srv):
    s = _tls(srv)
    _raw_send(s, _good_auth())
    assert _read(s)["COMMAND"] == "AUTHENTICATION SUCCESSFUL"
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and srv.dict_of_clients.get(UID) is None:
        time.sleep(0.01)
    return s


COMMANDS = ["SAVE_METRIC", "SAVE_STATS_METRIC", "SAVE_LOGS", "UPDATE_STATUS", "AWAITING_COMMAND", "SYSTEM_INFOS",
            "SAVE_THREAD_STATUS", "GET_RELEASE_CHUNK", "HEARTBEAT", "NOPE"]


def _post_traffic(srv, message):
    s = _authed(srv)
    try:
        _raw_send(s, message)
        _raw_send(s, {"COMMAND": "HEARTBEAT", "PAYLOAD": None})
        _raw_send(s, {"COMMAND": "AWAITING_COMMAND", "PAYLOAD": {}})
        for _ in range(5):  # ACK / NEWCONFIG... jusqu'au NOP qui répond à AWAITING_COMMAND ; None = fermeture
            got = _read(s)
            if got is None or got["COMMAND"] == "NOP":
                break
    finally:
        s.close()


@settings(parent=SLOW)
@given(st.sampled_from(COMMANDS), hostile)
def test_hostile_payload_after_authentication(server, command, pl):
    before = len(server.records.bad)
    _post_traffic(server, {"COMMAND": command, "PAYLOAD": pl})
    _healthy(server, before)
    probe = server.dict_of_clients[UID]
    assert isinstance(probe.client_uid, str) and isinstance(probe.status, str)
    assert isinstance(probe.system_stats, dict)


@settings(parent=SLOW)
@given(hostile)
def test_message_with_hostile_command_after_authentication(server, command):
    before = len(server.records.bad)
    _post_traffic(server, {"COMMAND": command, "PAYLOAD": {}})
    _post_traffic(server, {"PAYLOAD": {}})
    _healthy(server, before)


def test_raw_framing_attacks_on_the_server(server):
    before = len(server.records.bad)
    for raw in (struct.pack(">l", -1), struct.pack(">l", 2 ** 31 - 1), struct.pack(">l", 0), frame(b"null"),
                frame(b"[]"), frame(b"\xff\xfe"), frame(b"{"), struct.pack(">l", 100) + b"{}", b"\x00",
                b"GET / HTTP/1.0\r\n\r\n"):
        s = _tls(server)
        try:
            s.sendall(raw)
            s.settimeout(1)
            try:
                st_mesh.sock_rcv(s)
            except (ssl.SSLError, OSError, ProtocolViolation, ValueError):
                pass
        finally:
            s.close()
    _healthy(server, before)


# charges plausibles (bonnes clés) aux valeurs hostiles : atteignent le traitement lui-même, pas seulement la validation
def _shaped(keys, extra=()):
    return st.fixed_dictionaries({}, optional={k: hostile for k in tuple(keys) + tuple(extra)})


STATS_KEYS = ("timestamp", "if_pct_usage_rx", "if_pct_usage_tx", "mem_pct_free", "cpu_pct_usage", "cpu_pct",
              "nic_rx_bps", "nic_tx_bps", "nic_speed_mbps", "nic", "metrics_buffer")
point = st.fixed_dictionaries({}, optional={
    "measurement": st.sampled_from(sorted(guard.CLIENT_MEASUREMENTS) + ["OTHER"]) | hostile,
    "tags": st.fixed_dictionaries({}, optional={"SERVER": st.just(UID) | hostile, "SOURCE": hostile, "TRACE_ID": hostile,
                                                 "DESTINATION": hostile, "MESH_GROUP": hostile}) | hostile,
    "fields": hostile, "time": hostile})
structured = st.one_of(
    st.tuples(st.just("SAVE_STATS_METRIC"), _shaped(STATS_KEYS).map(lambda d: {k: d.get(k) for k in STATS_KEYS} | d)),
    st.tuples(st.just("SAVE_LOGS"), _shaped(("LINES", "DROPPED"))),
    st.tuples(st.just("UPDATE_STATUS"), _shaped(("RELEASE", "STATE", "MESSAGE"))),
    st.tuples(st.just("AWAITING_COMMAND"), _shaped(("T1", "PREV_T1", "PREV_T4"))),
    st.tuples(st.just("GET_RELEASE_CHUNK"), _shaped(("RELEASE", "OFFSET"))),
    st.tuples(st.just("SAVE_METRIC"), st.lists(point, max_size=4)),
    st.tuples(st.sampled_from(["SYSTEM_INFOS", "SAVE_THREAD_STATUS"]), st.dictionaries(st.text(max_size=8), hostile, max_size=5)))


@settings(parent=SLOW, max_examples=150 * SCALE)
@given(structured)
def test_plausible_but_hostile_payloads_after_authentication(server, case):
    command, pl = case
    before = len(server.records.bad)
    _post_traffic(server, {"COMMAND": command, "PAYLOAD": pl})
    _healthy(server, before)
    probe = server.dict_of_clients[UID]
    assert isinstance(probe.status, str) and isinstance(probe.system_stats, dict)


# ------------------------------------------------------------------------------------------------ régressions minimales
def test_regression_command_of_an_unhashable_type_is_not_allowed():
    assert guard.allowed([], False) is False and guard.allowed({"a": 1}, False) is False
    assert guard.allowed("AUTH", False) is True


def test_regression_point_with_an_unhashable_measurement_is_rejected():
    assert guard.authorized_points([{"measurement": [], "tags": {"SERVER": "X"}}], "X") == ([], 1)


@pytest.mark.parametrize("pl", [None, [], "x", 7, {}, {"CLIENT_UID": UID}, {"CLIENT_UID": [], "PUBLIC_KEY": "k",
                                "TIMESTAMP": 1, "SYNTRAF_CLIENT_VERSION": "1"},
                                {"CLIENT_UID": UID, "PUBLIC_KEY": "k", "TIMESTAMP": "now", "SYNTRAF_CLIENT_VERSION": "1"},
                                {"CLIENT_UID": UID, "PUBLIC_KEY": "k", "TIMESTAMP": None, "SYNTRAF_CLIENT_VERSION": "1"}])
def test_regression_malformed_auth_closes_the_session_without_a_traceback(server, pl):
    before = len(server.records.bad)
    s = _tls(server)
    try:
        _raw_send(s, {"COMMAND": "AUTH", "PAYLOAD": pl})
        got = _read(s)  # fermée (charge inexploitable) ou refusée (AUTH_FAILED) : jamais admise, jamais de blocage
        assert got is None or got["COMMAND"] == "AUTH_FAILED", got
    finally:
        s.close()
    _healthy(server, before)


@pytest.mark.parametrize("message", [
    {"COMMAND": "SAVE_STATS_METRIC", "PAYLOAD": None}, {"COMMAND": "SAVE_STATS_METRIC", "PAYLOAD": []},
    {"COMMAND": "SAVE_STATS_METRIC", "PAYLOAD": {"timestamp": 1}},
    {"COMMAND": "SAVE_LOGS", "PAYLOAD": [1]}, {"COMMAND": "UPDATE_STATUS", "PAYLOAD": "x"},
    {"COMMAND": "SYSTEM_INFOS", "PAYLOAD": None}, {"COMMAND": "GET_RELEASE_CHUNK", "PAYLOAD": 3},
    {"PAYLOAD": {}}, {"COMMAND": None}, {"COMMAND": ["AWAITING_COMMAND"]}, {"COMMAND": "\ud800"}])
def test_regression_malformed_message_after_authentication_closes_the_session_cleanly(server, message):
    before = len(server.records.bad)
    _post_traffic(server, message)
    _healthy(server, before)


@pytest.mark.parametrize("addresses", [True, 5, {"a": 1}, [{}], [[]], [None], "10.0.0.1", {}, []])
def test_regression_nat_detection_ignores_unusable_address_lists(addresses):
    from lib import st_nat
    assert st_nat.nat_detected("10.0.0.1", addresses) is None
    assert st_nat.nat_detected("10.0.0.1", [{}, "10.0.0.1"]) is False
    assert st_nat.nat_detected("10.0.0.2", ["10.0.0.1"]) is True
