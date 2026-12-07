"""Exécutants des cibles externes (lib/st_target_runners.py), contre des services lancés dans le test : connexion
TCP, HTTP et HTTPS (certificat auto-signé), DNS (répondeur UDP local)."""
import calendar
import http.server
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_target_runners as tr  # noqa: E402


def deadline(seconds=10.0):
    return time.monotonic() + seconds


# --------------------------------------------------------------------------------------- services locaux

@pytest.fixture
def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    stop = threading.Event()

    def accept():
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = s.accept()
                c.close()
            except OSError:
                pass
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    yield s.getsockname()[1]
    stop.set()
    t.join()
    s.close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_server(status=200, body=b"hello", certfile=None, keyfile=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if certfile:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def self_signed(tmp_path):
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    certfile, keyfile = tmp_path / "c.pem", tmp_path / "k.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return str(certfile), str(keyfile)


def dns_answer(query, records, qid=None):
    """Réponse DNS à une requête : records = [(type, rdata brute)]."""
    qid = struct.unpack("!H", query[:2])[0] if qid is None else qid
    question = query[12:]
    out = struct.pack("!HHHHHH", qid, 0x8180, 1, len(records), 0, 0) + question
    for rtype, rdata in records:
        out += struct.pack("!HHHIH", 0xC00C, rtype, 1, 60, len(rdata)) + rdata
    return out


@pytest.fixture
def dns_server():
    state = {"records": [(1, socket.inet_aton("192.0.2.7"))], "mute": False}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                q, addr = s.recvfrom(512)
            except OSError:
                continue
            if not state["mute"]:
                s.sendto(dns_answer(q, state["records"]), addr)
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield s.getsockname()[1], state
    stop.set()
    t.join()
    s.close()


# ------------------------------------------------------------------------------------------------ tests

def test_tcp_connect_ok_and_refused(listener):
    f, d = tr.run_tcp_connect({"HOST": "127.0.0.1", "PORT": listener}, deadline())
    assert f["FAILED"] == 0 and f["CONNECT_MS"] >= 0 and f["FAILED_PCT"] == 0
    f, d = tr.run_tcp_connect({"HOST": "127.0.0.1", "PORT": closed_port(), "COUNT": 1}, deadline())
    assert f["FAILED"] == 1 and f["FAILED_PCT"] == 100 and "refused" in d["error"].lower()


def test_http_timings():
    srv = http_server()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        f, d = tr.run_http({"URL": url}, deadline())
        assert f["FAILED"] == 0 and f["STATUS"] == 200 and 0 <= f["TTFB_MS"] <= f["TOTAL_MS"], d
        assert "TLS_MS" not in f
        f, d = tr.run_http({"URL": url, "EXPECT_TEXT": "absent"}, deadline())
        assert f["FAILED"] == 1 and "absent" in d["error"]
    finally:
        srv.shutdown()
    srv = http_server(status=500, body=b"oops")
    try:
        f, d = tr.run_http({"URL": f"http://127.0.0.1:{srv.server_address[1]}/"}, deadline())
        assert f["FAILED"] == 1 and f["STATUS"] == 500
    finally:
        srv.shutdown()


def test_https_self_signed(tmp_path):
    certfile, keyfile = self_signed(tmp_path)
    srv = http_server(certfile=certfile, keyfile=keyfile)
    try:
        url = f"https://127.0.0.1:{srv.server_address[1]}/"
        f, d = tr.run_http({"URL": url, "VERIFY_TLS": False}, deadline())
        assert f["FAILED"] == 0 and f["TLS_MS"] > 0 and "CERT_DAYS_LEFT" not in f, d
        f, d = tr.run_http({"URL": url, "VERIFY_TLS": True}, deadline())
        assert f["FAILED"] == 1 and "certificate" in d["error"].lower()
    finally:
        srv.shutdown()


def test_cert_days_left():
    now = calendar.timegm((2027, 1, 1, 0, 0, 0))
    assert tr.cert_days_left("Jan 31 00:00:00 2027 GMT", now=now) == 30


def test_dns_against_local_server(dns_server):
    port, state = dns_server
    p = {"NAME": "example.org", "SERVER": "127.0.0.1"}
    f, d = tr.run_dns(p, deadline(), port=port)
    assert f["FAILED"] == 0 and f["RESOLVE_MS"] >= 0 and f["ANSWERS"] == 1 and d["answers"] == ["192.0.2.7"]
    f, d = tr.run_dns(dict(p, EXPECT="192.0.2.8"), deadline(), port=port)
    assert f["MATCH"] == 0 and f["FAILED"] == 1
    state["mute"] = True
    t0 = time.monotonic()
    f, d = tr.run_dns(dict(p, TIMEOUT_MS=500), deadline(), port=port)
    assert f["FAILED"] == 1 and time.monotonic() - t0 < 1.0


def test_dns_system_resolver():
    f, d = tr.run_dns({"NAME": "localhost"}, deadline())
    assert f["FAILED"] == 0 and f["ANSWERS"] >= 1


def test_dns_codec_roundtrip():
    q = tr.dns_query("example.org", "MX", 0x1234)
    assert q[:2] == b"\x12\x34" and q.endswith(struct.pack("!HH", 15, 1))
    name = b"\x04mail\x07example\x03org\x00"
    records = [(1, socket.inet_aton("192.0.2.1")), (28, socket.inet_pton(socket.AF_INET6, "2001:db8::1")),
               (5, b"\x05alias\xc0\x0c"), (15, b"\x00\x0a" + name)]
    rcode, answers = tr.dns_parse(dns_answer(q, records), 0x1234)
    assert rcode == 0 and answers == ["192.0.2.1", "2001:db8::1", "alias.example.org", "10 mail.example.org"]
    assert tr.dns_parse(dns_answer(q, records, qid=0x9999), 0x1234) == (None, [])


def test_runners_never_raise():
    assert tr.run_http({"URL": "not a url"}, deadline())[0]["FAILED"] == 1
    assert tr.run_tcp_connect({}, deadline())[0]["FAILED"] == 1
    assert set(tr.RUNNERS) >= {"TCP_CONNECT", "HTTP", "DNS"}


# --------------------------------------------------------------------------------------------- STUN, ping

DATA = Path(__file__).parent / "data"


def stun_reply(request, ip="203.0.113.5", port=40000, tid=None):
    """Réponse Binding Success avec XOR-MAPPED-ADDRESS."""
    tid = request[8:20] if tid is None else tid
    xport = port ^ 0x2112
    xip = bytes(a ^ b for a, b in zip(socket.inet_aton(ip), b"\x21\x12\xa4\x42"))
    attr = struct.pack("!HHBBH", 0x0020, 8, 0, 1, xport) + xip
    return struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr


@pytest.fixture
def stun_server():
    state = {"drop": {3}, "mute": False, "seen": 0}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                q, addr = s.recvfrom(512)
            except OSError:
                continue
            state["seen"] += 1
            if not state["mute"] and state["seen"] not in state["drop"]:
                s.sendto(stun_reply(q), addr)
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield s.getsockname()[1], state
    stop.set()
    t.join()
    s.close()


def test_stun_codec():
    tid = bytes(range(12))
    r = tr.stun_request(tid)
    assert len(r) == 20 and r[:2] == b"\x00\x01" and r[4:8] == b"\x21\x12\xa4\x42" and r[8:] == tid
    parsed = tr.stun_parse(stun_reply(r), tid)
    assert parsed == {"type": 0x0101, "mapped": "203.0.113.5:40000"}
    assert tr.stun_parse(stun_reply(r), bytes(12)) is None
    assert tr.stun_parse(b"junk", tid) is None


def test_stun_against_local_responder(stun_server):
    port, state = stun_server
    f, d = tr.run_stun({"HOST": "127.0.0.1", "PORT": port, "COUNT": 10, "TIMEOUT_MS": 300}, deadline())
    assert f["FAILED"] == 0 and f["LOSS_PCT"] == 10.0 and d["public_ip"] == "203.0.113.5", (f, d)
    assert f["RTT_MIN_MS"] <= f["RTT_MS"] <= f["RTT_MAX_MS"] and d["relay_ip"] == "127.0.0.1"
    state["mute"] = True
    f, d = tr.run_stun({"HOST": "127.0.0.1", "PORT": port, "COUNT": 3, "TIMEOUT_MS": 200}, deadline())
    assert f["FAILED"] == 1 and f["LOSS_PCT"] == 100.0 and d["error"]


def test_stun_source_port_in_use(stun_server, monkeypatch):
    port, _ = stun_server
    monkeypatch.setattr(tr, "PORT_WAIT_S", 0.3)
    busy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    busy.bind(("0.0.0.0", 0))
    try:
        f, d = tr.run_stun({"HOST": "127.0.0.1", "PORT": port, "COUNT": 1,
                            "SOURCE_PORT": busy.getsockname()[1]}, deadline())
        assert f["FAILED"] == 1 and "source port" in d["error"].lower()
    finally:
        busy.close()


def test_stun_waits_for_a_source_port_shared_by_two_instances(stun_server):
    """Trouvé au lab : deux instances synchronisées avec le même SOURCE_PORT (modèle dupliqué) partent au même
    instant ; la seconde attend que la première libère le port au lieu d'échouer."""
    port, _ = stun_server
    busy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    busy.bind(("0.0.0.0", 0))
    source = busy.getsockname()[1]
    threading.Timer(0.4, busy.close).start()
    f, d = tr.run_stun({"HOST": "127.0.0.1", "PORT": port, "COUNT": 2, "TIMEOUT_MS": 300, "SOURCE_PORT": source},
                       deadline())
    assert f["FAILED"] == 0 and d["source_port_wait_ms"] >= 300, (f, d)


def test_train_stats():
    s = tr.train_stats([(0, 0.0), (1, 0.02), (2, 0.04)], [(0, 0.010), (1, 0.032), (2, 0.051)])
    assert s["RTT_MS"] == 11.0 and s["RTT_MIN_MS"] == 10.0 and s["RTT_MAX_MS"] == 12.0
    assert s["JITTER_MS"] == 1.5 and s["LOSS_PCT"] == 0.0 and s["REORDER_PCT"] == 0.0
    s = tr.train_stats([(0, 0.0), (1, 0.02), (2, 0.04)], [(0, 0.010), (2, 0.050), (1, 0.055)])
    assert s["REORDER_PCT"] > 0
    s = tr.train_stats([(0, 0.0), (1, 0.02)], [])
    assert s["LOSS_PCT"] == 100.0 and "RTT_MS" not in s


def test_parse_ping():
    read = lambda name: (DATA / name).read_bytes().decode("cp850", "replace")  # noqa: E731
    assert tr.parse_ping(read("ping_linux_lost2.txt"), "linux") == [0.387, None, 0.021]
    assert tr.parse_ping(read("ping_linux_lost_all.txt"), "linux") == [None, None]
    assert tr.parse_ping(read("ping_windows_en_mixed.txt"), "windows") == [12.0, None, 0.5]
    ok = tr.parse_ping(read("ping_windows_fr_ok.txt"), "windows")
    assert len(ok) == 3 and all(v is not None and v < 5 for v in ok)
    assert tr.parse_ping(read("ping_windows_fr_lost.txt"), "windows") == [None, None]


def test_ping_localhost():
    f, d = tr.run_ping({"HOST": "127.0.0.1", "COUNT": 2}, deadline(15))
    assert f["FAILED"] == 0 and f["LOSS_PCT"] == 0.0 and f["RTT_MS"] >= 0, d


@pytest.mark.parametrize("type_name,params", [
    ("PING", {"HOST": "nonexistent.invalid", "COUNT": 1}),
    ("TCP_CONNECT", {"HOST": "nonexistent.invalid", "PORT": 80}),
    ("STUN", {"HOST": "nonexistent.invalid", "COUNT": 2}),
    ("HTTP", {"URL": "http://nonexistent.invalid/"}),
    ("DNS", {"NAME": "nonexistent.invalid"}),
])
def test_unresolvable_host_every_type(type_name, params):     # Review Focus 5
    t0 = time.monotonic()
    f, d = tr.RUNNERS[type_name](params, deadline(10))
    assert f["FAILED"] == 1 and d.get("error"), (f, d)
    assert time.monotonic() - t0 < 10 + 2


def test_the_host_header_has_no_default_port():                   # relecture finale (mineur 5)
    """Host: example.com:443 est valable, mais des CDN et pare-feu applicatifs répondent 400 ou 421 : faux échec."""
    assert tr.host_header("teams.microsoft.com", 443, True) == "teams.microsoft.com"
    assert tr.host_header("example.com", 80, False) == "example.com"
    assert tr.host_header("example.com", 8443, True) == "example.com:8443"
    seen = []
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        seen.append(conn.recv(4096).decode())
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    port = srv.getsockname()[1]
    f, d = tr.run_http({"URL": f"http://127.0.0.1:{port}/x"}, deadline())
    srv.close()
    assert f["FAILED"] == 0, d
    assert [l for l in seen[0].split("\r\n") if l.lower().startswith("host:")] == [f"Host: 127.0.0.1:{port}"]


def test_the_host_header_brackets_an_ipv6_address():              # audit 1, P4 n° 6
    assert tr.host_header("::1", 8080, False) == "[::1]:8080" and tr.host_header("::1", 443, True) == "[::1]"


def test_dns_says_when_the_dns_server_itself_is_not_resolved():    # mineur reporté n° 2
    f, d = tr.run_dns({"NAME": "example.org", "SERVER": "no-such-dns-server.invalid"}, deadline())
    assert f["FAILED"] == 1 and d["error"] == "DNS server not resolved: no-such-dns-server.invalid", d


def test_iperf3_version_is_checked_once_per_binary(monkeypatch, tmp_path):   # mineur reporté n° 10
    import os
    from lib import st_target_iperf3
    calls = []
    monkeypatch.setattr(tr, "run_killable", lambda cmd, timeout: calls.append(cmd) or (0, b"iperf 3.18", b""))
    st_target_iperf3._CHECKED.clear()
    binary = tmp_path / "iperf3"
    binary.write_bytes(b"x")
    assert st_target_iperf3.register(str(binary)) and st_target_iperf3.register(str(binary))
    assert len(calls) == 1                                          # une fois, pas à chaque AUTH
    os.utime(binary, (1, 1))                                        # binaire remplacé (mise à jour)
    assert st_target_iperf3.register(str(binary)) and len(calls) == 2
