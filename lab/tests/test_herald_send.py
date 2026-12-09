"""HERALD : envoi par vagues (fil HERALD), relais SMTP, nouvel essai, état, courriel d'essai.
Un faux relais SMTP en socket local reçoit les messages (aucun réseau extérieur)."""
import email
import email.policy
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_herald  # noqa: E402
from lib.st_herald import Herald, Settings  # noqa: E402


class FakeRelay:
    """Relais SMTP minimal : EHLO, MAIL, RCPT, DATA, QUIT. mute : accepte la connexion puis se tait."""

    def __init__(self, mute=False):
        self.messages, self.mute, self.ready = [], mute, threading.Event()
        relay = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                if relay.mute:
                    time.sleep(5)
                    return
                w = lambda line: self.wfile.write(line.encode() + b"\r\n")  # noqa: E731
                w("220 fake ESMTP")
                rcpt = []
                while True:
                    line = self.rfile.readline().decode(errors="replace").strip()
                    if not line:
                        return
                    verb = line.split(" ")[0].upper()
                    if verb in ("EHLO", "HELO"):
                        w("250 fake")
                    elif verb == "RCPT":
                        rcpt.append(line.split(":", 1)[1].strip(" <>"))
                        w("250 ok")
                    elif verb == "DATA":
                        w("354 go")
                        data = b""
                        while not data.endswith(b"\r\n.\r\n"):
                            chunk = self.rfile.readline()
                            if not chunk:
                                return
                            data += chunk
                        relay.messages.append((rcpt[:], email.message_from_bytes(data[:-5], policy=email.policy.default)))
                        rcpt.clear()
                        w("250 queued")
                    elif verb == "QUIT":
                        w("221 bye")
                        return
                    else:
                        w("250 ok")

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def relay():
    r = FakeRelay()
    yield r
    r.close()


def settings(port, **over):
    return Settings.from_global(dict({"SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(port), "SMTP_SECURITY": "none",
                                      "SMTP_FROM": "syntraf@example.com", "ALERT_EMAIL_TO": "noc@example.com"}, **over))


def alert(key, group="LAB_MESH", client="LAB_C1", **over):
    return dict({"KIND": "baseline", "MESH_GROUP": group, "CLIENT": client, "SERVER": "STARLINK", "METRIC": "loss",
                 "LABEL": "Loss", "key": [key], "opened_at": 1000.0, "closed_at": None, "last_at": 1000.0,
                 "explanation": "Loss 3 % instead of 0 % usually (alert above 1 %)", "score": 2.0}, **over)


def wait(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


def make(**kw):
    h = Herald(wave_s=kw.pop("wave_s", 0.3), wave_max_s=kw.pop("wave_max_s", 5.0), retry_s=kw.pop("retry_s", (0.1, 0.1)),
               maintenance=kw.pop("maintenance", lambda a, now: False), **kw)
    return h


def test_one_email_per_wave(relay):
    h = make()
    h.configure(settings(relay.port), {})
    try:
        h.notify("open", alert("a"))
        time.sleep(0.1)
        h.notify("open", alert("b", client="LAB_C2"))
        assert wait(lambda: relay.messages)
        time.sleep(0.4)
        assert len(relay.messages) == 1
        rcpt, msg = relay.messages[0]
        assert rcpt == ["noc@example.com"] and msg["Subject"] == "[SYNTRAF] 2 alerts opened — LAB_MESH"
        assert h.status()["sent"] == 1 and h.status()["last_sent"]
    finally:
        h.stop()


def test_one_email_per_recipient_list(relay):
    h = make()
    h.configure(settings(relay.port), {"OTHER": "it@example.com"})
    try:
        h.notify("open", alert("a"))
        h.notify("open", alert("b", group="OTHER"))
        assert wait(lambda: len(relay.messages) == 2)
        assert sorted(r[0] for r, _ in relay.messages) == ["it@example.com", "noc@example.com"]
    finally:
        h.stop()


def test_group_off_and_closures_can_be_silenced(relay):
    h = make()
    h.configure(settings(relay.port, ALERT_EMAIL_CLOSE=False), {"QUIET_GROUP": "off"})
    try:
        h.notify("open", alert("a", group="QUIET_GROUP"))
        h.notify("close", alert("b", closed_at=1600.0))
        time.sleep(0.8)
        assert relay.messages == [] and h.status()["queued"] == 0
    finally:
        h.stop()


def test_maintenance_removes_the_event(relay):
    h = make(maintenance=lambda a, now: a["CLIENT"] == "LAB_C1")
    h.configure(settings(relay.port), {})
    try:
        h.notify("open", alert("a"))
        h.notify("open", alert("b", client="LAB_C2"))
        assert wait(lambda: relay.messages)
        time.sleep(0.3)
        assert len(relay.messages) == 1 and "LAB_C1" not in relay.messages[0][1].as_string()
    finally:
        h.stop()


def test_disabled_queues_nothing():
    h = make()
    h.configure(Settings(), {})
    h.notify("open", alert("a"))
    assert h.status()["queued"] == 0 and not h.status()["enabled"]


def test_full_queue_counts_dropped_events():
    h = Herald(capacity=2, wave_s=60)
    h.settings = settings(1)  # configuré sans démarrer le fil : la file se remplit
    for i in range(5):
        h.notify("open", alert(str(i)))
    assert h.status()["dropped"] == 3


def test_failure_is_retried_then_given_up_without_the_password():
    calls = []

    def failing(msg, s):
        calls.append(time.monotonic())
        raise OSError(f"relay refused (password was {s.password})")
    h = make(sender=failing)
    h.configure(settings(1, SMTP_USER="u", SMTP_PASSWORD="S3cr3t!"), {})
    try:
        h.notify("open", alert("a"))
        assert wait(lambda: h.status()["failed"] == 1)
        assert len(calls) == 3
        st = h.status()
        assert "relay refused" in st["last_error"] and "S3cr3t!" not in st["last_error"]
        assert "S3cr3t!" not in repr(h.settings) and "S3cr3t!" not in str(st)
    finally:
        h.stop()


def test_retry_uses_the_settings_in_force_at_that_moment(relay):
    attempts = []

    def flaky(msg, s):
        attempts.append(s.sender)
        if len(attempts) == 1:
            raise OSError("first try fails")
        st_herald.deliver(msg, s)
    h = make(sender=flaky, retry_s=(0.5, 0.5))
    h.configure(settings(relay.port), {})
    try:
        h.notify("open", alert("a"))
        assert wait(lambda: attempts)
        h.configure(settings(relay.port, SMTP_FROM="new@example.com"), {})
        assert wait(lambda: relay.messages)
        assert attempts == ["syntraf@example.com", "new@example.com"]
        assert relay.messages[0][1]["From"] == "new@example.com"
    finally:
        h.stop()


def test_a_silent_relay_never_blocks_the_alerts():
    mute = FakeRelay(mute=True)
    h = make()
    h.configure(settings(mute.port), {})
    try:
        start = time.monotonic()
        for i in range(100):
            h.notify("open", alert(str(i)))
        assert time.monotonic() - start < 0.05
    finally:
        h.stop()
        mute.close()


def test_a_header_error_fails_the_wave_but_not_the_thread(relay):
    def bad_compose(*a, **k):
        raise ValueError("Header values may not contain linefeed or carriage return characters")
    h = make(compose=bad_compose)
    h.configure(settings(relay.port), {})
    try:
        h.notify("open", alert("a"))
        assert wait(lambda: h.status()["failed"] == 1)
        h.compose = st_herald.compose
        h.notify("open", alert("b"))
        assert wait(lambda: relay.messages)
    finally:
        h.stop()


def test_send_test_reaches_the_relay(relay):
    h = make()
    h.configure(settings(relay.port, ALERT_EMAIL_LANGUAGE="fr"), {})
    try:
        result = h.send_test(None, actor="admin")
        assert result["ok"] and result["to"] == ["noc@example.com"]
        rcpt, msg = relay.messages[0]
        assert msg["Subject"] == "[SYNTRAF] message d'essai" and "admin" in msg.get_body(("plain",)).get_content()
        assert h.send_test(("other@example.com",), actor="admin")["ok"]
        assert relay.messages[1][0] == ["other@example.com"]
    finally:
        h.stop()


def test_send_test_reports_the_error():
    port = socket.socket()
    port.bind(("127.0.0.1", 0))
    free = port.getsockname()[1]
    port.close()  # rien n'écoute
    h = make()
    h.configure(settings(free), {})
    try:
        result = h.send_test(None, actor="admin")
        assert not result["ok"] and result["error"] and h.status()["last_error"]
    finally:
        h.stop()


def test_send_test_needs_a_relay_and_a_recipient():
    h = make()
    h.configure(Settings(), {})
    with pytest.raises(ValueError):
        h.send_test(None)
    h.configure(settings(1, ALERT_EMAIL_TO=""), {})
    try:
        with pytest.raises(ValueError):
            h.send_test(None)
    finally:
        h.stop()


def test_install_registers_the_listener_once():
    from lib import st_baseline
    before = list(st_baseline.ALERT_LISTENERS)
    try:
        st_herald.install({}, [{"UID": "G", "ALERT_EMAIL": "off"}], None)
        st_herald.install({}, [], None)
        assert st_baseline.ALERT_LISTENERS.count(st_herald.HERALD.notify) == 1
        assert st_herald.HERALD.groups == {}
    finally:
        st_baseline.ALERT_LISTENERS[:] = before


def test_a_wave_lasts_while_events_keep_coming(relay):
    """Lab, 2026-12-08 : les pertes puis le MOS d'un même lien s'ouvrent à une minute d'écart (un passage par minute)
    et partaient en deux courriels. Une vague dure tant qu'il arrive des événements (silence de wave_s)."""
    h = make(wave_s=0.4, wave_max_s=5.0)
    h.configure(settings(relay.port), {})
    try:
        for i in range(4):
            h.notify("open", alert(str(i), client=f"C{i}"))
            time.sleep(0.25)
        assert wait(lambda: relay.messages)
        time.sleep(0.6)
        assert len(relay.messages) == 1 and relay.messages[0][1]["Subject"].startswith("[SYNTRAF] 4 alerts opened")
    finally:
        h.stop()


def test_a_wave_never_waits_more_than_its_maximum(relay):
    h = make(wave_s=0.4, wave_max_s=1.0)
    h.configure(settings(relay.port), {})
    try:
        start = time.monotonic()
        i = 0
        while not relay.messages and time.monotonic() - start < 4:
            h.notify("open", alert(str(i), client=f"C{i}"))
            i += 1
            time.sleep(0.1)
        assert relay.messages and time.monotonic() - start < 2.0
    finally:
        h.stop()
