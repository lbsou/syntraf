"""HERALD (alertes par courriel) : auditeurs du carnet d'alertes, destinataires, composition, réglages.
Conception : docs/superpowers/specs/2026-12-08-herald-courriel-design.md"""
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_baseline, st_herald  # noqa: E402
from lib.st_baseline import AlertBook, Verdict  # noqa: E402

BAD, GOOD = Verdict(True, 2.0, "Loss 3.05 % instead of 0.48 % usually (alert above 1.48 %)"), Verdict(False, 0.0, "ok")


@pytest.fixture
def heard():
    got = []
    listener = lambda event, alert: got.append((event, alert))  # noqa: E731
    st_baseline.ALERT_LISTENERS.append(listener)
    yield got
    st_baseline.ALERT_LISTENERS.remove(listener)


def flow(group="LAB_MESH", client="LAB_C1", server="STARLINK", **over):
    return dict({"KIND": "baseline", "MESH_GROUP": group, "CLIENT": client, "SERVER": server, "METRIC": "loss",
                 "LABEL": "Loss"}, **over)


# ------------------------------------------------------------------------------------------- carnet d'alertes

def test_listeners_hear_open_and_close(heard):
    book = AlertBook(open_after=1, close_after=1)
    book.update(("k",), BAD, 100, flow())
    book.update(("k",), GOOD, 160, flow())
    assert [e for e, _ in heard] == ["open", "close"]
    assert heard[0][1]["MESH_GROUP"] == "LAB_MESH" and heard[1][1]["closed_at"] == 160


def test_forget_is_a_close(heard):
    book = AlertBook(open_after=1, close_after=1)
    book.update(("k",), BAD, 100, flow())
    book.forget(set())
    assert [e for e, _ in heard] == ["open", "close"]


class FakeHistory:
    def __init__(self, open_alerts):
        self.open_alerts = open_alerts

    def load_open(self, name):
        return self.open_alerts

    def query(self, limit, book):
        return []

    def save_open(self, name, alerts):
        pass

    def append(self, alert):
        pass


def test_alerts_restored_at_startup_are_not_heard_again(heard):
    book = AlertBook(open_after=1, close_after=1)
    book.persist(FakeHistory([dict(flow(), key=["k"], opened_at=1, last_at=1, closed_at=None, explanation="x",
                                   score=2.0)]), "flows")
    book.update(("k",), BAD, 100, flow())
    assert heard == []


def test_a_failing_listener_blocks_neither_the_alert_nor_the_others(heard):
    def boom(event, alert):
        raise RuntimeError("down")
    st_baseline.ALERT_LISTENERS.insert(0, boom)
    try:
        book = AlertBook(open_after=1, close_after=1)
        assert book.update(("k",), BAD, 100, flow()) == ["open"]
    finally:
        st_baseline.ALERT_LISTENERS.remove(boom)
    assert [e for e, _ in heard] == ["open"]


def test_listener_runs_outside_the_book_lock():
    book = AlertBook(open_after=1, close_after=1)
    seen = []

    def reads_the_book(event, alert):
        t = threading.Thread(target=lambda: seen.append(len(book.open())))
        t.start()
        t.join(2)
        seen.append(t.is_alive())
    st_baseline.ALERT_LISTENERS.append(reads_the_book)
    try:
        book.update(("k",), BAD, 100, flow())
    finally:
        st_baseline.ALERT_LISTENERS.remove(reads_the_book)
    assert seen == [1, False]


# ------------------------------------------------------------------------------------------------ destinataires

DEFAULT = ("noc@example.com",)


def test_group_without_setting_uses_the_default_list():
    assert st_herald.recipients(flow(), {}, DEFAULT) == DEFAULT
    assert st_herald.recipients(flow(), {"LAB_MESH": ""}, DEFAULT) == DEFAULT


def test_group_off_gets_no_email():
    assert st_herald.recipients(flow(group="QUIET_GROUP"), {"QUIET_GROUP": "off"}, DEFAULT) == ()
    assert st_herald.recipients(flow(group="X"), {"X": "OFF"}, DEFAULT) == ()


def test_group_addresses_replace_the_default_list():
    assert st_herald.recipients(flow(), {"LAB_MESH": "a@x.org, b@y.org;c@z.org"}, DEFAULT) == \
        ("a@x.org", "b@y.org", "c@z.org")


def test_syntraf_health_and_targets_use_the_default_list():
    groups = {"SYNTRAF": "off"}
    assert st_herald.recipients({"KIND": "health", "MESH_GROUP": "SYNTRAF"}, groups, DEFAULT) == DEFAULT
    assert st_herald.recipients({"KIND": "target", "TARGET": "GW"}, groups, DEFAULT) == DEFAULT


def test_renamed_or_deleted_group_falls_back_to_the_default_list():
    assert st_herald.recipients(flow(group="GONE"), {"LAB_MESH": "off"}, DEFAULT) == DEFAULT


# -------------------------------------------------------------------------------------------------- composition

def settings(**over):
    return st_herald.Settings.from_global(dict({"SMTP_HOST": "relay", "SMTP_FROM": "syntraf@example.com",
                                                "ALERT_EMAIL_TO": "noc@example.com"}, **over))


def opened(key, group="LAB_MESH", at=1000.0, **over):
    return ("open", dict(flow(group=group, **over), key=[key], opened_at=at, closed_at=None, last_at=at,
                         explanation=BAD.explanation, score=2.0))


def closed(key, group="LAB_MESH", at=1000.0, end=1600.0, **over):
    return ("close", dict(flow(group=group, **over), key=[key], opened_at=at, closed_at=end, last_at=end,
                          explanation=BAD.explanation, score=2.0))


def body(msg):
    return msg.get_body(("plain",)).get_content()


def test_subject_counts_and_names_the_groups():
    msg = st_herald.compose([opened("a"), opened("b"), closed("c")], DEFAULT, settings(), 2000)
    assert msg["Subject"] == "[SYNTRAF] 2 alerts opened, 1 closed — LAB_MESH"
    msg = st_herald.compose([closed("c")], DEFAULT, settings(), 2000)
    assert msg["Subject"] == "[SYNTRAF] 1 alert closed — LAB_MESH"


def test_subject_names_three_groups_at_most():
    events = [opened(str(i), group=g) for i, g in enumerate(("A1", "B2", "C3", "D4"))]
    assert st_herald.compose(events, DEFAULT, settings(), 2000)["Subject"] == \
        "[SYNTRAF] 4 alerts opened — A1, B2, C3, …"


def test_long_wave_is_cut_after_fifty_lines():
    text = body(st_herald.compose([opened(str(i), client=f"C{i}") for i in range(60)], DEFAULT, settings(), 2000))
    assert sum(1 for line in text.splitlines() if "→" in line) == 50
    assert "… and 10 more" in text


def test_opened_then_closed_in_the_same_wave_is_one_closed_line_with_its_duration():
    msg = st_herald.compose([opened("a"), closed("a", end=1600.0)], DEFAULT, settings(), 2000)
    assert msg["Subject"] == "[SYNTRAF] 1 alert closed — LAB_MESH"
    text = body(msg)
    assert text.count("LAB_C1 → STARLINK") == 1 and "10 min" in text


def test_french_email():
    msg = st_herald.compose([opened("a"), opened("b"), closed("c")], DEFAULT, settings(ALERT_EMAIL_LANGUAGE="fr"), 2000)
    assert msg["Subject"] == "[SYNTRAF] 2 alertes ouvertes, 1 refermée — LAB_MESH"
    assert "Pertes 3.05 % au lieu de 0.48 % d'habitude" in body(msg)


def test_headers_and_both_parts():
    msg = st_herald.compose([opened("a", client="<b>x</b>")], ("a@x.org", "b@y.org"), settings(), 2000)
    assert msg["From"] == "syntraf@example.com" and msg["To"] == "a@x.org, b@y.org"
    assert msg["Date"] and msg["Message-ID"]
    html = msg.get_body(("html",)).get_content()
    assert "&lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html


def test_a_line_break_in_a_flow_name_does_not_reach_the_headers():
    msg = st_herald.compose([opened("a", group="G\nBcc: evil@x.org")], DEFAULT, settings(), 2000)
    assert "Bcc" not in msg and "\n" not in msg["Subject"]


# ------------------------------------------------------------------------------------------------------ réglages

def test_disabled_without_relay():
    assert st_herald.setting_errors({"SMTP_HOST": ""}) == {}
    assert not st_herald.Settings.from_global({}).enabled


def test_relay_needs_a_sender():
    assert set(st_herald.setting_errors({"SMTP_HOST": "relay"})) == {"SMTP_FROM"}


def test_invalid_values_are_reported():
    errors = st_herald.setting_errors({"SMTP_HOST": "relay", "SMTP_FROM": "x@y.org", "SMTP_PORT": "99999",
                                       "SMTP_SECURITY": "tls13", "ALERT_EMAIL_TO": "a@x.org\nBcc: z@y.org",
                                       "ALERT_EMAIL_LANGUAGE": "de"})
    assert set(errors) == {"SMTP_PORT", "SMTP_SECURITY", "ALERT_EMAIL_TO", "ALERT_EMAIL_LANGUAGE"}


def test_default_port_follows_security():
    assert settings().port == 587 and settings(SMTP_SECURITY="ssl").port == 465
    assert settings(SMTP_SECURITY="none").port == 25 and settings(SMTP_PORT="2525").port == 2525


def test_settings_defaults():
    s = settings()
    assert s.security == "starttls" and s.tls_verify and s.send_close and s.language == "en"
    assert s.to == ("noc@example.com",)
    assert not settings(ALERT_EMAIL_CLOSE=False).send_close and not settings(SMTP_TLS_VERIFY="false").tls_verify


def test_the_metric_is_not_repeated_before_its_explanation():
    """Lab, 2026-12-08 : « Pertes: Pertes 13.87 % … » (l'explication commence déjà par le nom de la métrique)."""
    text = body(st_herald.compose([opened("a")], DEFAULT, settings(ALERT_EMAIL_LANGUAGE="fr"), 2000))
    assert "LAB_MESH · LAB_C1 → STARLINK — Pertes 3.05 %" in text and "Pertes: Pertes" not in text


def test_times_carry_their_time_zone():
    """Un serveur en UTC (conteneur) écrivait « 01:55 » sans dire de quel fuseau."""
    import re
    text = body(st_herald.compose([opened("a")], DEFAULT, settings(), 2000))
    assert re.search(r"since \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+\)", text)

