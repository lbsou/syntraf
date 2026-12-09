"""HERALD, constats de la relecture opus du 2026-12-08 (B291 à B298) : une alerte de santé reprise au redémarrage
n'est ni refermée ni rouverte, réouverture dans une vague, destinataires et maintenance jugés à l'événement,
identifiants et adresses non ASCII, valeurs d'un groupe éditées à la main, réglages du relais."""
import logging
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import st_baseline, st_herald  # noqa: E402
from lib.st_baseline import AlertBook  # noqa: E402
from lib.st_flow_watch import FlowWatch  # noqa: E402
from test_herald import DEFAULT, closed, flow, opened  # noqa: E402
from test_herald_send import alert, make, relay, settings, wait  # noqa: E402,F401

CLOCK = ("SYNTRAF", "P1", "", "probe_clock_offset")
SILENT = ("SYNTRAF", "G:A>B", "", "flow_no_data")
FLOW = {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B"}


@pytest.fixture
def heard_events():
    got = []
    listener = lambda event, alert: got.append((event, alert.get("key")))  # noqa: E731
    st_baseline.ALERT_LISTENERS.append(listener)
    yield got
    st_baseline.ALERT_LISTENERS.remove(listener)


def probe(**over):
    return dict({"uid": "P1", "declared": True, "status": "CONNECTED", "clock_offset_ms": 600000,
                 "clock_drift_ppm": None}, **over)


# ---------------------------------------------------- B291 : santé, ce qui ne peut pas être jugé reste en l'état

def test_a_clock_alert_stays_open_while_its_probe_is_away():
    """Redémarrage : la sonde n'est pas encore revenue, son alerte d'horloge reprise ne se referme pas."""
    book = AlertBook(open_after=1, close_after=1)
    st_baseline.evaluate_health({"clients": [probe()]}, now=100, book=book)
    assert CLOCK in book.open_keys()
    st_baseline.evaluate_health({"clients": [probe(status="DISCONNECTED", clock_offset_ms=None)]}, now=160, book=book)
    assert CLOCK in book.open_keys()


def test_a_clock_alert_stays_open_until_the_clock_is_measured_again():
    book = AlertBook(open_after=1, close_after=1)
    st_baseline.evaluate_health({"clients": [probe()]}, now=100, book=book)
    st_baseline.evaluate_health({"clients": [probe(clock_offset_ms=None)]}, now=160, book=book)
    assert CLOCK in book.open_keys()
    st_baseline.evaluate_health({"clients": [probe(clock_offset_ms=3)]}, now=220, book=book)
    assert CLOCK not in book.open_keys()


def test_a_removed_probe_still_closes_its_alerts():
    book = AlertBook(open_after=1, close_after=1)
    st_baseline.evaluate_health({"clients": [probe()]}, now=100, book=book)
    st_baseline.evaluate_health({"clients": []}, now=160, book=book)
    assert CLOCK not in book.open_keys()


def test_a_silent_flow_alert_stays_open_while_the_flow_cannot_be_judged():
    book = AlertBook(open_after=1, close_after=1)
    st_baseline.evaluate_health({"silent_flows": [dict(FLOW, last_seen=None, for_s=900)]}, now=100, book=book)
    assert SILENT in book.open_keys()
    st_baseline.evaluate_health({"silent_flows": [], "unjudged_flows": [dict(FLOW)]}, now=160, book=book)
    assert SILENT in book.open_keys()
    st_baseline.evaluate_health({"silent_flows": [], "unjudged_flows": []}, now=220, book=book)
    assert SILENT not in book.open_keys()


def test_flow_watch_lists_the_flows_it_cannot_judge_yet():
    w = FlowWatch()
    unjudged = []
    assert w.silent([FLOW], {"A": 0, "B": 0}, now=100, unjudged=unjudged) == [] and unjudged == [FLOW]  # délai de grâce
    unjudged = []
    assert w.silent([FLOW], {"A": 0}, now=2000, unjudged=unjudged) == [] and unjudged == [FLOW]  # B déconnectée
    unjudged = []
    assert len(w.silent([FLOW], {"A": 0, "B": 0}, now=2000, unjudged=unjudged)) == 1 and unjudged == []


def test_the_state_snapshot_carries_the_unjudged_flows():
    source = (ROOT / "lib" / "webui" / "st_status.py").read_text(encoding="utf-8")
    assert '"unjudged_flows"' in source


# ------------------------------------------------------------------- B292 : une réouverture dans la même vague

def test_closed_then_reopened_in_a_wave_is_open():
    reopened = opened("a", at=1800.0)
    op, cl = st_herald.merge([closed("a"), reopened])
    assert op == [reopened[1]] and cl == []


def test_opened_closed_reopened_is_open():
    op, cl = st_herald.merge([opened("a"), closed("a"), opened("a", at=1800.0)])
    assert len(op) == 1 and op[0]["opened_at"] == 1800.0 and cl == []


# --------------------------------------- B293 : la fermeture va à qui a reçu l'ouverture ; maintenance à l'événement

def test_a_closure_goes_where_the_opening_went(relay):
    h = make()
    h.configure(settings(relay.port), {"G": "it@example.com"})
    try:
        h.notify("open", alert("a", group="G"))
        assert wait(lambda: len(relay.messages) == 1)
        h.configure(settings(relay.port), {})  # groupe supprimé : ses alertes se ferment ensuite
        h.notify("close", alert("a", group="G", closed_at=1600.0))
        assert wait(lambda: len(relay.messages) == 2)
        assert relay.messages[1][0] == ["it@example.com"]
    finally:
        h.stop()


def test_no_closure_for_an_opening_that_was_never_announced(relay):
    h = make()
    h.configure(settings(relay.port), {"G": "off"})
    try:
        h.notify("open", alert("a", group="G"))
        time.sleep(0.5)
        h.configure(settings(relay.port), {})  # le groupe revient à la liste par défaut
        h.notify("close", alert("a", group="G", closed_at=1600.0))
        time.sleep(0.8)
        assert relay.messages == []
    finally:
        h.stop()


def test_maintenance_is_judged_when_the_event_happens(relay):
    window = []  # la fenêtre commence juste après l'ouverture, avant l'envoi de la vague
    h = make(maintenance=lambda a, at: bool(window) and at >= window[0])
    h.configure(settings(relay.port), {})
    try:
        h.notify("open", alert("a"))
        window.append(time.time() + 0.01)
        assert wait(lambda: relay.messages)
    finally:
        h.stop()


class GroupWindow:
    def covers_node(self, node):
        return False

    def covers_flow(self, group, source, destination):
        return group == "G"


def test_a_silent_flow_of_a_group_in_maintenance_is_covered():
    health = {"KIND": "health", "MESH_GROUP": "SYNTRAF", "METRIC": "flow_no_data", "SUBJECT": "G:A>B",
              "CLIENT": "A", "SERVER": "B"}
    assert st_herald.alert_covered(GroupWindow(), health)
    assert not st_herald.alert_covered(GroupWindow(), dict(health, SUBJECT="H:A>B"))


# ------------------------------------------------------------------ B294, B295 : identifiants et adresses ASCII

def test_non_ascii_credentials_are_refused():
    base = {"SMTP_HOST": "relay", "SMTP_FROM": "syntraf@example.com", "SMTP_USER": "syntraf"}
    assert "SMTP_PASSWORD" in st_herald.setting_errors(dict(base, SMTP_PASSWORD="motdepassé"))
    assert "SMTP_USER" in st_herald.setting_errors(dict(base, SMTP_USER="réseau", SMTP_PASSWORD="x"))


def test_an_encoding_error_reveals_no_character_of_the_password():
    s = st_herald.Settings(host="relay", user="u", password="motdepassé")
    exc = UnicodeEncodeError("ascii", "motdepassé", 9, 10, "ordinal not in range(128)")
    text = st_herald._error_text(exc, s)
    assert "é" not in text and "\\xe9" not in text and "position" not in text


def test_non_ascii_addresses_are_refused():
    assert not st_herald.addresses_ok("réseau@example.com")
    assert "SMTP_FROM" in st_herald.setting_errors({"SMTP_HOST": "relay", "SMTP_FROM": "réseau@example.com"})


# --------------------------------------------------------------- B296 : valeurs d'un groupe éditées à la main

@pytest.mark.parametrize("value", [False, "false", "none", "NONE", "Off"])
def test_hand_written_no_email_values_mean_off(value):
    assert st_herald.recipients(flow(group="G"), {"G": st_herald.group_value(value)}, DEFAULT) == ()
    assert st_herald.group_setting_error(value) is None


def test_install_reads_a_toml_false_as_off_and_warns_about_an_invalid_value(caplog):
    try:
        with caplog.at_level(logging.WARNING):
            st_herald.install({}, [{"UID": "G", "ALERT_EMAIL": False}, {"UID": "H", "ALERT_EMAIL": "OFF;"}])
        assert st_herald.HERALD.groups.get("G") == "off"
        assert any("H" in r.getMessage() and "ALERT_EMAIL" in r.getMessage() for r in caplog.records)
    finally:
        st_herald.HERALD.configure(st_herald.Settings(), {})
        while st_herald.HERALD.notify in st_baseline.ALERT_LISTENERS:
            st_baseline.ALERT_LISTENERS.remove(st_herald.HERALD.notify)


# --------------------------------------------------------- B298 : « Ces adresses » sans adresse est refusé

def test_group_form_refuses_an_empty_address_list():
    page = (ROOT / "lib" / "webui" / "templates" / "mesh_group_config.html").read_text(encoding="utf-8")
    submit = page[page.index('form.addEventListener("submit"'):]
    submit = submit[:submit.index("st.api(")]
    assert "ALERT_EMAIL" in submit and "showFieldErrors" in submit and "return;" in submit


# ------------------------------------------------------------ audit 2 (2026-12-08) : B299 à B303 (corrections de B291 à B298)

def _snap(watch, connected, now):
    unjudged = []
    silent = watch.silent([FLOW], connected, now, unjudged)
    return {"silent_flows": silent, "unjudged_flows": unjudged}


def test_a_silent_flow_alert_survives_the_restart_of_one_probe(heard_events):
    """B299 : la sonde B redémarre (pas le serveur) ; au retour, le flux est dans son délai de grâce, pas « mesuré »."""
    w, book = FlowWatch(), AlertBook(open_after=1, close_after=1)
    w.record([{"measurement": "SYNTRAF", "tags": FLOW}], now=0)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 0}, 1), now=1, book=book)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 0}, 700), now=700, book=book)
    st_baseline.evaluate_health(_snap(w, {"A": 0}, 800), now=800, book=book)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 900}, 960), now=960, book=book)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 900}, 1560), now=1560, book=book)
    assert [e for e, k in heard_events if k == list(SILENT)] == ["open"]


def test_an_unjudged_check_keeps_its_alert_open_without_announcing_anything(heard_events):
    """B306 (audit 3, conception simplifiée) : plus de garde d'une heure. Une sonde absente deux heures avec une alerte
    d'horloge ouverte : ni fermeture ni réouverture annoncées ; elle ne se ferme qu'une fois l'horloge remesurée."""
    book = AlertBook(open_after=1, close_after=1)
    st_baseline.evaluate_health({"clients": [probe()]}, now=0, book=book)
    for i in range(1, 121):
        st_baseline.evaluate_health({"clients": [probe(status="DISCONNECTED", clock_offset_ms=None)]}, now=60 * i,
                                    book=book)
    st_baseline.evaluate_health({"clients": [probe()]}, now=7300, book=book)
    assert [e for e, k in heard_events if k == list(CLOCK)] == ["open"]
    st_baseline.evaluate_health({"clients": [probe(clock_offset_ms=3)]}, now=7360, book=book)
    assert [e for e, k in heard_events if k == list(CLOCK)] == ["open", "close"]


def test_a_long_absence_of_one_probe_does_not_close_and_reopen_a_silent_flow(heard_events):
    """B306 : 55 min d'absence de B puis délai de grâce : la garde d'une heure refermait puis rouvrait l'alerte."""
    w, book = FlowWatch(), AlertBook(open_after=1, close_after=1)
    w.record([{"measurement": "SYNTRAF", "tags": FLOW}], now=0)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 0}, 1), now=1, book=book)
    st_baseline.evaluate_health(_snap(w, {"A": 0, "B": 0}, 700), now=700, book=book)
    for now in range(760, 700 + 3300, 60):
        st_baseline.evaluate_health(_snap(w, {"A": 0}, now), now=now, book=book)
    back = 700 + 3300
    for now in range(back, back + 900, 60):
        st_baseline.evaluate_health(_snap(w, {"A": 0, "B": back}, now), now=now, book=book)
    assert [e for e, k in heard_events if k == list(SILENT)] == ["open"]


def test_the_streak_of_an_unjudged_check_does_not_survive():
    """B300 : open_after=3, deux jugements hors seuil, longue absence : un seul jugement n'ouvre pas l'alerte."""
    book = AlertBook(open_after=3, close_after=3)
    st_baseline.evaluate_health({"clients": [probe()]}, now=0, book=book)
    st_baseline.evaluate_health({"clients": [probe()]}, now=60, book=book)
    st_baseline.evaluate_health({"clients": [probe(status="DISCONNECTED", clock_offset_ms=None)]}, now=120, book=book)
    st_baseline.evaluate_health({"clients": [probe()]}, now=3 * 86400, book=book)
    assert CLOCK not in book.open_keys()


def test_closures_are_not_queued_when_they_are_not_sent():
    """B302 : ALERT_EMAIL_CLOSE=false, une rafale de fermetures n'occupe pas la file ni ne prolonge la vague."""
    h = make()
    h.configure(settings(1, ALERT_EMAIL_CLOSE=False), {})
    h.stop()
    for i in range(50):
        h.notify("close", alert(str(i), closed_at=1600.0))
    assert h.status()["queued"] == 0


def test_group_page_normalizes_the_value_it_reads():
    page = (ROOT / "lib" / "webui" / "templates" / "mesh_group_config.html").read_text(encoding="utf-8")
    fill = page[page.index("group.ALERT_EMAIL"):page.index('document.getElementById("mg_dscp")')]
    assert "false" in fill and "none" in fill


def test_the_description_summary_is_translated():
    import json
    fr = json.loads((ROOT / "lib" / "webui" / "static" / "i18n" / "fr.json").read_text(encoding="utf-8"))
    assert "description" in fr


def test_a_reachability_result_only_reaches_the_client_it_was_run_for():
    """B303 : fiche fermée et rouverte sur un autre client pendant la lecture du résultat."""
    page = (ROOT / "lib" / "webui" / "templates" / "client_config.html").read_text(encoding="utf-8")
    loop = page[page.index("const g = await st.api(\"GET\", `/api/v1/reachability/"):page.index("button.disabled = false;\n});")]
    assert loop.index("reachRow.UID !== uid") < loop.index("reachRow.REACHABILITY =")
