"""Quand une alerte ouverte va-t-elle se refermer ? (page Alertes, colonne « Closes »)

Chaque alerte ouverte porte « closing » : dehors (se referme close_after min après le retour à la normale), en train de
revenir (dans N min si ça tient), tenue par l'heure des pertes locales (vers une heure donnée s'il n'y a plus de
rejet), ou pas jugeable (sonde déconnectée : elle reste en l'état)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl  # noqa: E402
from lib import st_local_loss as ll  # noqa: E402

BAD = bl.Verdict(True, 2.0, "out", None, None, None)
GOOD = bl.Verdict(False, 0.1, "ok", None, None, None)
NEAR = bl.Verdict(False, 0.7, "near", None, None, None)  # sous le seuil, mais pas franchement revenue


def opened(book=None):
    book = book or bl.AlertBook()
    for minute in range(book.open_after):
        book.update(("G", "A", "B", "loss"), BAD, minute * 60.0, {"KIND": "flow"})
    return book


def closing(book):
    (alert,) = book.open()
    return alert["closing"]


def test_an_open_alert_closes_close_after_minutes_after_it_is_back():
    assert closing(opened()) == {"state": "out", "after_min": bl.CLOSE_AFTER}


def test_a_recovering_alert_says_in_how_many_minutes_it_closes():
    book = opened()
    book.update(("G", "A", "B", "loss"), GOOD, 300.0)
    assert closing(book) == {"state": "recovering", "in_min": bl.CLOSE_AFTER - 1}
    book.update(("G", "A", "B", "loss"), GOOD, 360.0)
    assert closing(book) == {"state": "recovering", "in_min": bl.CLOSE_AFTER - 2}


def test_under_the_threshold_but_not_clearly_back_is_still_out():
    book = opened()
    book.update(("G", "A", "B", "loss"), GOOD, 300.0)
    book.update(("G", "A", "B", "loss"), NEAR, 360.0)
    assert closing(book) == {"state": "out", "after_min": bl.CLOSE_AFTER}


def test_the_closing_delay_follows_the_setting():
    book = bl.AlertBook(open_after=1, close_after=7)
    book.update(("G", "A", "B", "loss"), BAD, 0.0)
    assert closing(book) == {"state": "out", "after_min": 7}


def test_a_closed_alert_keeps_no_closing_hint():
    book = opened()
    for minute in range(bl.CLOSE_AFTER):
        book.update(("G", "A", "B", "loss"), GOOD, 600.0 + minute * 60)
    assert not book.open()
    assert all("closing" not in a for a in book.recent())


def test_a_hint_only_touches_an_open_alert():
    book = opened()
    book.hint(("G", "A", "B", "loss"), {"state": "unjudged", "why": "disconnected"})
    book.hint(("G", "X", "Y", "loss"), {"state": "unjudged", "why": "disconnected"})
    assert closing(book) == {"state": "unjudged", "why": "disconnected"}
    assert len(book.open()) == 1


# ---------------------------------------------------------------------------- santé : sonde déconnectée, pertes tenues

def snap(alerts, status="CONNECTED", hold=None, span=600):
    host = {"local_loss": {"span_s": span}} if status == "CONNECTED" and span is not None else None
    return {"clients": [{"uid": "P", "declared": True, "status": status, "metrics_buffer": 0, "host": host,
                         "local_loss_alerts": alerts, "local_loss_hold": hold or {}}]}


def local(verdict):
    return dict(dict.fromkeys(ll.LOCAL_ALERTS), probe_local_loss=verdict)


ANOMALOUS = {"anomalous": True, "explanation": "Probe P itself dropped 40"}
KEY = ("SYNTRAF", "P", "", "probe_local_loss")


def open_local(book):
    for minute in range(book.open_after):
        bl.evaluate_health(snap(local(ANOMALOUS)), now=minute * 60.0, book=book)
    assert KEY in book.open_keys()


def hint_of(book, key=KEY):
    return next(a for a in book.open() if tuple(a["key"]) == key)["closing"]


def test_a_held_local_loss_alert_says_when_it_should_close():
    book = bl.AlertBook()
    open_local(book)
    bl.evaluate_health(snap(local(None), hold={"probe_local_loss": 5000.0}), now=600.0, book=book)
    assert hint_of(book) == {"state": "held", "at": 5000.0 + bl.CLOSE_AFTER * 60}


def test_a_held_alert_without_an_estimate_says_so():
    book = bl.AlertBook()
    open_local(book)
    bl.evaluate_health(snap(local(None)), now=600.0, book=book)
    assert hint_of(book) == {"state": "held", "at": None}


def test_a_disconnected_probe_keeps_its_alerts_as_they_are():
    book = bl.AlertBook()
    open_local(book)
    bl.evaluate_health(snap(local(None), status="DISCONNECTED"), now=600.0, book=book)
    assert hint_of(book) == {"state": "unjudged", "why": "disconnected"}


# ------------------------------------------------------------------- heure où l'heure des pertes locales sera vide

def sample(sock, lost, tx=0):
    return {"os": "linux", "ports": {"5201": sock}, "peer_lost": {"W1": lost}, "rcvbuf_max": 212992,
            "totals": {"udp_rcvbuf_errors": sock, "softnet_dropped": 0, "nic_rx_errors": 0, "nic_rx_dropped": 0,
                       "nic_tx_dropped": tx, "nic_tx_errors": 0, "udp_sndbuf_errors": 0, "app_lost": lost}}


class Probe:
    pass


def test_hold_until_is_one_hour_after_the_last_drop():
    p, now = Probe(), 10000.0
    sock = lost = 0
    for t in range(int(now) - 3000, int(now) + 1, 60):  # un rejet dans la socket d'iperf3 à now - 1200
        if t == now - 1200:
            sock, lost = sock + 3, lost + 3
        ll.record(p, sample(sock, lost), now=t)
    until = ll.hold_until(p, now, {"5201": "W1"})
    expected = now - 1200 + ll.HOLD_WINDOW_S
    assert expected <= until["probe_local_loss"] <= expected + 120
    assert until["probe_send_drops"] is None  # rien jeté à l'envoi : rien ne la tient


def test_hold_until_without_history_is_empty():
    assert ll.hold_until(Probe(), 100.0, {}) == dict.fromkeys(ll.LOCAL_ALERTS)


def test_without_fresh_statistics_a_local_loss_alert_waits():
    # sonde connectée sans statistiques récentes (ancienne version, stats de plus de 60 s) : rien ne la tient,
    # elle attend d'être jugée (audit : la page disait « 1 h après le dernier rejet »)
    book = bl.AlertBook()
    open_local(book)
    bl.evaluate_health(snap(local(None), span=None), now=600.0, book=book)
    assert hint_of(book) == {"state": "unjudged", "why": "waiting"}
    bl.evaluate_health(snap(local(None), span=30), now=660.0, book=book)
    assert hint_of(book) == {"state": "unjudged", "why": "waiting"}


# ---------------------------------------------------------------------------------- constats de l'audit (b568859)

def test_a_target_alert_counts_in_results_not_minutes():
    book = bl.AlertBook(per_result=True)
    for i in range(book.open_after):
        book.update(("T", "P", "RTT_MS"), BAD, i * 300.0, {"KIND": "target"})
    assert closing(book) == {"state": "out", "after_min": bl.CLOSE_AFTER, "unit": "result"}
    book.update(("T", "P", "RTT_MS"), GOOD, 900.0)
    assert closing(book) == {"state": "recovering", "in_min": bl.CLOSE_AFTER - 1, "unit": "result"}
    assert bl.TARGET_BOOK.per_result and not bl.BOOK.per_result and not bl.HEALTH_BOOK.per_result


class History:
    def __init__(self, alerts):
        self.alerts = alerts

    def load_open(self, name):
        return [dict(a) for a in self.alerts]

    def query(self, **k):
        return []

    def save_open(self, name, alerts):
        pass

    def append(self, alert):
        pass


def test_a_restored_alert_starts_its_return_from_zero():
    restored = {"key": ["G", "A", "B", "loss"], "opened_at": 1.0, "last_at": 2.0, "closed_at": None,
                "explanation": "x", "score": 2.0, "closing": {"state": "recovering", "in_min": 1}}
    book = bl.AlertBook()
    book.persist(History([restored]), "flows")
    assert closing(book) == {"state": "out", "after_min": bl.CLOSE_AFTER}


def test_an_alert_not_judged_this_round_says_so():
    # maintenance, flux en apprentissage : l'alerte garde son état ; la page ne fige plus « dans 1 min »
    book = opened()
    book.update(("G", "A", "B", "loss"), GOOD, 300.0)
    book.unjudged(300.0)
    assert closing(book)["state"] == "recovering"
    book.unjudged(360.0)
    assert closing(book) == {"state": "unjudged", "why": "not_checked"}


class Covering:
    windows = []

    def covers_node(self, uid):
        return True

    def covers_flow(self, *a):
        return False


def test_a_health_alert_in_maintenance_is_not_checked():
    book = bl.AlertBook()
    for minute in range(book.open_after):
        bl.evaluate_health(snap(local(None), status="DISCONNECTED"), now=minute * 60.0, book=book)
    key = ("SYNTRAF", "P", "", "probe_disconnected")
    assert hint_of(book, key)["state"] == "out"
    bl.evaluate_health(snap(local(None), status="DISCONNECTED"), now=600.0, book=book, maintenance=Covering())
    assert hint_of(book, key) == {"state": "unjudged", "why": "not_checked"}


def test_the_flow_evaluation_marks_what_it_did_not_judge():
    import inspect
    src = inspect.getsource(bl.evaluate)
    assert src.index("book.forget(alive)") < src.index("book.unjudged(now)")


def test_the_page_says_when_each_kind_closes():
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/alerts.html").read_text(encoding="utf-8")
    assert 'row.METRIC === "flow_no_data"' in page and "as soon as a measurement arrives" in page
    assert 'c.unit === "result"' in page and "good results in a row" in page
    assert '"not_checked"' in page or "not checked now" in page


def test_hold_until_needs_few_passes_over_the_history(monkeypatch):
    p, now = Probe(), 10000.0
    sock = lost = 0
    for t in range(int(now) - 3600, int(now) + 1, 3):
        if t == now - 3000:
            sock, lost = sock + 3, lost + 3
        ll.record(p, sample(sock, lost), now=t)
    calls = []
    real = ll.recent
    monkeypatch.setattr(ll, "recent", lambda *a, **k: calls.append(1) or real(*a, **k))
    until = ll.hold_until(p, now, {"5201": "W1"})
    expected = now - 3000 + ll.HOLD_WINDOW_S
    assert expected <= until["probe_local_loss"] <= expected + 120
    assert len(calls) <= 20


def test_the_hold_is_computed_only_for_open_alerts_and_kept_a_minute(monkeypatch):
    import pytest
    try:
        from lib.webui import st_status
    except ImportError:
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    calls = []
    monkeypatch.setattr(ll, "hold_until", lambda *a, **k: calls.append(1) or {"probe_local_loss": 5000.0})
    monkeypatch.setattr(st_status, "_HOLD_CACHE", {})
    book = bl.AlertBook()
    monkeypatch.setattr(bl, "HEALTH_BOOK", book)
    held, host, index = local(None), {"local_loss": {"span_s": 600}}, {}
    assert st_status._local_loss_hold("P", Probe(), held, {}, index, host) == {}  # aucune alerte ouverte
    assert not calls
    open_local(book)
    assert st_status._local_loss_hold("P", Probe(), held, {}, index, host) == {"probe_local_loss": 5000.0}
    assert st_status._local_loss_hold("P", Probe(), held, {}, index, host) == {"probe_local_loss": 5000.0}
    assert len(calls) == 1
    assert st_status._local_loss_hold("P", Probe(), held, {}, index, None) == {}  # pas de statistiques fraîches


def test_hold_until_also_follows_the_ten_minute_window():
    # audit de 40a8c41 : 50 rejets il y a 2 min sur un écouteur à maintien NAT — l'heure les tolère (≈ 245), les
    # 10 min non (≈ 45) : l'alerte est tenue par les 10 min et se referme dans ≈ 8 min, pas « 1 h après »
    p, now = Probe(), 10000.0
    sock = lost = 0
    for t in range(int(now) - 3600, int(now) + 1, 60):
        if t == now - 120:
            sock, lost = sock + 50, lost + 50
        ll.record(p, sample(sock, lost), now=t)
    until = ll.hold_until(p, now, {"5201": "W1"}, bidir={"5201"})
    assert now + 400 <= until["probe_local_loss"] <= now + 600


def test_the_open_alerts_have_no_two_columns_named_the_same_in_french():
    # vu au lab : « Since » et « For » donnaient deux colonnes « Depuis » ; « For » (Maintenance : pour qui) était faux
    import json
    root = Path(__file__).resolve().parents[2]
    fr = json.loads((root / "lib/webui/static/i18n/fr.json").read_text(encoding="utf-8"))
    page = (root / "lib/webui/templates/alerts.html").read_text(encoding="utf-8")
    assert 'closed ? "Duration" : "Open for"' in page
    assert fr["Open for"] != fr["Since"] and fr["For"] == "Pour"
