"""Baseline par flux et par métrique, alertes hors baseline (lib/st_baseline.py) : statistiques robustes, saisonnalité,
marges minimales, sens du « pire », apprentissage, hystérésis."""
import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl  # noqa: E402

DAY = 86400
NOW = datetime(2026, 11, 23, 10, 30).timestamp()  # lundi 10 h 30, heure du serveur


def flat(value, days=7, step=300, end=NOW):
    return [(end - days * DAY + i * step, value) for i in range(int(days * DAY / step))]


def test_robust_statistics_ignore_outliers():
    median, spread = bl.robust([1, 1, 1, 1, 1, 1, 1, 1, 1, 100])
    assert median == 1 and spread == 0
    median, spread = bl.robust([10, 11, 9, 10, 12, 8, 10])
    assert median == 10 and spread == pytest.approx(1.4826, rel=1e-3)


def test_no_baseline_before_a_day_of_history():
    d = bl.RobustDetector()
    assert d.baseline(flat(1.0, days=0.5), NOW) is None
    assert d.baseline(flat(1.0, days=2), NOW).median == 1.0


def test_the_baseline_follows_the_hour_of_the_day_once_there_are_three_days():
    # 20 ms la journée (8 h-18 h), 5 ms la nuit : à 10 h 30, la norme est celle de la journée
    pts = [(t, 20.0 if 8 <= datetime.fromtimestamp(t).hour < 18 else 5.0) for t, _ in flat(0, days=7)]
    b = bl.RobustDetector().baseline(pts, NOW)
    assert b.seasonal and b.median == 20.0
    assert not bl.RobustDetector().baseline(pts[-2 * 288:], NOW).seasonal  # 2 jours : pas encore par heure


def test_a_value_is_out_of_baseline_only_in_the_bad_direction_and_beyond_the_minimum_margin():
    d = bl.RobustDetector()
    loss = bl.METRICS["loss"]
    base = d.baseline(flat(0.0), NOW)
    assert not bl.judge(loss, base, 0.5).anomalous  # sous la marge de 1 point : pas une alerte
    v = bl.judge(loss, base, 3.0)
    assert v.anomalous and "3" in v.explanation and "0" in v.explanation
    mos = bl.METRICS["mos"]
    base = d.baseline(flat(4.4), NOW)
    assert not bl.judge(mos, base, 4.5).anomalous  # meilleur que d'habitude : jamais une alerte
    assert bl.judge(mos, base, 3.6).anomalous
    rtt = bl.METRICS["rtt"]
    base = d.baseline(flat(67.0), NOW)  # satellite : 67 ms est sa norme
    assert not bl.judge(rtt, base, 70.0).anomalous and bl.judge(rtt, base, 120.0).anomalous


def test_sensitivity_widens_the_band_for_noisy_flows():
    noisy = [(t, 5.0 + (i % 5)) for i, (t, _) in enumerate(flat(0))]  # 5 à 9 ms
    b = bl.RobustDetector().baseline(noisy, NOW)
    jitter = bl.METRICS["jitter"]
    assert not bl.judge(jitter, b, 12.0, k=4).anomalous
    assert bl.judge(jitter, b, 20.0, k=4).anomalous


def test_an_alert_opens_after_a_few_minutes_and_closes_once_clearly_back():
    book = bl.AlertBook(open_after=3, close_after=3)
    key = ("G", "A", "B", "loss")
    bad, good, edge = bl.Verdict(True, 3.0, "pertes"), bl.Verdict(False, 0.1, "ok"), bl.Verdict(False, 0.8, "presque")
    assert book.update(key, bad, 0) == [] and book.update(key, bad, 60) == []
    assert book.update(key, bad, 120) == ["open"] and len(book.open()) == 1
    for t in (180, 240, 300, 360):  # revenu sous le seuil, mais pas franchement : reste ouverte
        assert book.update(key, edge, t) == []
    assert book.update(key, good, 420) == [] and book.update(key, good, 480) == []
    assert book.update(key, good, 540) == ["close"] and book.open() == []
    assert book.recent()[0]["closed_at"] == 540 and book.recent()[0]["opened_at"] == 120


def test_a_brief_spike_never_alerts():
    book = bl.AlertBook(open_after=3, close_after=3)
    key = ("G", "A", "B", "loss")
    for t, v in enumerate([True, True, False, True, False]):
        assert book.update(key, bl.Verdict(v, 3.0 if v else 0.1, ""), t * 60) == []


def test_history_restarts_after_a_change_of_the_group_parameters():
    pts = flat(10.0, days=7)
    since = NOW - 0.5 * DAY
    assert bl.RobustDetector().baseline(bl.since(pts, since), NOW) is None  # réapprend


def test_detectors_are_interchangeable():
    assert "robust" in bl.DETECTORS and isinstance(bl.detector("robust"), bl.RobustDetector)
    with pytest.raises(KeyError):
        bl.detector("crystal-ball")


class FakeVm:
    """Historique de 7 jours sans pertes pour A → B (groupe G), 12 h seulement pour C → D (groupe NEW, changé)."""

    def __init__(self, now_loss):
        self.now_loss = now_loss

    def query_range(self, q, start, end, step):
        if "SYNTRAF_RX_PCT_LOSS" not in q:
            return []
        return [{"metric": {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B"},
                 "values": [[t, "0"] for t in range(int(start), int(end), step)]},
                {"metric": {"MESH_GROUP": "NEW", "CLIENT": "C", "SERVER": "D"},
                 "values": [[t, "0"] for t in range(int(start), int(end), step)]}]

    def query(self, q):
        if "tlast_change_over_time" in q:
            return [{"metric": {"MESH_GROUP": "NEW"}, "value": [0, str(NOW - 12 * 3600)]}]
        if "SYNTRAF_RX_PCT_LOSS" in q:
            return [{"metric": {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B"}, "value": [0, str(self.now_loss)]},
                    {"metric": {"MESH_GROUP": "NEW", "CLIENT": "C", "SERVER": "D"}, "value": [0, "50"]}]
        return []


def test_evaluation_opens_an_alert_only_for_a_flow_with_a_baseline():
    book, written = bl.AlertBook(), []
    vm = FakeVm(now_loss=4.0)
    for i in range(3):
        status = bl.evaluate(vm, now=NOW + 60 * i, book=book, specs=[bl.METRICS["loss"]], write=written.extend)
    assert status["watched"] == 1 and status["learning"] == 1  # C → D : groupe changé il y a 12 h, réapprend
    alerts = book.open()
    assert len(alerts) == 1 and alerts[0]["CLIENT"] == "A" and alerts[0]["METRIC"] == "loss"
    assert "4" in alerts[0]["explanation"]
    assert written and written[0]["measurement"] == "SYNTRAF_BASELINE" and written[0]["fields"]["CURRENT"] == 4.0


def test_a_flow_that_disappears_closes_its_alert():
    book = bl.AlertBook(open_after=1)
    bl.evaluate(FakeVm(now_loss=4.0), now=NOW, book=book, specs=[bl.METRICS["loss"]])
    assert book.open()
    book.forget(set())
    assert not book.open() and book.recent()[0]["closed_at"] is not None


def test_adding_a_member_to_a_group_does_not_restart_the_learning():
    """Le nombre de membres et de flux sont des étiquettes des points du groupe : un nouveau membre crée de nouvelles
    séries. Seule une valeur qui change (débit, taille, DSCP, intervalle) relance l'apprentissage."""
    seen = []

    class Vm:
        def query(self, q):
            seen.append(q)
            return []
    bl.group_resets(Vm(), NOW)
    assert "max by (MESH_GROUP, __name__)" in seen[0] and ":" in seen[0].split("[")[-1]  # sous-requête regroupée


# ------------------------------------------------------------------------------------- réglages (fine tuning)

CONFIG = {"GLOBAL": {"BASELINE_SENSITIVITY": "3", "BASELINE_MARGIN_LOSS": "2", "BASELINE_MARGIN_RTT": "20",
                     "BASELINE_OPEN_AFTER": "5", "BASELINE_CLOSE_AFTER": "10"},
          "MESH_GROUP": [{"UID": "VOICE", "IPERF3_PROFILE": "G711"}, {"UID": "OPS"}],
          "IPERF3_PROFILE": [{"UID": "G711", "BASELINE_SENSITIVITY": "2"}]}


def test_settings_come_from_the_global_section_and_a_profile_can_be_stricter_for_its_groups():
    s = bl.Settings.from_config(CONFIG)
    assert s.k_for("VOICE") == 2.0 and s.k_for("OPS") == 3.0 and s.k_for("UNKNOWN") == 3.0
    assert s.margin("loss") == 2.0 and s.margin("rtt") == 20.0 and s.margin("jitter") == bl.METRICS["jitter"].abs_margin
    assert (s.open_after, s.close_after) == (5, 10)
    d = bl.Settings.from_config({})
    assert d.k_for("X") == bl.DEFAULT_K and (d.open_after, d.close_after) == (bl.OPEN_AFTER, bl.CLOSE_AFTER)
    assert bl.Settings.from_config({"GLOBAL": {"BASELINE_SENSITIVITY": "abc"}}).k_for("X") == bl.DEFAULT_K


def test_the_minimum_margin_of_a_metric_can_be_raised():
    base = bl.RobustDetector().baseline(flat(0.0), NOW)
    loss = bl.METRICS["loss"]
    assert bl.judge(loss, base, 1.5).anomalous
    assert not bl.judge(loss, base, 1.5, margin=2.0).anomalous  # « pas d'alerte de pertes sous 2 % »


def test_evaluation_applies_the_delays_and_the_sensitivity_of_each_group():
    book = bl.AlertBook()
    settings = bl.Settings.from_config({"GLOBAL": {"BASELINE_OPEN_AFTER": "1"}})
    bl.evaluate(FakeVm(now_loss=4.0), now=NOW, book=book, specs=[bl.METRICS["loss"]], settings=settings)
    assert len(book.open()) == 1  # ouverte dès la première minute
    lenient = bl.Settings.from_config({"GLOBAL": {"BASELINE_OPEN_AFTER": "1", "BASELINE_MARGIN_LOSS": "10"}})
    book2 = bl.AlertBook()
    bl.evaluate(FakeVm(now_loss=4.0), now=NOW, book=book2, specs=[bl.METRICS["loss"]], settings=lenient)
    assert book2.open() == []


def test_alert_state_and_events_are_written_for_grafana():
    book, written = bl.AlertBook(open_after=1), []
    bl.evaluate(FakeVm(now_loss=4.0), now=NOW, book=book, specs=[bl.METRICS["loss"]], write=written.extend)
    state = [p for p in written if p["measurement"] == "SYNTRAF_BASELINE"]
    assert state[0]["fields"]["ALERT"] == 1  # SYNTRAF_BASELINE_ALERT, à chaque évaluation
    events = [p for p in written if p["measurement"] == "SYNTRAF_ALERT"]
    assert len(events) == 1 and events[0]["fields"] == {"EVENT": 1}
    tags = events[0]["tags"]
    assert tags["ACTION"] == "OPENED" and tags["METRIC"] == "loss" and tags["FLOW"] == "A → B" and tags["SUMMARY"]


# ------------------------------------------------------------------------- santé de SYNTRAF lui-même

SNAP = {"clients": [{"uid": "A", "status": "CONNECTED", "metrics_buffer": 12, "declared": True},
                    {"uid": "B", "status": "DISCONNECTED", "status_since": "2026-11-23T10:00:00", "declared": True,
                     "metrics_buffer": None},
                    {"uid": "C", "status": "CONNECTED", "metrics_buffer": 5000, "declared": True},
                    {"uid": "OLD", "status": "DISCONNECTED", "declared": False, "metrics_buffer": None}],
        "databases": [{"uid": "VM", "status": "ONLINE", "backlog": 50000}, {"uid": "VM2", "status": "OFFLINE",
                                                                             "backlog": 0}],
        "threads": [{"name": "SERVER", "type": "SERVER", "alive": False}, {"name": "WEBUI", "type": "WEBUI",
                                                                           "alive": True}],
        "queue_length": 20000}


def test_health_checks_find_what_is_wrong_with_syntraf_itself():
    found = {(c["metric"], c["subject"]) for c in bl.health_checks(SNAP) if c["anomalous"]}
    assert found == {("probe_disconnected", "B"), ("probe_backlog", "C"), ("database_down", "VM2"),
                     ("database_backlog", "VM"), ("thread_dead", "SERVER"), ("server_queue", "server")}
    ok = {(c["metric"], c["subject"]) for c in bl.health_checks(SNAP) if not c["anomalous"]}
    assert ("probe_disconnected", "A") in ok and not any(s == "OLD" for _, s in found | ok)  # non déclaré : ignoré


def test_health_alerts_open_after_the_delay_and_live_in_their_own_book():
    book = bl.AlertBook(open_after=2)
    written = []
    for i in range(2):
        bl.evaluate_health(SNAP, now=NOW + 60 * i, book=book, write=written.extend)
    opened = {(a["METRIC"], a["SUBJECT"]) for a in book.open()}
    assert ("probe_disconnected", "B") in opened and len(opened) == 6
    assert any(p["measurement"] == "SYNTRAF_ALERT" and p["tags"]["METRIC"] == "probe_disconnected" for p in written)
    summary = bl.summary(bl.AlertBook(), health_book=book)
    assert len(summary["open"]) == 6 and all(a["KIND"] == "health" for a in summary["open"])


# ---------------------------------------------------------------------------------- fenêtres de maintenance

def test_no_alert_opens_for_a_flow_in_maintenance():
    from lib import st_maintenance as mt
    windows = [{"UID": "WORK_ON_A", "TARGET_TYPE": "node", "TARGET": "A", "MODE": "once",
                "START": "2026-11-23T10:00", "END": "2026-11-23T12:00"}]
    book = bl.AlertBook(open_after=1)
    status = bl.evaluate(FakeVm(now_loss=4.0), now=NOW, book=book, specs=[bl.METRICS["loss"]],
                         maintenance=mt.Maintenance(windows, NOW))
    assert book.open() == [] and status["in_maintenance"] == 1


def test_a_probe_in_maintenance_raises_no_health_alert_and_the_window_is_published():
    from lib import st_maintenance as mt
    windows = [{"UID": "B_REBOOT", "TARGET_TYPE": "node", "TARGET": "B", "MODE": "once",
                "START": "2026-11-23T10:00", "END": "2026-11-23T12:00"}]
    book, written = bl.AlertBook(open_after=1), []
    bl.evaluate_health(SNAP, now=NOW, book=book, write=written.extend, maintenance=mt.Maintenance(windows, NOW))
    assert ("probe_disconnected", "B") not in {(a["METRIC"], a["SUBJECT"]) for a in book.open()}
    active = [p for p in written if p["measurement"] == "SYNTRAF_MAINTENANCE"]
    assert active and active[0]["tags"]["UID"] == "B_REBOOT" and active[0]["fields"] == {"ACTIVE": 1}


def test_listeners_hear_each_opened_alert_once_and_a_failing_listener_changes_nothing():
    book, heard = bl.AlertBook(), []
    vm = FakeVm(now_loss=4.0)

    def boom(info, now):
        raise RuntimeError("listener down")
    bl.OPEN_LISTENERS[:] = [boom, lambda info, now: heard.append((info["CLIENT"], info["SERVER"], info["METRIC"], now))]
    try:
        for i in range(5):
            bl.evaluate(vm, now=NOW + 60 * i, book=book, specs=[bl.METRICS["loss"]])
    finally:
        bl.OPEN_LISTENERS.clear()
    assert heard == [("A", "B", "loss", NOW + 120)] and len(book.open()) == 1


# ------------------------------------------------------------------------------------------ MTU du chemin

class PmtuVm:
    """MTU de A → B (groupe G) : 1500 pendant 7 jours ; la valeur des 30 dernières minutes est `now_bytes` ;
    paquets du groupe : `packet_size` octets de charge UDP."""

    def __init__(self, now_bytes, packet_size=218, capped=False):
        self.now_bytes, self.packet_size, self.capped = now_bytes, packet_size, capped
        self.queries = []

    def query_range(self, q, start, end, step):
        self.queries.append(q)
        if "SYNTRAF_PMTU_BYTES" not in q or self.capped:
            return []
        return [{"metric": {"MESH_GROUP": "G", "SRC": "A", "DST": "B"},
                 "values": [[t, "1500"] for t in range(int(start), int(end), step)]}]

    def query(self, q):
        self.queries.append(q)
        if "SYNTRAF_GROUP_PACKET_SIZE" in q:
            return [{"metric": {"MESH_GROUP": "G"}, "value": [0, str(self.packet_size)]}]
        if "SYNTRAF_PMTU_BYTES" not in q or self.now_bytes is None or (self.capped and "SYNTRAF_PMTU_CAPPED" in q):
            return []
        return [{"metric": {"MESH_GROUP": "G", "SRC": "A", "DST": "B"}, "value": [0, str(self.now_bytes)]}]


def run(vm, book, n=3, **kw):
    for i in range(n):
        bl.evaluate(vm, now=NOW + 60 * i, book=book, specs=[bl.METRICS["mtu"]], **kw)


def test_the_guard_keeps_pmtu_points_of_the_probe_itself():
    from lib import st_channel_guard as guard
    mine = {"measurement": "SYNTRAF_PMTU", "tags": {"SERVER": "A", "CLIENT": "B", "SRC": "A", "DST": "B"},
            "fields": {"BYTES": 1500}}
    other = dict(mine, tags=dict(mine["tags"], SERVER="B"))
    assert guard.authorized_points([mine, other], "A") == ([mine], 1)


def test_a_drop_of_the_path_mtu_opens_an_alert_on_the_right_flow():
    book = bl.AlertBook()
    run(PmtuVm(1420), book)
    alerts = book.open()
    assert len(alerts) == 1 and alerts[0]["METRIC"] == "mtu"
    assert (alerts[0]["CLIENT"], alerts[0]["SERVER"]) == ("A", "B")  # émetteur → récepteur
    assert "1420" in alerts[0]["explanation"] and "1500" in alerts[0]["explanation"]


def test_the_same_mtu_or_a_tiny_change_never_alerts():
    for value in (1500, 1496):
        book = bl.AlertBook()
        run(PmtuVm(value), book)
        assert book.open() == []


def test_a_capped_value_never_alerts():
    book = bl.AlertBook()
    run(PmtuVm(1000, capped=True), book)
    assert book.open() == []


def test_the_path_mtu_is_judged_on_the_last_value_kept_by_the_map():
    """Un balayage faussé par les pertes n'est pas publié (B423) : l'alerte juge la dernière valeur gardée, comme la
    carte (6 h), au lieu de se fermer après 30 min sans mesure puis de se rouvrir (décision du 2026-12-16)."""
    from lib import st_pmtu
    vm = PmtuVm(1420)
    run(vm, bl.AlertBook(), n=1)
    assert st_pmtu.KEEP_WINDOW == "6h"
    assert any("last_over_time(SYNTRAF_PMTU_BYTES" in q and f"[{st_pmtu.KEEP_WINDOW}]" in q for q in vm.queries)
    assert not any("[30m]" in q for q in vm.queries if "PMTU" in q)


def test_fragmentation_opens_while_the_mtu_is_below_the_packets():
    book = bl.AlertBook()
    run(PmtuVm(1400, packet_size=1400), book)
    frag = [a for a in book.open() if a["METRIC"] == "mtu_fragmentation"]
    assert len(frag) == 1 and (frag[0]["CLIENT"], frag[0]["SERVER"]) == ("A", "B")
    assert "fragmented" in frag[0]["explanation"] and "1400" in frag[0]["explanation"]
    vm = PmtuVm(1500, packet_size=1400)
    for i in range(3, 6):
        bl.evaluate(vm, now=NOW + 60 * i, book=book, specs=[bl.METRICS["mtu"]])
    assert not [a for a in book.open() if a["METRIC"] == "mtu_fragmentation"]


def test_no_fragmentation_alert_when_the_packets_exceed_1500():
    book = bl.AlertBook()
    run(PmtuVm(1500, packet_size=1480), book)
    assert not [a for a in book.open() if a["METRIC"] == "mtu_fragmentation"]


def test_a_maintenance_window_pauses_the_mtu_alerts_of_its_flow():
    from lib import st_maintenance as mt
    windows = [{"UID": "WORK_ON_B", "TARGET_TYPE": "node", "TARGET": "B", "MODE": "once",
                "START": "2026-11-23T10:00", "END": "2026-11-23T12:00"}]
    book = bl.AlertBook(open_after=1)
    status = bl.evaluate(PmtuVm(1400, packet_size=1400), now=NOW, book=book, specs=[bl.METRICS["mtu"]],
                         maintenance=mt.Maintenance(windows, NOW))
    assert book.open() == [] and status["in_maintenance"] >= 1


def test_the_mtu_alert_texts_are_translated():
    import json
    fr = json.loads((Path(__file__).resolve().parents[2] / "lib/webui/static/i18n/fr.json").read_text(encoding="utf-8"))
    assert "Path MTU" in fr


class ResizedGroupVm(PmtuVm):
    """Trouvé au lab : la taille de paquet est aussi une étiquette de SYNTRAF_GROUP_PACKET_SIZE ; après un changement
    (1400 → 218), l'ancienne série reste visible une heure à côté de la nouvelle."""

    def query(self, q):
        self.queries.append(q)
        if "SYNTRAF_GROUP_PACKET_SIZE" in q:
            old = {"MESH_GROUP": "G", "PACKET_SIZE": "1400 B"}
            new = {"MESH_GROUP": "G", "PACKET_SIZE": "218 B"}
            if q.startswith("max by (MESH_GROUP)"):  # agrégée comme VictoriaMetrics : la plus grande des deux
                return [{"metric": {"MESH_GROUP": "G"}, "value": [0, "1400"]}]
            if "tlast_over_time" in q:
                return [{"metric": old, "value": [0, str(NOW - 1200)]}, {"metric": new, "value": [0, str(NOW - 20)]}]
            named = {"__name__": "SYNTRAF_GROUP_PACKET_SIZE"}  # last_over_time garde le nom (VictoriaMetrics)
            return [{"metric": dict(old, **named), "value": [0, "1400"]}, {"metric": dict(new, **named), "value": [0, "218"]}]
        return super().query(q)


def test_the_fragmentation_rule_uses_the_packet_size_in_force_not_an_older_one():
    assert bl.group_packet_sizes(ResizedGroupVm(1400)) == {"G": 218.0}
    book = bl.AlertBook()
    run(ResizedGroupVm(1400), book)
    assert not [a for a in book.open() if a["METRIC"] == "mtu_fragmentation"]


class CappedHistoryVm(PmtuVm):
    """Retour d'une paire NAT : 1500 plafonné (borne basse) pendant des jours, puis 1300 mesuré franchement."""

    def query_range(self, q, start, end, step):
        self.queries.append(q)
        if "CAPPED" in q:  # un historique qui exclut les bornes basses est vide
            return []
        return super().query_range(q, start, end, step)


def test_a_drop_of_a_reverse_direction_that_was_capped_opens_the_alert():
    book = bl.AlertBook()
    run(CappedHistoryVm(1300), book)
    alerts = [a for a in book.open() if a["METRIC"] == "mtu"]
    assert len(alerts) == 1 and "1300" in alerts[0]["explanation"] and "1500" in alerts[0]["explanation"]


def test_the_judged_value_still_excludes_the_lower_bounds():
    vm = CappedHistoryVm(1000, capped=True)
    run(vm, bl.AlertBook())
    assert any("SYNTRAF_PMTU_CAPPED" in q for q in vm.queries if "[6h]" in q)  # la valeur actuelle les écarte
    assert not any("CAPPED" in q for q in vm.queries if "max_over_time" in q)  # l'historique les garde


def test_the_ppoe_drop_alerts_and_a_few_bytes_do_not():
    for value, alerts in ((1492, 1), (1497, 0), (1496, 0)):
        book = bl.AlertBook()
        run(PmtuVm(value), book)
        assert len([a for a in book.open() if a["METRIC"] == "mtu"]) == alerts, value


# --------------------------------------------------- latence aller simple : alertes par sens (tâche 4)

def test_each_one_way_direction_has_its_baseline_alert():
    fwd, rev = bl.METRICS["owd_fwd"], bl.METRICS["owd_rev"]
    assert (fwd.metric, rev.metric) == ("SYNTRAF_LATENCY_OWD_FWD_MS", "SYNTRAF_LATENCY_OWD_REV_MS")
    for spec in (fwd, rev):
        assert (spec.worse, spec.abs_margin, spec.rel_margin, spec.keys, spec.window) == \
            ("up", 10.0, 0.25, "MESH_GROUP,CLIENT,SERVER", "5m")
    # l'aller va de la sonde qui mesure (SERVER) vers son pair (CLIENT) ; le retour, l'inverse
    assert bl.FLOW_LABELS["owd_fwd"] == ("SERVER", "CLIENT")
    assert bl.FLOW_LABELS.get("owd_rev", ("CLIENT", "SERVER")) == ("CLIENT", "SERVER")


def test_the_one_way_alerts_follow_the_round_trip_margin_setting():
    s = bl.Settings.from_config({"GLOBAL": {"BASELINE_MARGIN_RTT": "25"}})
    assert s.margin("owd_fwd") == 25 and s.margin("owd_rev") == 25
    assert bl.Settings.from_config({}).margin("owd_fwd") == 10.0


# --------------------------------------------------- relecture opus : alertes d'un sens gardées par la marge

class _CaptureVm:
    def __init__(self):
        self.queries = []

    def query(self, q, **kw):
        self.queries.append(q)
        return []

    def query_range(self, q, *a, **kw):
        self.queries.append(q)
        return []


def test_one_way_alerts_ignore_the_points_whose_margin_exceeds_the_alert_margin():
    vm = _CaptureVm()
    for name in ("owd_fwd", "owd_rev"):
        bl.history(vm, bl.METRICS[name], 1_800_000_000)
        bl.current(vm, bl.METRICS[name])
    assert len(vm.queries) == 4
    for q in vm.queries:
        assert "and SYNTRAF_LATENCY_OWD_ERR_MS <= 10" in q, q
    vm = _CaptureVm()
    bl.history(vm, bl.METRICS["rtt"], 1_800_000_000)
    bl.current(vm, bl.METRICS["rtt"])
    assert not any("OWD_ERR" in q for q in vm.queries)   # le RTT ne change pas


def test_a_path_mtu_alert_closes_when_its_pair_is_removed_or_a_probe_is_gone_not_six_hours_later():
    """W4 : la valeur gardée 6 h ne sert que tant que la paire existe et que ses sondes sont là ; sinon l'alerte se
    ferme comme celles des autres métriques (qui n'ont plus de mesure au bout de 5 min)."""
    book = bl.AlertBook()
    vm = PmtuVm(1420)
    run(vm, book, mtu_live=lambda group, src, dst: True)
    assert len(book.open()) == 1
    run(vm, book, n=1, mtu_live=lambda group, src, dst: (group, src, dst) != ("G", "A", "B"))
    assert book.open() == []
    # la valeur gardée sert toujours quand la paire existe (épisode de pertes) : l'alerte reste ouverte
    book = bl.AlertBook()
    run(vm, book, n=5, mtu_live=lambda group, src, dst: True)
    assert len(book.open()) == 1


def test_the_fragmentation_alert_follows_the_same_pairs():
    book = bl.AlertBook()
    run(PmtuVm(1000, packet_size=1400), book, mtu_live=lambda group, src, dst: False)
    assert book.open() == []


def test_the_pairs_and_probes_that_keep_a_path_mtu_alive():
    import datetime

    class Probe:
        def __init__(self, status, since):
            self.status, self.status_since = status, since
    conn = lambda c, s: {"UID_CLIENT": c, "UID_SERVER": s, "MESH_GROUP": "G", "DESTINATION_ADDRESS": "10.0.0.9"}  # noqa: E731
    generated = {"A": {"CONNECTORS": {"1": conn("A", "B")}}, "B": {"CONNECTORS": {"1": conn("B", "A"), "2": conn("B", "C")}},
                 "C": {"CONNECTORS": {"1": conn("C", "B")}}}
    at = lambda s: datetime.datetime.fromtimestamp(NOW - s)  # noqa: E731
    clients = {"A": Probe("CONNECTED", at(9999)), "B": Probe("CONNECTED", at(9999)),
               "C": Probe("DISCONNECTED", at(60)), "D": Probe("DISCONNECTED", at(3600))}
    live = bl.mtu_live_filter({}, generated, clients, NOW)
    assert live("G", "A", "B") and live("G", "B", "A")
    assert live("G", "B", "C")                                  # sonde déconnectée depuis 1 min : encore la marge des autres métriques
    clients["C"] = Probe("DISCONNECTED", at(3600))
    live = bl.mtu_live_filter({}, generated, clients, NOW)
    assert not live("G", "B", "C") and not live("G", "C", "B")  # déconnectée depuis plus de 5 min
    assert not live("G", "A", "D") and not live("H", "A", "B")  # paire non déclarée, autre groupe


def test_the_mtu_alert_is_alive_per_measured_direction():
    """Audit 5 : le MTU se mesure par sens (connecteur d'echo actif ; le retour, seulement par une paire NAT BIDIR). Un sens
    qui n'est plus mesuré (echo coupé, retour d'un connecteur NAT non BIDIR) ferme son alerte, même si l'autre sens l'est."""
    from lib import st_disabled_flows  # noqa: F401
    config, generated = _echo_cfg()
    generated["A"]["CONNECTORS"]["c1"]["ECHO"] = False      # A → B n'est plus mesuré, B → A l'est encore
    live = bl.mtu_live_filter(config, generated, {"A": _Up(), "B": _Up()}, NOW)
    assert live("G", "B", "A") and not live("G", "A", "B")
    nat = {"A": {"CONNECTORS": {"c1": dict(generated["B"]["CONNECTORS"]["c2"], UID_CLIENT="A", UID_SERVER="B", BIDIR=False)}}}
    live = bl.mtu_live_filter(config, nat, {"A": _Up(), "B": _Up()}, NOW)
    assert live("G", "A", "B") and not live("G", "B", "A")  # connecteur NAT sans BIDIR : pas de retour mesuré
    nat["A"]["CONNECTORS"]["c1"]["BIDIR"] = True
    live = bl.mtu_live_filter(config, nat, {"A": _Up(), "B": _Up()}, NOW)
    assert live("G", "A", "B") and live("G", "B", "A")
    nat["A"]["CONNECTORS"]["c1"]["DESTINATION_ADDRESS"] = "0.0.0.0"  # sans adresse, st_twamp.targets ne l'interroge pas
    live = bl.mtu_live_filter(config, nat, {"A": _Up(), "B": _Up()}, NOW)
    assert not live("G", "A", "B")


def _echo_cfg(nat_udp_out_cut=False):
    from lib import st_disabled_flows
    a = {"UID": "A", "IP_ADDRESS": "10.0.0.1"}
    b = {"UID": "B", "IP_ADDRESS": "10.0.0.2"}
    g = {"UID": "G", "DISABLED_FLOWS": [{"SRC": "A", "DST": "B", "TESTS": ["iperf3-udp"]},
                                         {"SRC": "B", "DST": "A", "TESTS": ["iperf3-udp"]}]}
    conn = lambda c, s: {"UID_CLIENT": c, "UID_SERVER": s, "MESH_GROUP": "G", "IPERF3": False, "ECHO": True,  # noqa: E731
                         "BIDIR": False, "DESTINATION_ADDRESS": "10.0.0.9", "DSCP": 0, "INTERVAL": 1}
    generated = {"A": {"LISTENERS": {}, "CONNECTORS": {"c1": conn("A", "B")}},
                 "B": {"LISTENERS": {}, "CONNECTORS": {"c2": conn("B", "A")}}}
    return {"MESH_GROUP": [g], "SERVER_CLIENT": [a, b]}, generated


class _Up:
    status = "CONNECTED"


def test_a_pair_with_only_echo_connectors_stays_alive_for_the_mtu_alerts():
    """W5 : iperf3-udp coupé dans les deux sens, echo actif : la sonde mesure toujours la MTU (st_twamp.targets) ; la paire
    n'est pas « retirée »."""
    config, generated = _echo_cfg()
    live = bl.mtu_live_filter(config, generated, {"A": _Up(), "B": _Up()}, NOW)
    assert live("G", "A", "B") and live("G", "B", "A")
    assert not live("G", "A", "Z") and not live("H", "A", "B")           # B433 : paire non déclarée, autre groupe


def test_a_pair_whose_echo_is_cut_in_both_directions_is_not_alive():
    config, generated = _echo_cfg()
    for node in generated.values():
        for e in node["CONNECTORS"].values():
            e["ECHO"] = False
    live = bl.mtu_live_filter(config, generated, {"A": _Up(), "B": _Up()}, NOW)
    assert not live("G", "A", "B")


def test_a_nat_pair_with_udp_out_cut_stays_alive_for_the_mtu_alerts():
    """Paire NAT, udp_out coupé : plan_pair ne laisse qu'un connecteur d'echo seul (IPERF3 = false, sans BIDIR) de la
    sonde NAT ; elle interroge toujours son pair."""
    from lib import st_disabled_flows
    config, generated = _echo_cfg()
    config["SERVER_CLIENT"][0]["BEHIND_NAT"] = True
    config["MESH_GROUP"][0]["DISABLED_FLOWS"] = [{"SRC": "A", "DST": "B", "TESTS": ["iperf3-udp"]}]
    plan = st_disabled_flows.plan_pair(config["MESH_GROUP"][0], *config["SERVER_CLIENT"], capable={"A", "B"})
    assert plan["connectors"][("A", "B")] == {"IPERF3": False, "ECHO": True, "BIDIR": False}
    assert not any(plan["listeners"].values())
    generated = {"A": {"LISTENERS": {}, "CONNECTORS": {"c1": dict(generated["A"]["CONNECTORS"]["c1"])}}}
    live = bl.mtu_live_filter(config, generated, {"A": _Up(), "B": _Up()}, NOW)
    assert live("G", "A", "B") and not live("G", "B", "A")  # audit 5 : sans BIDIR, le retour n'est pas mesuré
