"""Alerte « pas de données » (lib/st_flow_watch.py) : un flux attendu dont aucune mesure n'arrive au serveur.

Une sonde dont iperf3 se tait envoie des points à 100 % de pertes (lib/st_outage.py) : les lignes de base les jugent.
Mais un flux attendu qui ne produit rien du tout (écouteur jamais lancé, lecteur bloqué, points perdus) n'ouvrait
aucune alerte : seulement du rouge dans les tableaux de bord (st_baseline : « le silence n'est pas jugé ici »)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl, st_flow_watch as fw  # noqa: E402

FLOW = {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B"}  # A émet, B reçoit et mesure


def point(client="A", server="B", group="G", measurement="SYNTRAF"):
    return {"measurement": measurement, "tags": {"MESH_GROUP": group, "CLIENT": client, "SERVER": server}}


def silent(w, now, connected_since=0.0, connected=("A", "B")):
    return w.silent([FLOW], {u: connected_since for u in connected}, now)


def test_a_flow_never_measured_is_silent_after_the_grace_period():
    w = fw.FlowWatch()
    assert silent(w, now=1000.0) == []                       # vu attendu pour la première fois : délai de grâce
    assert silent(w, now=1000.0 + fw.NO_DATA_S - 1) == []
    s = silent(w, now=1000.0 + fw.NO_DATA_S + 1)
    assert [(x["MESH_GROUP"], x["CLIENT"], x["SERVER"]) for x in s] == [("G", "A", "B")]
    assert s[0]["last_seen"] is None


def test_a_measured_flow_is_not_silent_and_becomes_so_when_points_stop():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    w.record([point()], now=900.0)
    assert silent(w, now=900.0 + fw.NO_DATA_S - 1) == []
    assert silent(w, now=900.0 + fw.NO_DATA_S + 1)[0]["last_seen"] == 900.0


def test_only_iperf3_points_of_the_same_direction_count():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    w.record([point(client="B", server="A"), point(measurement="SYNTRAF_LATENCY"), {"bad": 1}, None], now=10.0)
    assert len(silent(w, now=fw.NO_DATA_S + 11)) == 1


def test_no_alert_while_a_probe_is_disconnected_or_just_connected():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    late = fw.NO_DATA_S + 100
    assert silent(w, now=late, connected=("B",)) == []                       # l'émetteur est déconnecté
    assert silent(w, now=late, connected_since=late - 60) == []              # reconnectées depuis une minute
    assert len(silent(w, now=late, connected_since=0.0)) == 1


def test_a_flow_no_longer_expected_is_forgotten():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    assert w.silent([], {"A": 0.0, "B": 0.0}, fw.NO_DATA_S + 1) == []
    assert silent(w, now=fw.NO_DATA_S + 2) == []                             # de nouveau attendu : nouveau délai


def test_a_silent_flow_raises_a_health_alert_naming_the_pair():
    snap = {"silent_flows": [{"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B", "last_seen": None, "for_s": 900}]}
    c = [x for x in bl.health_checks(snap) if x["metric"] == "flow_no_data"]
    assert len(c) == 1 and c[0]["anomalous"]
    assert c[0]["subject"] == "G:A>B" and c[0]["client"] == "A" and c[0]["server"] == "B"
    assert c[0]["explanation"] == "No measurement of flow A → B (mesh group G) for 15 min, while both probes are connected"


def test_the_flow_alert_is_skipped_when_a_probe_of_the_pair_is_in_maintenance():
    written = []
    snap = {"silent_flows": [{"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B", "last_seen": None, "for_s": 900}]}
    book = bl.AlertBook(open_after=1, close_after=1)

    class Maint:
        windows = []

        def covers_node(self, node):
            return node == "B"

        def covers_flow(self, group, source, destination):
            return "B" in (source, destination)
    bl.evaluate_health(snap, now=1000.0, book=book, write=written.extend, maintenance=Maint())
    assert not book.open()
    bl.evaluate_health(snap, now=1060.0, book=book, write=written.extend)
    opened = book.open()
    assert len(opened) == 1 and opened[0]["CLIENT"] == "A" and opened[0]["SERVER"] == "B"


def test_the_server_records_the_points_it_receives():
    """Les points acceptés d'une sonde (SAVE_METRIC) passent par le suivi avant d'être écrits."""
    import inspect
    import pytest
    try:
        import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
        from lib import st_mesh
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    source = inspect.getsource(st_mesh)
    block = source[source.index("received_data['COMMAND'] == \"SAVE_METRIC\""):]
    block = block[:block.index("server_save_metric(")]
    assert "st_flow_watch.WATCH.record(kept)" in block


def test_the_last_point_of_each_sender_towards_a_probe():
    w = fw.FlowWatch()
    w.record([point(), point(group="H")], now=10.0)
    w.record([point(client="C")], now=20.0)
    w.record([point(client="B", server="A")], now=30.0)
    assert w.last_seen_towards("B") == {"A": 10.0, "C": 20.0}


def test_a_probe_reconnecting_in_a_loop_does_not_restart_the_grace_period():
    """Une sonde qui se reconnecte sans cesse (coupure de quelques secondes entre deux évaluations) relançait le délai
    de grâce à chaque fois : aucun flow_no_data tant que la boucle durait. Une absence courte ne le relance plus."""
    w = fw.FlowWatch()
    now, alerts = 0.0, []
    while now <= fw.NO_DATA_S + 300:
        alerts = w.silent([FLOW], {"A": now - 5, "B": 0.0}, now)   # A reconnectée 5 s avant chaque évaluation
        now += 60
    assert [(x["CLIENT"], x["SERVER"]) for x in alerts] == [("A", "B")]


def test_a_real_absence_still_restarts_the_grace_period():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    w.record([point()], now=100.0)
    late = 100.0 + fw.NO_DATA_S + 50
    assert silent(w, now=late - 400, connected=("B",)) == []        # A absente plusieurs minutes
    assert silent(w, now=late, connected_since=late - 10) == []      # de retour : délai de grâce
    assert len(silent(w, now=late - 10 + fw.NO_DATA_S + 1, connected_since=late - 10)) == 1


def test_probes_gone_for_long_are_forgotten():
    w = fw.FlowWatch()
    silent(w, now=0.0)
    silent(w, now=fw.RECONNECT_GAP_S + 1, connected=("B",))
    assert set(w._present) == {"B"}
