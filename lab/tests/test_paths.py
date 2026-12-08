"""Chemin réseau (traceroute façon MTR) : à la demande et à l'ouverture d'une alerte (lib/st_paths.py)."""
import datetime as dt
import json
import socket
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_paths as sp  # noqa: E402


# ------------------------------------------------------------------------------------------------ sonde

def errqueue(origin, icmp_type, code, offender):
    return (struct.pack("=IBBBBII", 113, origin, icmp_type, code, 0, 0, 0)
            + struct.pack("=HH4s8x", socket.AF_INET, 0, socket.inet_aton(offender)))


def test_an_icmp_time_exceeded_names_the_router_of_that_hop():
    assert sp.parse_errqueue([(0, 11, errqueue(2, 11, 0, "10.20.0.1"))]) == ("hop", "10.20.0.1")


def test_port_unreachable_from_the_target_means_the_destination_answered():
    assert sp.parse_errqueue([(0, 11, errqueue(2, 3, 3, "10.0.0.5"))]) == ("dest", "10.0.0.5")


def test_other_unreachable_codes_stop_the_path():
    assert sp.parse_errqueue([(0, 11, errqueue(2, 3, 1, "10.9.9.9"))]) == ("unreach", "10.9.9.9")
    assert sp.parse_errqueue([]) is None


def test_aggregate_reports_loss_and_round_trip_per_hop_like_mtr():
    samples = [(1, "192.168.1.1", 1.0, "hop"), (1, "192.168.1.1", 3.0, "hop"), (1, None, None, None),
               (2, None, None, None), (2, None, None, None), (2, None, None, None),
               (3, "10.0.0.5", 12.0, "dest"), (3, "10.0.0.5", 14.0, "dest"), (3, "10.0.0.5", 13.0, "dest"),
               (4, None, None, None)]  # au-delà de la destination : ignoré
    hops, reached = sp.aggregate(samples)
    assert reached is True
    assert [h["hop"] for h in hops] == [1, 2, 3]
    assert hops[0] == {"hop": 1, "address": "192.168.1.1", "sent": 3, "received": 2, "loss_pct": 33.3,
                       "rtt_avg": 2.0, "rtt_min": 1.0, "rtt_max": 3.0, "others": []}
    assert hops[1]["address"] is None and hops[1]["loss_pct"] == 100.0 and hops[1]["rtt_avg"] is None
    assert hops[2]["address"] == "10.0.0.5" and hops[2]["loss_pct"] == 0.0


def test_aggregate_trims_the_silent_tail_when_the_destination_never_answers():
    samples = [(1, "192.168.1.1", 1.0, "hop"), (2, "10.20.0.1", 5.0, "hop")] + \
              [(t, None, None, None) for t in range(3, 31)]
    hops, reached = sp.aggregate(samples)
    assert reached is False and [h["hop"] for h in hops] == [1, 2, 3]  # un saut muet montre où ça s'arrête


TRACERT_FR = """
Détermination de l'itinéraire vers 10.0.0.5 avec un maximum de 30 sauts.

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     8 ms     7 ms     9 ms  10.20.0.1
  3     *        *        *     Délai d'attente de la demande dépassé.
  4    12 ms     *       14 ms  10.0.0.5

Itinéraire déterminé.
"""


def test_windows_tracert_is_read_whatever_its_language():
    samples = sp.parse_tracert(TRACERT_FR, "10.0.0.5")
    hops, reached = sp.aggregate(samples)
    assert reached is True and [h["address"] for h in hops] == ["192.168.1.1", "10.20.0.1", None, "10.0.0.5"]
    assert hops[0]["rtt_avg"] == 0.5 and hops[3]["loss_pct"] == 33.3


MAC_TRACEROUTE = """traceroute to 10.0.0.5 (10.0.0.5), 30 hops max, 52 byte packets
 1  192.168.1.1  1.234 ms  0.987 ms  1.100 ms
 2  * * *
 3  10.0.0.9  5.1 ms 10.0.0.8  6.0 ms *
 4  10.0.0.5  12.0 ms  11.0 ms  13.0 ms
"""


def test_bsd_traceroute_with_several_responders_on_one_hop():
    hops, reached = sp.aggregate(sp.parse_traceroute(MAC_TRACEROUTE, "10.0.0.5"))
    assert reached is True
    assert hops[2]["address"] in ("10.0.0.9", "10.0.0.8") and len(hops[2]["others"]) == 1
    assert hops[2]["received"] == 2 and hops[2]["sent"] == 3


def test_a_probe_refuses_a_trace_command_it_cannot_run_safely():
    ok = {"ID": "p1", "ADDRESS": "10.0.0.5", "PEER": "B", "ROUNDS": 3, "MAX_HOPS": 30}
    assert sp.command_problem(ok) is None
    assert sp.command_problem(dict(ok, ADDRESS="-x; rm -rf /")) == "bad address"
    assert sp.command_problem(dict(ok, MAX_HOPS=500)) == "bad max hops"
    assert sp.command_problem(dict(ok, ROUNDS=0)) == "bad rounds"
    assert sp.command_problem(dict(ok, ID="")) == "bad id"


def test_the_result_travels_as_a_point_reported_by_the_probe():
    p = sp.point("A", {"ID": "p1", "PEER": "B", "ADDRESS": "10.0.0.5"},
                 {"tool": "native", "reached": True, "hops": [{"hop": 1}], "error": None}, 1000)
    assert p["measurement"] == "SYNTRAF_PATH" and p["tags"] == {"SERVER": "A", "CLIENT": "B", "TRACE_ID": "p1"}
    assert json.loads(p["fields"]["RESULT"])["hops"] == [{"hop": 1}]


# ----------------------------------------------------------------------------------------------- serveur

def clients(**status):
    return {uid: SimpleNamespace(status=s, ip_address=f"10.0.0.{i + 1}") for i, (uid, s) in enumerate(status.items())}


def test_an_opened_alert_traces_both_directions_once_per_cooldown(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    info = {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B", "METRIC": "loss"}
    assert len(sp.on_alert_open(info, 1000, store)) == 2
    assert [(r["source"], r["destination"], r["reason"]) for r in store.list()] == \
        [("B", "A", "alert"), ("A", "B", "alert")]
    assert sp.on_alert_open(dict(info, METRIC="jitter"), 1100, store) == []        # même paire, trop tôt
    assert len(sp.on_alert_open(info, 1000 + sp.AUTO_COOLDOWN_S + 1, store)) == 2   # délai passé


def test_tick_sends_the_trace_to_the_source_probe_with_the_destination_address(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    rid = store.request("A", "B", "manual", now=1000)["id"]
    store.request("C", "B", "manual", now=1000)
    commands = {}
    sp.tick(clients(A="CONNECTED", B="CONNECTED", C="DISCONNECTED"), {}, commands, store, now=1001)
    assert commands == {"A": [{"ACTION": "PATH_TRACE", "ID": rid, "ADDRESS": "10.0.0.2", "PEER": "B",
                               "ROUNDS": sp.ROUNDS, "MAX_HOPS": sp.MAX_HOPS}]}
    by = {r["source"]: r for r in store.list()}
    # sonde source déconnectée : la trace n'est pas tentée (ce n'est pas un échec du chemin)
    assert by["A"]["status"] == "running" and by["C"]["status"] == "skipped"
    assert by["C"]["error"] == "not attempted: source probe disconnected"


def test_a_destination_that_is_down_is_still_traced_at_its_declared_address(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    store.request("A", "B", "alert", now=1000)
    commands = {}
    cl = clients(A="CONNECTED")
    sp.tick(cl, {"B": {"IP_ADDRESS": "192.0.2.7"}}, commands, store, now=1001)
    assert commands["A"][0]["ADDRESS"] == "192.0.2.7"


def test_receive_files_the_result_and_keeps_a_numeric_summary_for_the_database(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    rid = store.request("A", "B", "alert", now=1000, alert={"METRIC": "loss", "MESH_GROUP": "G"})["id"]
    result = {"tool": "native", "reached": True, "error": None,
              "hops": [{"hop": 1, "address": "10.0.0.254", "rtt_avg": 1.0, "loss_pct": 0.0},
                       {"hop": 2, "address": "10.0.0.2", "rtt_avg": 4.5, "loss_pct": 0.0}]}
    payload = [{"measurement": "SYNTRAF", "tags": {"SERVER": "A"}, "fields": {"X": 1}},
               sp.point("A", {"ID": rid, "PEER": "B"}, result, 1005)]
    kept = sp.receive(payload, store, reporter="A")
    assert kept[0]["measurement"] == "SYNTRAF"
    summary = kept[1]
    assert summary["measurement"] == "SYNTRAF_PATH" and "RESULT" not in summary["fields"]
    assert summary["fields"] == {"HOP_COUNT": 2, "REACHED": 1, "RTT_MS": 4.5}
    assert summary["tags"] == {"SOURCE": "A", "DESTINATION": "B", "REASON": "alert"}
    rec = store.get(rid)
    assert rec["status"] == "done" and rec["hops"][1]["address"] == "10.0.0.2" and rec["reached"] is True
    # Conservé sur disque : un redémarrage du serveur ne perd pas les chemins
    again = sp.PathStore(tmp_path / "paths.json")
    assert again.get(rid)["hops"] == rec["hops"]


def test_a_probe_cannot_file_a_trace_it_was_not_asked_for(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    rid = store.request("A", "B", "manual", now=1000)["id"]
    forged = sp.point("C", {"ID": rid, "PEER": "B"}, {"tool": "x", "reached": False, "hops": []}, 1001)
    sp.receive([forged], store, reporter="C")
    assert store.get(rid)["status"] == "pending"


def test_the_store_keeps_the_most_recent_traces(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json", keep=3)
    for i in range(5):
        store.request("A", "B", "manual", now=1000 + i)
    assert len(store.list()) == 3 and store.list()[0]["requested_at"] == 1004


def test_list_filters_by_pair_in_either_direction(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    store.request("A", "B", "manual", now=1)
    store.request("B", "A", "manual", now=2)
    store.request("A", "C", "manual", now=3)
    assert len(store.list(source="A", destination="B", both=True)) == 2
    assert len(store.list(source="A")) == 2
    assert dt  # (import gardé pour les points)


# --------------------------------------------------------------- lecture : route changée, comparaison de deux traces

def hop(n, address, avg=None, loss=0.0, others=()):
    return {"hop": n, "address": address, "sent": 5, "received": 5, "loss_pct": loss, "rtt_avg": avg,
            "rtt_min": avg, "rtt_max": avg, "others": list(others)}


def done(store, source, destination, hops, now, reached=True):
    rec = store.request(source, destination, "manual", now=now)
    return store.update(rec["id"], status="done", hops=hops, reached=reached, finished_at=now + 5)


def test_a_trace_says_whether_its_route_changed_since_the_previous_one_of_the_same_direction(tmp_path):
    store = sp.PathStore(tmp_path / "paths.json")
    a = done(store, "A", "B", [hop(1, "10.0.0.1", 1), hop(2, "10.0.0.9", 5)], 100)
    back = done(store, "B", "A", [hop(1, "10.0.9.1", 1)], 150)                     # l'autre sens ne compte pas
    same = done(store, "A", "B", [hop(1, "10.0.0.1", 1), hop(2, "10.0.0.9", 6)], 200)
    moved = done(store, "A", "B", [hop(1, "10.0.0.1", 1), hop(2, "10.0.5.5", 40)], 300)
    rows = {r["id"]: r for r in store.list()}
    assert rows[a["id"]]["route_changed"] is None and rows[a["id"]]["previous_id"] is None
    assert rows[back["id"]]["route_changed"] is None
    assert rows[same["id"]]["previous_id"] == a["id"] and rows[same["id"]]["route_changed"] is False
    assert rows[moved["id"]]["route_changed"] is True and rows[moved["id"]]["previous_id"] == same["id"]


def test_a_hop_that_did_not_answer_or_balances_between_routers_is_not_a_route_change():
    base = [hop(1, "10.0.0.1"), hop(2, "10.0.0.2", others=["10.0.0.3"]), hop(3, "10.0.0.9")]
    assert sp.same_route(base, [hop(1, "10.0.0.1"), hop(2, None), hop(3, "10.0.0.9")])
    assert sp.same_route(base, [hop(1, "10.0.0.1"), hop(2, "10.0.0.3"), hop(3, "10.0.0.9")])
    assert not sp.same_route(base, [hop(1, "10.0.0.1"), hop(2, "10.7.7.7"), hop(3, "10.0.0.9")])
    assert not sp.same_route(base, base + [hop(4, "10.0.0.10")])


def test_two_traces_compared_hop_by_hop_say_where_the_route_and_the_round_trip_changed():
    a = {"id": "a", "requested_at": 100, "reached": True,
         "hops": [hop(1, "10.0.0.1", 1.0), hop(2, "10.0.0.2", 3.0), hop(3, "10.0.0.9", 4.0)]}
    b = {"id": "b", "requested_at": 200, "reached": True,
         "hops": [hop(1, "10.0.0.1", 1.2), hop(2, "10.6.6.6", 30.0, loss=20.0), hop(3, "10.6.6.7", 31.0),
                  hop(4, "10.0.0.9", 33.0, loss=10.0)]}
    c = sp.compare(b, a)                                    # dans n'importe quel ordre : A est la plus ancienne
    assert c["a"]["id"] == "a" and c["b"]["id"] == "b"
    s = c["summary"]
    assert s["same_route"] is False and s["first_difference"] == 2
    assert s["hops"] == [3, 4] and s["end_rtt"] == [4.0, 33.0] and s["end_rtt_delta"] == 29.0
    assert s["end_loss"] == [0.0, 10.0]
    assert s["largest_rtt_jump"] == {"hop": 2, "ms": 26.8}  # là où le retard apparaît (par rapport au saut d'avant)
    rows = c["hops"]
    assert [r["hop"] for r in rows] == [1, 2, 3, 4]
    assert rows[0]["same_router"] is True and rows[1]["same_router"] is False and rows[3]["a"] is None
    assert rows[1]["rtt_delta"] == 27.0


def test_two_identical_routes_compare_as_the_same():
    hops = [hop(1, "10.0.0.1", 1.0), hop(2, "10.0.0.9", 2.0)]
    c = sp.compare({"id": "a", "requested_at": 1, "reached": True, "hops": hops},
                   {"id": "b", "requested_at": 2, "reached": True, "hops": hops})
    assert c["summary"]["same_route"] is True and c["summary"]["first_difference"] is None
    assert c["summary"]["end_rtt_delta"] == 0.0


# ------------------------------------------------------------------ chasse aux bogues (B202, B203, B205)

def test_a_trace_that_did_not_reach_its_destination_is_not_a_route_change(tmp_path):
    """B202 : une trace partielle (destination non atteinte) était « route changée », et la suivante aussi."""
    store = sp.PathStore(tmp_path / "paths.json")
    full = [hop(1, "10.0.0.1", 1), hop(2, "10.0.0.2", 2), hop(3, "10.0.0.9", 3)]
    a = done(store, "A", "B", full, 100)
    cut = done(store, "A", "B", full[:2], 200, reached=False)
    moved = done(store, "A", "B", [hop(1, "10.0.0.1", 1), hop(2, "10.7.7.7", 9)], 250, reached=False)
    c = done(store, "A", "B", full, 300)
    rows = {r["id"]: r for r in store.list()}
    assert rows[cut["id"]]["route_changed"] is False and rows[cut["id"]]["previous_id"] == a["id"]
    assert rows[moved["id"]]["route_changed"] is True                       # partielle, mais un routeur a changé
    assert rows[c["id"]]["route_changed"] is False and rows[c["id"]]["previous_id"] == a["id"]


def test_only_finished_traces_can_be_compared():
    """B203 : une trace en cours ou en échec (sans sauts) donnait « la route diffère dès le saut 1 »."""
    import pytest
    ok = {"id": "a", "requested_at": 1, "status": "done", "reached": True, "hops": [hop(1, "10.0.0.1", 1.0)]}
    for status in ("running", "failed", "pending"):
        with pytest.raises(ValueError):
            sp.compare(ok, {"id": "b", "requested_at": 2, "status": status, "reached": None, "hops": []})


def test_non_finite_numbers_from_a_probe_are_dropped():
    """B205 : NaN ou Infinity reçus d'une sonde rendaient /api/v1/paths invalide (JSON) et la page Paths tombait."""
    nan, inf = float("nan"), float("inf")
    hops = sp._clean_hops([{"hop": 1, "address": "10.0.0.1", "rtt_avg": nan, "rtt_min": inf, "rtt_max": -inf,
                            "loss_pct": nan}, {"hop": inf, "address": "10.0.0.2"}, {"hop": "x"}])
    json.dumps(hops, allow_nan=False)
    assert hops[0]["rtt_avg"] is None and hops[0]["rtt_min"] is None and hops[0]["loss_pct"] is None


def test_a_trace_to_an_external_target_uses_its_address(tmp_path):
    """Alerte d'une cible externe (lib/st_targets_server.py) : la destination n'est pas une sonde, l'adresse est
    donnée avec la demande."""
    store = sp.PathStore(tmp_path / "paths.json")
    store.request("A", "TEAMS", "alert", now=1000, address="worldaz.tr.teams.microsoft.com")
    commands = {}
    sp.tick(clients(A="CONNECTED"), {}, commands, store, now=1001)
    assert commands["A"][0]["ADDRESS"] == "worldaz.tr.teams.microsoft.com" and commands["A"][0]["PEER"] == "TEAMS"
    store.request("A", "X", "alert", now=1002, address="-bad")
    commands = {}
    sp.tick(clients(A="CONNECTED"), {}, commands, store, now=1003)
    assert commands == {} and store.list(destination="X")[0]["status"] == "failed"


# ------------------------------------------------------------------------- conclusion lisible d'une trace

def trace_hop(n, address=None):
    return {"hop": n, "address": address, "sent": 5, "received": 5 if address else 0, "loss_pct": 0.0 if address else 100.0,
            "rtt_avg": 1.0 * n if address else None, "rtt_min": None, "rtt_max": None, "others": []}


def concluded(tmp_path, reason="manual", **values):
    store = sp.PathStore(tmp_path / "paths.json")
    rid = store.request("A", "B", reason, now=1000)["id"]
    store.update(rid, **values)
    return next(r for r in store.list() if r["id"] == rid)["conclusion"]


def test_a_trace_that_reaches_the_destination_during_an_alert_blames_the_measurement(tmp_path):
    """Pendant une panne à 100 %, une destination atteinte veut dire : le réseau passe, c'est la mesure qui échoue."""
    c = concluded(tmp_path, "alert", status="done", reached=True, hops=[trace_hop(1, "10.0.0.254"), trace_hop(2, "10.0.0.2")])
    assert c == {"kind": "reached_alert"}
    assert concluded(tmp_path, status="done", reached=True, hops=[trace_hop(1, "10.0.0.2")]) == {"kind": "reached"}


def test_an_unreached_destination_names_the_last_router_that_answered(tmp_path):
    hops = [trace_hop(1, "192.168.1.1"), trace_hop(2, "10.1.0.1"), trace_hop(3), trace_hop(4)]
    c = concluded(tmp_path, "alert", status="done", reached=False, hops=hops)
    assert c == {"kind": "stops", "hop": 2, "address": "10.1.0.1"}


def test_a_trace_where_no_router_answers_stops_at_the_source(tmp_path):
    assert concluded(tmp_path, status="done", reached=False, hops=[trace_hop(1), trace_hop(2)]) == {"kind": "silent"}


def test_a_trace_not_attempted_or_without_answer_says_why(tmp_path):
    assert concluded(tmp_path, status="skipped", error="not attempted: source probe disconnected") ==         {"kind": "not_attempted"}
    assert concluded(tmp_path, status="failed", error="no result from the probe") == {"kind": "no_result"}
    assert concluded(tmp_path, status="failed", error="destination address unknown") is None
    assert concluded(tmp_path) is None                                                  # en attente


def test_the_paths_page_shows_the_conclusion_and_the_not_attempted_status():
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/paths.html").read_text(encoding="utf-8")
    assert 'skipped: "Not attempted"' in page
    assert "function conclusionText(" in page and page.count("conclusionText(row)") >= 2
    body = page.split("function conclusionText(")[1].split("\n}\n")[0]
    for kind in ("reached_alert", "reached", "stops", "silent", "not_attempted", "no_result"):
        assert f"{kind}:" in body, kind
    assert '["failed", "skipped"].includes(r.status)' in page


def test_a_trace_with_a_conclusion_does_not_repeat_its_status():
    """« Non tentée » puis « Non tentée : la sonde source était déconnectée… » : la conclusion suffit."""
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/paths.html").read_text(encoding="utf-8")
    assert 'if (row.status !== "done" && !said) out.push(st.esc(STATUS[row.status] || row.status));' in page
    assert "${row.conclusion ? \"\" : `<p>${st.esc(STATUS[row.status] || row.status)}</p>`}" in page


def test_a_destination_that_refuses_the_trace_is_not_a_break(tmp_path):
    """Relecture opus (P2) : une destination qui répond par un ICMP « interdit » (firewalld : icmp-host-prohibited)
    donne reached False ; la conclusion disait « le chemin s'arrête après le saut N (adresse de la destination) ».
    Le chemin fonctionne jusqu'à elle : c'est elle qui refuse la trace."""
    store = sp.PathStore(tmp_path / "paths.json")
    rid = store.request("A", "B", "alert", now=1000)["id"]
    store.update(rid, status="done", reached=False, address="10.0.0.9",
                 hops=[trace_hop(1, "10.0.0.1"), trace_hop(2, "10.0.0.9")])
    assert next(r for r in store.list() if r["id"] == rid)["conclusion"] == {"kind": "refused", "address": "10.0.0.9"}


def test_the_paths_page_explains_a_refusal_and_a_router_that_refuses():
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/paths.html").read_text(encoding="utf-8")
    body = page.split("function conclusionText(")[1].split("\n}\n")[0]
    assert "refused:" in body and "nothing answers beyond it or the trace is refused" in body
