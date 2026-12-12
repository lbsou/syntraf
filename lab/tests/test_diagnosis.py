"""Diagnostic d'une sonde, « pourquoi ne reçoit-elle rien ? » (lib/st_diagnosis.py).

Les contrôles existants, enchaînés dans l'ordre (déclaration, pause, maintenance, session, horloge, groupes, flux
attendus, écouteurs, ports occupés, adresses, accessibilité, données reçues, lien), et une conclusion : la première
cause trouvée et l'action qui la lève. W34650 (2026-12-06) : il avait fallu une heure de lecture d'API pour trouver
qu'elle répondait par sa deuxième interface ; le diagnostic le dit en une page."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_diagnosis as sd  # noqa: E402

try:
    from test_webui_api import env  # noqa: F401,E402 - fixture du serveur de test
except (ImportError, SystemExit, pytest.skip.Exception):  # sans les dépendances : tests purs seulement
    pass

NOW = 1_800_000_000.0


def healthy(**over):
    facts = {"uid": "W1", "now": NOW, "declared": True, "paused": False, "maintenance": None,
             "status": "CONNECTED", "status_since": NOW - 3600, "status_explanation": None,
             "version": "0.45.200", "server_version": "0.45.200",
             "clock_offset_ms": 12.0, "clock_limit_ms": 1000,
             "groups": [{"uid": "G", "disabled": False}],
             "inbound": [{"group": "G", "sender": "A"}, {"group": "G", "sender": "B"}],
             "disabled_inbound": [],
             "listeners_expected": 2, "listeners_running": 2, "port_problems": [],
             "behind_nat": False, "own_addresses": ["10.2.82.154", "10.2.96.8"],
             "peer_addresses": [{"peer": "A", "address": "10.2.82.154", "reason": "declared"},
                                {"peer": "B", "address": "10.2.82.154", "reason": "declared"}],
             "reach": {"verdict": "open", "at": NOW - 600, "services": {}, "reply_lost": None, "address": "10.2.82.154"},
             "silent": [], "last_data": {"A": NOW - 5, "B": NOW - 7},
             "link": None}
    facts.update(over)
    return facts


def by_id(report):
    return {c["id"]: c for c in report["checks"]}


def test_a_healthy_probe_has_no_cause():
    r = sd.diagnose(healthy())
    assert r["status"] == "ok"
    assert r["cause"] == "No problem found: measurements from its peers arrive"
    assert all(c["status"] in ("ok", "info") for c in r["checks"])
    assert [c["id"] for c in r["checks"]] == list(sd.ORDER)


def test_an_undeclared_probe_stops_at_the_first_check():
    r = sd.diagnose(healthy(declared=False))
    assert r["status"] == "fail" and r["failed"] == "declared"
    assert "approve" in r["action"].lower()


def test_a_paused_probe_is_the_cause_before_anything_else():
    r = sd.diagnose(healthy(paused=True, status="DISCONNECTED"))
    assert r["failed"] == "paused" and "Resume" in r["action"]


def test_a_disconnected_probe_names_when_and_why():
    r = sd.diagnose(healthy(status="DISCONNECTED", status_since=NOW - 7200, status_explanation="SOCKET TIMEOUT"))
    assert r["failed"] == "session"
    assert "SOCKET TIMEOUT" in by_id(r)["session"]["detail"]
    # les contrôles qui demandent une sonde connectée ne concluent rien
    assert by_id(r)["listeners"]["status"] == "skip"


def test_maintenance_is_a_warning_not_the_cause_of_missing_data():
    r = sd.diagnose(healthy(maintenance={"uid": "M1", "target": "W1"}))
    assert by_id(r)["maintenance"]["status"] == "warn"
    assert r["status"] == "warn" and r["failed"] == "maintenance"


def test_a_clock_off_by_more_than_the_limit_is_a_failure_with_ntp_as_the_action():
    r = sd.diagnose(healthy(clock_offset_ms=-4200.0))
    assert r["failed"] == "clock" and "NTP" in r["action"]


def test_no_flow_towards_the_probe():
    r = sd.diagnose(healthy(inbound=[], disabled_inbound=[{"group": "G", "sender": "A", "reason": "FULL_SEGMENTATION"}]))
    assert r["failed"] == "flows"
    assert "A" in by_id(r)["flows"]["detail"]


def test_listeners_missing_and_a_port_held_by_another_program():
    r = sd.diagnose(healthy(listeners_running=0, port_problems=[
        "PORT 15774 HELD BY ANOTHER PROGRAM: PID 4242 C:\\Tools\\iperf3.exe; FREE IT OR CHANGE THE PORT RANGE"]))
    assert by_id(r)["listeners"]["status"] == "fail"
    assert by_id(r)["ports"]["status"] == "fail" and "4242" in by_id(r)["ports"]["detail"]
    assert r["failed"] == "listeners"


def test_peers_use_an_address_the_probe_does_not_have():
    r = sd.diagnose(healthy(peer_addresses=[{"peer": "A", "address": "203.0.113.9", "reason": "declared"}]))
    c = by_id(r)["addresses"]
    assert c["status"] == "warn" and "203.0.113.9" in c["detail"]


def test_replies_lost_point_to_the_preferred_address():
    lost = {"verdict": "partial", "at": NOW - 600, "address": "10.2.96.8",
            "services": {"iperf3_udp": {"state": "reply_lost"}}, "reply_lost": {"address": "10.2.96.8",
                                                                             "services": ["iperf3_udp"]}}
    r = sd.diagnose(healthy(reach=lost, silent=[{"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "W1",
                                                 "last_seen": None, "for_s": 1800}]))
    assert r["failed"] == "reach"
    assert "preferred address" in r["action"] and "10.2.82.154" in r["action"]


def test_inbound_blocked_asks_for_the_firewall_or_behind_nat():
    blocked = {"verdict": "blocked", "at": NOW - 600, "address": "10.2.82.154", "services": {}, "reply_lost": None}
    r = sd.diagnose(healthy(reach=blocked))
    assert r["failed"] == "reach" and "behind a NAT" in r["action"]


def test_blocked_at_an_address_it_no_longer_has_points_to_the_address_not_the_firewall():
    """Production 2026-12-12 : W34650 a changé d'adresse (10.2.82.154 → 10.2.81.31) ; adresse préférée et adresses
    forcées visaient l'ancienne, le test d'accessibilité échouait là, et le diagnostic disait « ouvrez le pare-feu »."""
    blocked = {"verdict": "blocked", "at": NOW - 600, "address": "10.2.82.154", "services": {}, "reply_lost": None}
    r = sd.diagnose(healthy(reach=blocked, own_addresses=["10.2.81.31", "10.2.96.160"],
                            peer_addresses=[{"peer": "A", "address": "10.2.82.154", "reason": "forced"},
                                            {"peer": "B", "address": "10.2.82.154", "reason": "preferred"}]))
    assert r["failed"] == "reach"
    assert "10.2.82.154" in r["cause"] and "no longer has" in r["cause"]
    assert "firewall" not in r["action"] and "Addresses" in r["action"]


def test_never_tested_is_only_information():
    r = sd.diagnose(healthy(reach=None))
    assert by_id(r)["reach"]["status"] == "info" and r["status"] == "ok"


def test_silent_flows_without_another_cause():
    r = sd.diagnose(healthy(silent=[{"MESH_GROUP": "G", "CLIENT": "B", "SERVER": "W1", "last_seen": NOW - 1200,
                                     "for_s": 1200}], last_data={"A": NOW - 5}))
    assert r["failed"] == "data" and "B" in by_id(r)["data"]["detail"]


def test_a_weak_wifi_signal_is_a_warning():
    link = {"server": "Wi-Fi", "peers": {"A": "Wi-Fi"},
            "interfaces": {"Wi-Fi": {"type": "wifi", "speed_mbps": 144, "wifi": {"ssid": "CORP", "signal_dbm": -78}}}}
    r = sd.diagnose(healthy(link=link))
    assert by_id(r)["link"]["status"] == "warn" and "-78 dBm" in by_id(r)["link"]["detail"]
    assert r["status"] == "warn"


def local(sock=None, rcvbuf=0, span=600):
    return {"os": "linux", "span_s": span, "ports": sock or {}, "rcvbuf_max": 212992,
            "totals": {"udp_rcvbuf_errors": rcvbuf, "softnet_dropped": 0, "nic_rx_errors": 0, "nic_rx_dropped": 0,
                       "nic_tx_dropped": 0, "udp_sndbuf_errors": 0, "app_lost": 7}}


def test_local_drops_in_the_measurement_sockets_name_the_peer():
    r = sd.diagnose(healthy(local_loss=local(sock={"5201": 7}, rcvbuf=7), listener_peers={"5201": "A"}))
    c = by_id(r)["local"]
    assert c["status"] == "warn" and "(by peer: A: 7)" in c["detail"] and "UDP buffer" in c["action"]
    assert r["failed"] == "local"


def test_a_host_without_local_drops_is_ok_and_an_older_probe_is_information():
    assert by_id(sd.diagnose(healthy(local_loss=local())))["local"]["status"] == "ok"
    assert by_id(sd.diagnose(healthy()))["local"]["status"] == "info"


def test_drops_of_a_bidirectional_listener_only_inform():
    r = sd.diagnose(healthy(local_loss=local(sock={"5201": 7}, rcvbuf=7), listener_peers={"5201": "A"},
                            bidir_listeners=["5201"]))
    c = by_id(r)["local"]
    assert c["status"] == "info" and "(by peer: A: 7)" in c["detail"] and c["action"] is None


def test_local_drops_need_a_session():
    r = sd.diagnose(healthy(status="DISCONNECTED", local_loss=local(rcvbuf=3)))
    assert by_id(r)["local"]["status"] == "skip"


def test_listener_peers_come_from_the_generated_listeners():
    generated = {"W1": {"LISTENERS": {"k1": {"PORT": "5201", "UID_CLIENT": "A"}, "k2": {"PORT": 5202, "UID_CLIENT": "B"},
                                      "k3": {"UID_CLIENT": "C"}}}}
    assert sd.listener_peers(generated, "W1") == {"5201": "A", "5202": "B"}
    assert sd.listener_peers({}, "W1") == {}



@pytest.fixture
def api_env(request):
    import pytest as _pytest
    try:
        import test_webui_api  # noqa: F401
    except (ImportError, SystemExit):
        _pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return request.getfixturevalue("env")


def test_the_api_runs_every_check_in_order(api_env):
    c = api_env["client"]
    r = c.get("/api/v1/clients/NODE_A/diagnosis")
    assert r.status_code == 200
    assert [x["id"] for x in r.json["checks"]] == list(sd.ORDER)
    assert r.json["status"] in ("ok", "warn", "fail")
    r = c.get("/api/v1/clients/NODE_B/diagnosis")
    assert r.status_code == 200 and r.json["failed"] == "session"
    assert c.get("/api/v1/clients/NOPE/diagnosis").status_code == 404
    assert c.get("/diagnosis.html").status_code == 200
