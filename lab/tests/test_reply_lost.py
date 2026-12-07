"""Sonde qui reçoit mais dont les réponses ne reviennent pas (lib/st_reach.py, lib/st_baseline.health_checks).

W34650 (production, 2026-12-06) : au test d'accessibilité, sa sonde avait reçu 12 datagrammes UDP du test, mais les
trois testeurs n'avaient eu aucune réponse : elle répondait par son autre interface. Le test concluait « UDP bloqué »
comme pour un pare-feu. Signature distincte : la sonde a été jointe, ses réponses se perdent au retour."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl, st_reach as sr  # noqa: E402


def record(contacts, udp="timeout", tcp="open"):
    return {"ports": {"iperf3": 15774, "latency": 8620},
            "listener": {"tcp": {"15774": "listening"}, "udp": {"15774": "listening"}, "latency": "listening",
                         "contacts": contacts},
            "testers": {"T1": {"status": "done", "result": {"tcp": {"15774": tcp}, "udp": {"15774": udp},
                                                            "latency": "timeout"}},
                        "T2": {"status": "done", "result": {"tcp": {"15774": tcp}, "udp": {"15774": udp},
                                                            "latency": "timeout"}}}}


def test_udp_received_by_the_probe_but_never_answered_is_a_lost_reply():
    services = sr.service_states(record({"tcp:15774": 2, "udp:15774": 12}))
    assert services["iperf3_udp"]["state"] == "reply_lost"
    assert services["iperf3_tcp"]["state"] == "open"
    assert sr.verdict(services) == "partial"


def test_udp_that_never_reached_the_probe_stays_blocked():
    services = sr.service_states(record({"tcp:15774": 2}))
    assert services["iperf3_udp"]["state"] == "blocked"


def test_the_summary_names_the_address_whose_replies_are_lost():
    rec = dict(record({"udp:15774": 12}), id="1-a", status="done", address="10.2.96.8")
    rec["services"] = sr.service_states(rec)
    assert sr.reply_lost(rec) == {"address": "10.2.96.8", "services": ["iperf3_udp"]}
    rec["services"] = sr.service_states(record({}))
    assert sr.reply_lost(dict(rec, address="10.2.96.8")) is None


def snap(reply_lost, status="CONNECTED"):
    return {"clients": [{"uid": "W34650", "declared": True, "status": status, "metrics_buffer": 0,
                         "reply_lost": reply_lost, "addresses": ["10.2.82.154", "10.2.96.8"]}]}


def checks(s):
    return {c["metric"]: c for c in bl.health_checks(s) if c["subject"] == "W34650"}


def test_a_probe_whose_replies_are_lost_raises_a_health_alert_with_the_fix():
    c = checks(snap({"address": "10.2.96.8", "services": ["iperf3_udp"]}))["probe_reply_lost"]
    assert c["anomalous"]
    assert c["explanation"] == ("Probe W34650 receives UDP on 10.2.96.8 but its replies do not come back: it probably "
                                "answers by another interface (10.2.82.154); set its preferred address to the one "
                                "its peers should use")


def test_no_lost_reply_alert_when_the_test_passed_or_the_probe_is_disconnected():
    assert not checks(snap(None))["probe_reply_lost"]["anomalous"]
    assert "probe_reply_lost" not in checks(snap({"address": "10.2.96.8", "services": ["iperf3_udp"]},
                                                 status="DISCONNECTED"))
