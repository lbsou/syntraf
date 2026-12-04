"""Paquets hors d'ordre des flux UDP : lus dans les intervalles d'iperf3v (≥ 3.22.1-v4), envoyés dans le point
SYNTRAF (RX_PACKET_OUT_OF_ORDER, RX_PCT_OUT_OF_ORDER), jamais inventés quand la mesure manque."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_iperf3_readlog as rl, st_influxdb, st_outage, st_victoriametrics
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes", allow_module_level=True)


class Proc:
    peer_reached, measured_at, bidir_src_port, bidir_local_addr, test_start, last_error = False, None, None, None, None, None


def interval(rx, key="sum"):
    p = Proc()
    p.test_start = 1000.0
    data = {key: dict({"end": 1.0, "bits_per_second": 100000, "jitter_ms": 0.5, "lost_packets": 0,
                       "packets": 200, "lost_percent": 0, "sender": False}, **rx)}
    if key != "sum":
        data["sum"] = {"end": 1.0, "bits_per_second": 100000, "packets": 200, "sender": True}
    return rl.json_interval({"event": "interval", "data": data}, p, now=1001.0)


CONFIG = {"CONNECTORS": {"E": {"MESH_GROUP": "VOIX", "DSCP": 46}}}


def point(packet_total, out_of_order):
    values = ["NODE_A", "NODE_B", "2026-12-04T00:00:00Z", 0, 100.0, 0.5, 0.0]
    return st_influxdb.generate_json(values, CONFIG, "CONNECTORS", "E", 0, packet_total, out_of_order=out_of_order)


def test_an_interval_gives_the_out_of_order_count():
    assert interval({"out_of_order": 3})["out_of_order"] == 3


def test_the_return_stream_of_a_bidir_client_gives_its_own_out_of_order():
    assert interval({"out_of_order": 7}, key="sum_bidir_reverse")["out_of_order"] == 7


def test_an_interval_without_the_field_gives_none():
    assert interval({})["out_of_order"] is None


def test_the_point_carries_out_of_order_count_and_percent():
    fields = point(200, 3)["fields"]
    assert fields["RX_PACKET_OUT_OF_ORDER"] == 3 and isinstance(fields["RX_PACKET_OUT_OF_ORDER"], int)
    assert fields["RX_PCT_OUT_OF_ORDER"] == pytest.approx(1.5)


def test_no_out_of_order_fields_without_the_measure():
    fields = point(200, None)["fields"]
    assert "RX_PACKET_OUT_OF_ORDER" not in fields and "RX_PCT_OUT_OF_ORDER" not in fields


def test_no_out_of_order_fields_when_no_packet_arrived():
    fields = point(0, 0)["fields"]
    assert "RX_PACKET_OUT_OF_ORDER" not in fields and "RX_PCT_OUT_OF_ORDER" not in fields


def test_out_of_order_percent_is_capped_at_100():
    assert point(200, 250)["fields"]["RX_PCT_OUT_OF_ORDER"] == 100.0


def test_a_silence_point_has_no_out_of_order_fields():
    ctx = {"MESH_GROUP": "VOIX", "CLIENT": "NODE_A", "SERVER": "NODE_B", "DSCP": 46}
    fields = st_outage.loss_point(ctx, 1000.0)["fields"]
    assert not any("OUT_OF_ORDER" in k for k in fields)


def test_the_out_of_order_count_is_written_as_an_integer():
    p = point(200, 3)
    p["fields"]["RX_PACKET_OUT_OF_ORDER"] = 3.0  # arrivé en float par le canal (JSON)
    line = st_victoriametrics.to_line_protocol([p])
    assert "RX_PACKET_OUT_OF_ORDER=3i" in line


def test_the_listener_path_sends_the_out_of_order_count(monkeypatch):
    sent = []
    monkeypatch.setattr(rl, "save_to_server", lambda *a, **k: sent.append((a, k)))
    cfg = {"LISTENERS": {"L": {"UID_CLIENT": "NODE_A", "UID_SERVER": "NODE_B", "MESH_GROUP": "VOIX", "DSCP": 46, "INTERVAL": 1}},
           "GLOBAL": {}, "CLIENT": {"CLIENT_UID": "NODE_B"}}
    p = Proc()
    p.test_start = 1000.0
    event = {"event": "interval", "data": {"sum": {"end": 1.0, "bits_per_second": 1, "jitter_ms": 0, "lost_packets": 0,
                                                   "packets": 10, "lost_percent": 0, "out_of_order": 2, "sender": False}}}
    assert rl._parse_json(event, cfg, "L", "LISTENER", {}, p)
    assert sent and sent[-1][1].get("out_of_order") == 2


def test_a_malformed_out_of_order_value_keeps_the_rest_of_the_interval():
    # B178 : NaN (accepté par json.loads) faisait perdre tout l'intervalle (pertes, gigue) sur int(nan)
    m = interval({"out_of_order": float("nan"), "lost_packets": 2, "lost_percent": 1.0})
    assert m["out_of_order"] is None and m["packet_loss"] == 2
    assert interval({"out_of_order": float("inf")})["out_of_order"] is None
