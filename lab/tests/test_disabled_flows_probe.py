"""Flux désactivés côté sonde : connecteur sans iperf3 (echo seul) ou sans echo, capacité FLOW_SWITCHES annoncée.
Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_twamp  # noqa: E402

try:
    from lib.st_process_and_thread import register_iperf3_client   # avant st_mesh (import circulaire)
    from lib import st_mesh
except (ImportError, SystemExit):
    st_mesh = register_iperf3_client = None


def edge(peer, **extra):
    return dict({"UID_CLIENT": "NODE_A", "UID_SERVER": peer, "DESTINATION_ADDRESS": "10.0.0.2", "PORT": 15000,
                 "DSCP": 0, "MESH_GROUP": "GROUP1", "INTERVAL": 1, "BIDIR": False}, **extra)


CONFIG = {"CLIENT": {"CLIENT_UID": "NODE_A"},
          "CONNECTORS": {"k1": edge("NODE_B", ECHO=False), "k2": edge("NODE_C", IPERF3=False, PORT=0),
                         "k3": edge("NODE_D")}}


def test_twamp_skips_a_connector_without_echo():
    assert [t["peer"] for t in st_twamp.targets(CONFIG)] == ["NODE_C", "NODE_D"]


@pytest.mark.skipif(register_iperf3_client is None, reason="dépendances de SYNTRAF absentes (image du lab)")
def test_no_iperf3_is_registered_for_an_echo_only_connector():
    threads = []
    assert register_iperf3_client(CONFIG, "k2", CONFIG["CONNECTORS"]["k2"], threads) is None
    assert threads == []
    assert register_iperf3_client(CONFIG, "k1", CONFIG["CONNECTORS"]["k1"], threads) is not None   # sans echo : iperf3


@pytest.mark.skipif(st_mesh is None, reason="dépendances de SYNTRAF absentes (image du lab)")
def test_the_probe_announces_flow_switches():
    assert "FLOW_SWITCHES" in st_mesh.CLIENT_CAPABILITIES and "LIVE_CONFIG" in st_mesh.CLIENT_CAPABILITIES
