from lablib import topology


def test_expected_flows_is_full_mesh_of_five_without_the_nat_to_nat_pair():
    flows = topology.expected_flows()
    assert len(flows) == 18  # 5 × 4, moins STARLINK ↔ LTE_5G : deux sondes derrière un NAT ne se joignent pas
    assert len(set(flows)) == 18
    assert "STARLINK__TO__LTE_5G__ON__DSCP0" not in flows and "LTE_5G__TO__STARLINK__ON__DSCP0" not in flows
    assert "LTE_5G__TO__LAB_C1__ON__DSCP0" in flows
    assert "LAB_C1__TO__LAB_C2__ON__DSCP0" in flows
    assert not any(f.startswith("LAB_C1__TO__LAB_C1") for f in flows)


def test_flows_involving_from_and_to():
    assert len(topology.flows_involving("LAB_C3", "from")) == 4
    assert len(topology.flows_involving("LAB_C3", "to")) == 4
    assert len(topology.flows_involving("LAB_C3", "both")) == 8
    assert all(f.startswith("LAB_C3__TO__") for f in topology.flows_involving("LAB_C3", "from"))


def test_container_names_are_prefixed():
    assert topology.container("c1") == "syntraf-lab-c1"


def test_addressing_modes_and_ips():
    assert topology.SERVICES["server"] == "172.30.0.20"
    # c4 (STARLINK) est derrière le routeur NAT starlink-gw, sur son propre réseau
    assert topology.SERVICES["c4"] == "10.99.0.34" and topology.network_of("c4") == "syntraf_starlink_lan"
    assert topology.subnet_prefix("c4") == "10.99.0." and topology.subnet_prefix("c1") == "172.30.0."
    assert topology.FIXED == ("c1", "c2") and topology.DYNAMIC == ("c3", "c4", "c5")
    # c5 (LTE_5G) : derrière son propre routeur NAT, comme le CGNAT d'un opérateur mobile
    assert topology.SERVICES["c5"] == "10.98.0.35" and topology.network_of("c5") == "syntraf_mobile_lan"
    assert topology.subnet_prefix("c5") == "10.98.0." and topology.network_of("mobile-gw") == "syntraf_mobile_lan"
    assert topology.GATEWAY_OF == {"c4": "starlink-gw", "c5": "mobile-gw"}
    assert {"starlink-gw", "mobile-gw"} <= set(topology.FAULT_TARGETS)
    assert topology.RECOVERY_S == 2 * topology.INTERVAL + topology.WATCHDOG + 10 == 14


def test_c6_is_a_lab_node_but_not_a_lab_mesh_member():
    assert topology.SERVICES["c6"] == "172.30.0.37" and topology.network_of("c6") == "syntraf_lab"
    assert "c6" in topology.SYNTRAF_NODES and "c6" not in topology.CLIENTS
    assert topology.CLIENT_UID["c6"] == "LAB_C6"
    assert len(topology.expected_flows()) == 18 and not any("LAB_C6" in f for f in topology.expected_flows())


def test_win_flows_pair_the_vm_with_each_peer_both_ways():
    flows = topology.win_flows()
    assert len(flows) == 6 and len(set(flows)) == 6
    assert "LAB_C6__TO__W11_LAB__ON__DSCP0" in flows and "W11_LAB__TO__STARLINK__ON__DSCP0" in flows
    assert "LTE_5G__TO__W11_LAB__ON__DSCP0" in flows
    assert not set(flows) & set(topology.expected_flows())
    assert topology.WIN_VM_IP == "192.168.3.142" and topology.LAN_HOST_IP == "192.168.3.41"


def test_cold_start_restarts_every_node_it_stops():
    """S10 arrête tous les nœuds SYNTRAF : chacun doit être relancé (c6 restait arrêté)."""
    groups = topology.cold_start_groups()
    started = [s for g in groups for s in g]
    assert sorted(started) == sorted(topology.SYNTRAF_NODES) and len(started) == len(set(started))
    assert groups[0] == ("server",) + topology.FIXED and groups[1] == topology.DYNAMIC
