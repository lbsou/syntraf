"""Flux désactivés (lib/st_disabled_flows.py) : modèle des règles, différence disable / enable, paires retenues."""
import datetime as dt
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_topology  # noqa: E402
from lib.st_disabled_flows import RuleError, apply_change, clean, cut, rule  # noqa: E402

NOW = dt.datetime(2026, 12, 3, 14, 5, tzinfo=dt.timezone.utc)


def config_two_groups(nat=()):
    return {"MESH_GROUP": [{"UID": "VOIX"}, {"UID": "DATA"}],
            "SERVER_CLIENT": [dict({"UID": u, "MESH_GROUP_UID_LIST": ["VOIX", "DATA"]},
                                   **({"BEHIND_NAT": True} if u in nat else {})) for u in ("A", "B", "C")]}


def group(cfg, uid):
    return next(g for g in cfg["MESH_GROUP"] if g["UID"] == uid)


def change(cfg, action, directions, groups=("VOIX",), actor="admin", **extra):
    values = dict({"A": "A", "B": "B", "MESH_GROUPS": list(groups), "ACTION": action, "DIRECTIONS": directions},
                  **extra)
    if action == "disable":
        values.setdefault("REASON", "FULL_SEGMENTATION")
    return apply_change(cfg, values, actor, NOW)


def test_disable_adds_tests_and_enable_removes_only_the_listed_ones():
    cfg = config_two_groups()
    assert change(cfg, "disable", {"A>B": ["echo", "iperf3-udp"]}, ("VOIX", "DATA")) == ["VOIX", "DATA"]
    change(cfg, "disable", {"A>B": ["iperf3-tcp"]}, ("DATA",), actor="bob", REASON="MAINTENANCE")
    change(cfg, "enable", {"A>B": ["echo"]}, ("VOIX", "DATA"))
    assert cut(group(cfg, "VOIX"), "A", "B") == {"iperf3-udp"}
    assert cut(group(cfg, "DATA"), "A", "B") == {"iperf3-udp", "iperf3-tcp"}
    r = rule(group(cfg, "DATA"), "A", "B")
    assert (r["REASON"], r["BY"], r["AT"]) == ("MAINTENANCE", "bob", "2026-12-03T14:05:00Z")
    assert cut(group(cfg, "VOIX"), "B", "A") == frozenset()
    assert rule(group(cfg, "VOIX"), "B", "A") is None


def test_both_directions_make_two_entries_in_display_order():
    cfg = config_two_groups()
    change(cfg, "disable", {"A>B": ["iperf3-tcp", "echo"], "B>A": ["iperf3-udp"]}, COMMENT=" FW-12 ")
    entries = group(cfg, "VOIX")["DISABLED_FLOWS"]
    assert [(e["SRC"], e["DST"], e["TESTS"]) for e in entries] == [("A", "B", ["echo", "iperf3-tcp"]),
                                                                 ("B", "A", ["iperf3-udp"])]
    assert entries[0]["COMMENT"] == "FW-12"


def test_an_entry_left_empty_is_removed_and_the_key_too():
    cfg = config_two_groups()
    change(cfg, "disable", {"A>B": ["echo", "iperf3-udp"]})
    change(cfg, "enable", {"A>B": ["echo", "iperf3-udp", "iperf3-tcp"]})
    assert "DISABLED_FLOWS" not in group(cfg, "VOIX")


def test_other_needs_a_comment():
    cfg = config_two_groups()
    with pytest.raises(RuleError) as e:
        change(cfg, "disable", {"A>B": ["echo"]}, REASON="OTHER", COMMENT="  ")
    assert set(e.value.fields) == {"COMMENT"}
    with pytest.raises(RuleError) as e:
        change(cfg, "disable", {"A>B": ["echo"]}, COMMENT="x" * 301)
    assert set(e.value.fields) == {"COMMENT"}
    assert "DISABLED_FLOWS" not in group(cfg, "VOIX")


@pytest.mark.parametrize("values, field", [
    ({"DIRECTIONS": {"A>B": ["ping"]}}, "DIRECTIONS"),
    ({"DIRECTIONS": {"A>C": ["echo"]}}, "DIRECTIONS"),
    ({"DIRECTIONS": {}}, "DIRECTIONS"),
    ({"REASON": "X"}, "REASON"),
    ({"MESH_GROUPS": ["NOPE"]}, "MESH_GROUPS"),
    ({"MESH_GROUPS": []}, "MESH_GROUPS"),
    ({"B": "A", "DIRECTIONS": {"A>A": ["echo"]}}, "B"),
    ({"ACTION": "toggle"}, "ACTION"),
])
def test_invalid_requests_are_refused_per_field(values, field):
    cfg = config_two_groups()
    base = {"A": "A", "B": "B", "MESH_GROUPS": ["VOIX"], "ACTION": "disable", "DIRECTIONS": {"A>B": ["echo"]},
            "REASON": "FULL_SEGMENTATION"}
    with pytest.raises(RuleError) as e:
        apply_change(cfg, dict(base, **values), "admin", NOW)
    assert field in e.value.fields


def test_a_non_member_is_refused_and_nothing_is_written():
    cfg = config_two_groups()
    cfg["SERVER_CLIENT"][1]["MESH_GROUP_UID_LIST"] = ["VOIX"]          # B hors de DATA
    with pytest.raises(RuleError) as e:
        change(cfg, "disable", {"A>B": ["echo"]}, ("VOIX", "DATA"))
    assert "MESH_GROUPS" in e.value.fields
    assert "DISABLED_FLOWS" not in group(cfg, "VOIX")                  # aucune écriture partielle


def test_nat_pair_cutting_udp_from_the_nat_side_cuts_both_ways():
    cfg = config_two_groups(nat=("A",))
    change(cfg, "disable", {"A>B": ["iperf3-udp"]})
    assert "iperf3-udp" in cut(group(cfg, "VOIX"), "A", "B")
    assert "iperf3-udp" in cut(group(cfg, "VOIX"), "B", "A")
    with pytest.raises(RuleError) as e:
        change(cfg, "enable", {"B>A": ["iperf3-udp"]})                   # B→A dépend de A→B
    assert "DIRECTIONS" in e.value.fields
    change(cfg, "enable", {"A>B": ["iperf3-udp"]})
    assert "DISABLED_FLOWS" not in group(cfg, "VOIX")


def test_nat_pair_return_direction_alone_can_be_cut():
    cfg = config_two_groups(nat=("A",))
    change(cfg, "disable", {"B>A": ["iperf3-udp"]})
    assert cut(group(cfg, "VOIX"), "A", "B") == frozenset()
    assert cut(group(cfg, "VOIX"), "B", "A") == {"iperf3-udp"}


def test_echo_towards_the_nat_side_is_refused():
    cfg = config_two_groups(nat=("A",))
    with pytest.raises(RuleError) as e:
        change(cfg, "disable", {"B>A": ["echo"]})
    assert "DIRECTIONS" in e.value.fields


def test_clean_drops_invalid_entries_from_a_hand_written_config(caplog):
    g = {"UID": "VOIX", "DISABLED_FLOWS": [
        {"SRC": "A", "DST": "B", "TESTS": ["echo"], "REASON": "FULL_SEGMENTATION"},
        {"SRC": "A", "TESTS": ["echo"], "REASON": "FULL_SEGMENTATION"},
        "texte",
        {"SRC": "B", "DST": "A", "TESTS": [], "REASON": "FULL_SEGMENTATION"},
        {"SRC": "B", "DST": "A", "TESTS": ["echo"], "REASON": "OTHER"},
        {"SRC": "A", "DST": "B", "TESTS": ["iperf3-tcp"], "REASON": "MAINTENANCE"},   # doublon du sens A→B
    ]}
    with caplog.at_level(logging.WARNING):
        clean(g, logging.getLogger("test"))
    assert g["DISABLED_FLOWS"] == [{"SRC": "A", "DST": "B", "TESTS": ["echo"], "REASON": "FULL_SEGMENTATION"}]
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 5
    assert cut(g, "A", "B") == {"echo"}


def test_clean_removes_a_list_left_empty_and_tolerates_a_non_list():
    g = {"UID": "VOIX", "DISABLED_FLOWS": [{"SRC": "A"}]}
    clean(g, logging.getLogger("test"))
    assert "DISABLED_FLOWS" not in g
    g = {"UID": "VOIX", "DISABLED_FLOWS": "x"}
    clean(g, logging.getLogger("test"))
    assert "DISABLED_FLOWS" not in g and cut(g, "A", "B") == frozenset()


def test_selected_pairs_match_the_generation():
    cfg = {"MESH_GROUP": [{"UID": "G"}, {"UID": "H", "TOPOLOGY": "HUB_SPOKE", "HUBS": ["A"]},
                          {"UID": "OFF", "DISABLED": True}],
           "SERVER_CLIENT": [
               {"UID": "A", "MESH_GROUP_UID_LIST": ["G", "H", "OFF"], "EXCLUDED_CLIENT_UID": {"G": ["D"]}},
               {"UID": "B", "MESH_GROUP_UID_LIST": ["G", "H", "OFF"]},
               {"UID": "C", "MESH_GROUP_UID_LIST": ["G", "H"], "PAUSED": True},
               {"UID": "D", "MESH_GROUP_UID_LIST": ["G", "H"]}]}
    assert st_topology.selected_pairs(cfg) == {("G", "A", "B"), ("G", "B", "D"), ("H", "A", "B"), ("H", "A", "D")}


def test_map_state_lists_the_rules_of_the_selected_pairs_with_what_still_runs():
    from lib.st_disabled_flows import map_state
    cfg = {"MESH_GROUP": [{"UID": "VOIX", "DISABLED_FLOWS": [
        {"SRC": "A", "DST": "B", "TESTS": ["echo", "iperf3-udp"], "REASON": "FULL_SEGMENTATION", "BY": "admin",
         "AT": "2026-12-03T14:05:00Z"},
        {"SRC": "B", "DST": "A", "TESTS": ["iperf3-tcp"], "REASON": "MAINTENANCE"},
        {"SRC": "A", "DST": "Z", "TESTS": ["echo"], "REASON": "MAINTENANCE"}]}],      # Z n'est pas membre
           "SERVER_CLIENT": [{"UID": u, "MESH_GROUP_UID_LIST": ["VOIX"]} for u in ("A", "B")]}
    # ancienne sonde A : le flux A→B et l'echo de A vers B tournent encore
    generated = {"A": {"CONNECTORS": {"k": {"UID_CLIENT": "A", "UID_SERVER": "B", "MESH_GROUP": "VOIX"}}}}
    flows = [{"MESH_GROUP": "VOIX", "CLIENT": "A", "SERVER": "B"}]
    state = map_state(cfg, generated, flows)
    assert set(state) == {("VOIX", "A", "B"), ("VOIX", "B", "A")}
    ab = state[("VOIX", "A", "B")]
    assert (ab["tests"], ab["reason"], ab["by"], ab["at"], ab["comment"]) == (
        ["echo", "iperf3-udp"], "FULL_SEGMENTATION", "admin", "2026-12-03T14:05:00Z", "")
    assert ab["pending"] == ["echo", "iperf3-udp"]
    assert state[("VOIX", "B", "A")]["pending"] == []                    # TCP : appliqué par le serveur
    assert map_state(cfg, {}, [])[("VOIX", "A", "B")]["pending"] == []    # sonde à jour : rien ne tourne plus


def test_a_malformed_entry_read_from_disk_does_not_break_a_change():
    cfg = config_two_groups()
    group(cfg, "VOIX")["DISABLED_FLOWS"] = [{"SRC": "A", "DST": "B", "TESTS": 5, "REASON": "MAINTENANCE"},
                                           {"SRC": "B", "DST": "A", "TESTS": "echo", "REASON": "MAINTENANCE"}]
    change(cfg, "disable", {"A>B": ["echo"], "B>A": ["iperf3-tcp"]})
    assert cut(group(cfg, "VOIX"), "A", "B") == {"echo"}
    assert rule(group(cfg, "VOIX"), "B", "A")["TESTS"] == ["iperf3-tcp"]


def test_rename_follows_the_probe_in_every_rule():
    from lib.st_disabled_flows import rename
    cfg = config_two_groups()
    change(cfg, "disable", {"A>B": ["echo"], "B>A": ["iperf3-tcp"]}, ("VOIX", "DATA"))
    rename(cfg, "A", "A2")
    for g in ("VOIX", "DATA"):
        assert cut(group(cfg, g), "A2", "B") == {"echo"} and cut(group(cfg, g), "B", "A2") == {"iperf3-tcp"}
        assert cut(group(cfg, g), "A", "B") == frozenset()
