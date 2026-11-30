"""Lot 19 : trois défauts de débit de lib/st_conf_validation.py (suspects S011 à S013 du registre, trouvés par
test_props_generation.py).

- S011 : BANDWIDTH + PACKET_SIZE + PACKET_PER_SECOND ensemble écrasaient le débit en silence. L'API et l'interface
  refusent maintenant cette combinaison (message par champ) ; une configuration déjà écrite avec elle se charge comme
  avant, avec un avertissement.
- S012 : « 1G » (« 1g », « 1.5G ») était ramené à 100k en silence.
- S013 : valider deux fois un groupe faisait dériver BANDWIDTH (100K devenait 99408).

Dernier test : les configurations saines génèrent exactement les mêmes flux qu'avant les corrections (empreinte figée
calculée avec le module d'avant). Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import copy
import hashlib
import json
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_conf_validation as v
    from lib import st_mesh_group_ops as ops
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


def cfg_of(*groups, profiles=()):
    cfg = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": "15000-15100"}, "GLOBAL": {},
           "MESH_GROUP": [dict({"DSCP": "0", "INTERVAL": "1"}, **g) for g in groups],
           "SERVER_CLIENT": [{"UID": u, "IP_ADDRESS": ip, "MESH_GROUP_UID_LIST": [g["UID"] for g in groups]}
                             for u, ip in (("NODE_A", "10.0.0.1"), ("NODE_B", "10.0.0.2"), ("NODE_C", "10.0.0.3"))]}
    if profiles:
        cfg["IPERF3_PROFILE"] = [dict(p) for p in profiles]
    return cfg


def validated(cfg):
    cfg = copy.deepcopy(cfg)
    assert v.validate_group(cfg, "MESH_GROUP")
    return cfg


def connectors(cfg):
    generated, _ = v.generate_client_config_mesh(copy.deepcopy(cfg), {})
    return [e for node in generated.values() for e in (node.get("CONNECTORS") or {}).values()]


# ------------------------------------------------------------------------------------------------------------ S012

@pytest.mark.parametrize("text, bits", [("1G", 1e9), ("1g", 1e9), ("1.5G", 1.5e9), ("2.5g", 2.5e9), ("100K", 1e5),
                                        ("1.5M", 1.5e6), ("800000", 8e5)])
def test_bandwidth_accepts_the_giga_suffix_like_kilo_and_mega(text, bits):
    assert v.validate_bandwidth(text) == bits
    assert v.get_bandwidth_bytes(text) == bits / 8


@pytest.mark.parametrize("text", ["1G", "1g", "1.5G"])
def test_a_giga_bandwidth_is_kept_and_sent_to_iperf3_as_written(text):
    # iperf3 -b accepte les suffixes K, M et G (majuscules ou minuscules) : la valeur lui est passée telle quelle
    cfg = validated(cfg_of({"UID": "GRP1", "PACKET_SIZE": "1400", "BANDWIDTH": text}))
    group = cfg["MESH_GROUP"][0]
    assert group["BANDWIDTH"] == text
    assert group["PACKET_PER_SECOND"] == int(v.validate_bandwidth(text) / 8 / 1400)
    assert {e["BANDWIDTH"] for e in connectors(cfg)} == {text}


def test_the_form_check_accepts_giga_too():
    assert "BANDWIDTH" not in ops.field_errors({"BANDWIDTH": "1G", "DSCP": "0", "PACKET_SIZE": "1400", "INTERVAL": "1"})
    assert "BANDWIDTH" in ops.field_errors({"BANDWIDTH": "1T", "DSCP": "0", "PACKET_SIZE": "1400", "INTERVAL": "1"})


# ------------------------------------------------------------------------------------------------------------ S013

SHAPES = [{"PACKET_SIZE": "218", "BANDWIDTH": "100K"}, {"PACKET_SIZE": "218", "PACKET_PER_SECOND": "57"},
          {"BANDWIDTH": "100K", "PACKET_PER_SECOND": "57"}, {"PACKET_SIZE": "1000", "BANDWIDTH": "64K"},
          {"BANDWIDTH": "1M", "PACKET_PER_SECOND": "333"}, {"PACKET_SIZE": "1400", "BANDWIDTH": "1.5G"},
          {"PACKET_SIZE": "16", "PACKET_PER_SECOND": "50000"}, {"BANDWIDTH": "2M", "PACKET_PER_SECOND": "700"},
          {"PACKET_SIZE": "100", "BANDWIDTH": "1.5K"}]


def test_revalidating_a_validated_group_does_not_drift():
    once = validated(cfg_of({"UID": "GRP1", "PACKET_SIZE": "218", "BANDWIDTH": "100K"}))
    twice = validated(once)
    assert once["MESH_GROUP"][0]["BANDWIDTH"] == "100K"
    assert twice["MESH_GROUP"][0]["BANDWIDTH"] == "100K"  # avant : 99408 (218 octets x 57 paquets/s x 8)
    assert twice["MESH_GROUP"] == once["MESH_GROUP"]


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: "+".join(sorted(s)) + str(sorted(s.values())))
def test_validation_is_idempotent(shape):
    once = validated(cfg_of({"UID": "GRP1", **shape}))
    twice = validated(once)
    assert twice["MESH_GROUP"] == once["MESH_GROUP"]
    assert connectors(twice) == connectors(once)


def test_validation_is_idempotent_on_generated_configurations():
    props = pytest.importorskip("test_props_generation")
    from hypothesis import given

    @props.PROPS
    @given(props.configs())
    def check(raw):
        once = validated(raw)
        assert validated(once)["MESH_GROUP"] == once["MESH_GROUP"]

    check()


# ------------------------------------------------------------------------------------------------------------ S011

def test_a_configuration_already_written_with_the_three_parameters_still_loads_with_a_warning(caplog):
    cfg = cfg_of({"UID": "GRP1", "IPERF3_PROFILE": "RATE", "PACKET_SIZE": "64", "PACKET_PER_SECOND": "100"},
                 profiles=[{"UID": "RATE", "BANDWIDTH": "500K"}])
    with caplog.at_level(logging.WARNING, logger="syntraf.lib.st_conf_validation"):
        out = validated(cfg)
    # comportement d'avant conservé : la taille et le rythme gagnent, le débit est recalculé (64 x 100 x 8)
    assert out["MESH_GROUP"][0]["BANDWIDTH"] == "51200"
    assert any("TOO MANY PARAMETERS" in r.getMessage() and r.levelno == logging.WARNING for r in caplog.records)
    assert {e["BANDWIDTH"] for e in connectors(out)} == {"51200"}


def test_three_coherent_parameters_overwrite_nothing_and_raise_no_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="syntraf.lib.st_conf_validation"):
        out = validated(cfg_of({"UID": "GRP1", "PACKET_SIZE": "100", "BANDWIDTH": "80K", "PACKET_PER_SECOND": "100"}))
    assert out["MESH_GROUP"][0]["BANDWIDTH"] == "80K"
    assert not [r for r in caplog.records if "TOO MANY" in r.getMessage()]


class FakeClient:
    status = "CONNECTED"


def make_state(tmp_path, raw):
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(raw))
    live = toml.loads(path.read_text())
    assert v.validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = v.generate_client_config_mesh(live, generated)
    return {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
            "_dict_by_group_of_generated_tuple_for_map": tuples,
            "dict_of_clients": {u: FakeClient() for u in ("NODE_A", "NODE_B", "NODE_C")},
            "dict_of_commands_for_network_clients": {}, "dynamic_uids": set()}


def raw_config(**extra):
    """Un fichier écrit à la main : des profils qui portent PACKET_PER_SECOND (l'interface ne l'écrit jamais)."""
    cfg = cfg_of({"UID": "PLAIN", "BANDWIDTH": "100K", "PACKET_SIZE": "218"},
                 {"UID": "BYRATE", "IPERF3_PROFILE": "PPS_ONLY", "PACKET_SIZE": "200"},
                 {"UID": "LEGACY", "IPERF3_PROFILE": "RATE", "PACKET_SIZE": "64", "PACKET_PER_SECOND": "100"},
                 profiles=[{"UID": "PPS_ONLY", "PACKET_PER_SECOND": 100, "DSCP": "46"},
                           {"UID": "RATE", "BANDWIDTH": "500K"},
                           {"UID": "DSCP_ONLY", "DSCP": "10"}])
    cfg.update(extra)
    return cfg


@pytest.fixture
def state(tmp_path):
    return make_state(tmp_path, raw_config())


def disk(state):
    return Path(state["config_file_path"]).read_bytes()


FORM = {"BANDWIDTH": "", "DSCP": "0", "PACKET_SIZE": "", "INTERVAL": "1"}


def test_a_group_form_that_adds_bandwidth_to_a_profile_with_packets_per_second_is_refused(state):
    before = disk(state)
    values = dict(FORM, BANDWIDTH="400K", PACKET_SIZE="200", IPERF3_PROFILE="PPS_ONLY")
    values["DSCP"] = ""  # fixé par le profil
    with pytest.raises(ops.OpError) as err:
        ops.update(state, "BYRATE", values, actor="x")
    assert err.value.status == 400
    assert set(err.value.fields) == {"BANDWIDTH", "PACKET_SIZE"}
    for message in err.value.fields.values():
        assert message.startswith("Too many rate parameters") and "'BYRATE'" in message
    assert disk(state) == before  # rien d'écrit


def test_a_new_group_with_the_three_parameters_is_refused(state):
    values = dict(FORM, UID="NEWGRP", BANDWIDTH="400K", PACKET_SIZE="200", IPERF3_PROFILE="PPS_ONLY", DSCP="")
    with pytest.raises(ops.OpError) as err:
        ops.create(state, values, actor="x")
    assert err.value.status == 400 and "BANDWIDTH" in err.value.fields and "PACKET_SIZE" in err.value.fields


def test_a_profile_edit_that_makes_a_group_use_the_three_parameters_is_refused(state):
    before = disk(state)
    # PACKET_SIZE de BYRATE (200) + PACKET_PER_SECOND du fichier (profil sans le débit) : ajouter un débit au profil...
    raw = toml.loads(before.decode())
    raw["MESH_GROUP"][1]["PACKET_PER_SECOND"] = "100"
    raw["MESH_GROUP"][1]["IPERF3_PROFILE"] = "DSCP_ONLY"
    Path(state["config_file_path"]).write_text(toml.dumps(raw))
    before = disk(state)
    with pytest.raises(ops.OpError) as err:
        ops.update_profile(state, "DSCP_ONLY", {"DSCP": "10", "BANDWIDTH": "300K"}, actor="x")
    assert err.value.status == 400 and list(err.value.fields) == ["BANDWIDTH"]
    assert "'BYRATE'" in err.value.fields["BANDWIDTH"]
    assert disk(state) == before


def test_the_two_parameter_forms_still_work(state):
    ops.update(state, "PLAIN", dict(FORM, BANDWIDTH="200K", PACKET_SIZE="218"), actor="x")
    ops.update_profile(state, "DSCP_ONLY", {"DSCP": "10", "BANDWIDTH": "300K"}, actor="x")
    assert next(g for g in state["config"]["MESH_GROUP"] if g["UID"] == "PLAIN")["BANDWIDTH"] == "200K"


def test_an_existing_combination_does_not_block_unrelated_changes_and_can_be_fixed(state):
    # « LEGACY » (profil RATE + taille + rythme) était déjà dans le fichier : le serveur l'a chargé, il reste modifiable
    ops.update(state, "PLAIN", dict(FORM, BANDWIDTH="150K", PACKET_SIZE="218"), actor="x")
    ops.update_profile(state, "DSCP_ONLY", {"DSCP": "12"}, actor="x")
    ops.set_disabled(state, "BYRATE", True, "x")
    ops.update_profile(state, "RATE", {"BANDWIDTH": "500K", "DSCP": "8"}, actor="x")  # même triplet : toléré
    # le corriger : le formulaire retire PACKET_PER_SECOND du groupe
    ops.update(state, "LEGACY", dict(FORM, BANDWIDTH="", PACKET_SIZE="64", DSCP="", IPERF3_PROFILE="RATE"), actor="x")
    old = next(g for g in toml.load(state["config_file_path"])["MESH_GROUP"] if g["UID"] == "LEGACY")
    assert "PACKET_PER_SECOND" not in old


def test_an_existing_combination_changed_to_another_one_is_refused(state):
    # le profil RATE passe de 500K à 600K : la combinaison d'« LEGACY » change de valeurs, c'est une modification
    with pytest.raises(ops.OpError) as err:
        ops.update_profile(state, "RATE", {"BANDWIDTH": "600K"}, actor="x")
    assert err.value.status == 400 and "'LEGACY'" in err.value.fields["BANDWIDTH"]


def test_the_refusal_messages_are_translated():
    fr = json.loads((Path(__file__).resolve().parents[2] / "lib/webui/static/i18n/fr.json").read_text("utf-8"))
    key = ("Too many rate parameters in mesh group(s) {0}: bandwidth, packet size and packets per second are all set, "
           "directly or by a profile. Keep two of the three, the third is calculated")
    assert fr[key].startswith("Trop de paramètres de débit") and "{0}" in fr[key]


# ------------------------------------------------------------------------------------ configurations saines : inchangées

def healthy_grid():
    """Configurations saines (deux paramètres sur trois, sans G) : trois sondes, un ou deux groupes, des profils."""
    sizes, rates, pps = ("64", "218", "1000", "1400"), ("64K", "100K", "1M", "1.5M", "2500K", "800000", "5m", "300k"), \
        ("50", "100", "333", "500")
    cells = []
    for size in sizes:
        cells += [{"PACKET_SIZE": size, "BANDWIDTH": r} for r in rates]
        cells += [{"PACKET_SIZE": size, "PACKET_PER_SECOND": p} for p in pps]
    cells += [{"BANDWIDTH": r, "PACKET_PER_SECOND": p} for r in rates for p in pps]
    out = []
    for i, cell in enumerate(cells):
        out.append(cfg_of({"UID": "GRP1", **cell, "DSCP": ("0", "10", "46")[i % 3], "INTERVAL": ("1", "2", "1.5")[i % 3]}))
    # profils : le groupe garde ce que le profil laisse libre
    for profile, own in (({"BANDWIDTH": "500K"}, {"PACKET_SIZE": "218"}), ({"PACKET_SIZE": "500", "DSCP": "34"}, {"BANDWIDTH": "1M"}),
                         ({"PACKET_SIZE": "500"}, {"PACKET_PER_SECOND": "100"}), ({"BANDWIDTH": "2M"}, {"PACKET_PER_SECOND": "250"}),
                         ({"INTERVAL": "3", "DSCP": "26"}, {"PACKET_SIZE": "300", "BANDWIDTH": "700K"}), ({}, {"PACKET_SIZE": "64", "BANDWIDTH": "64K"})):
        out.append(cfg_of({"UID": "GRP1", "IPERF3_PROFILE": "P0", **own}, {"UID": "GRP2", "PACKET_SIZE": "218", "BANDWIDTH": "100K",
                                                                         "TOPOLOGY": "HUB_SPOKE", "HUBS": ["NODE_A"]},
                          profiles=[{"UID": "P0", **profile}]))
    # valeurs invalides remplacées par les défauts, et groupes refusés
    for bad in ("abc", "", "-5K", "0", "1e3", "inf", "12x"):
        out.append(cfg_of({"UID": "GRP1", "PACKET_SIZE": "218", "BANDWIDTH": bad}))
    out.append(cfg_of({"UID": "GRP1", "PACKET_SIZE": "7", "BANDWIDTH": "100K"}))
    out.append(cfg_of({"UID": "GRP1", "BANDWIDTH": "100K", "PACKET_PER_SECOND": "0"}))
    out.append(cfg_of({"UID": "GRP1", "BANDWIDTH": "100K"}))
    return out


def snapshot(module, raw):
    """Ce que le serveur fait de la configuration : groupes validés et flux générés (paramètres iperf3 compris)."""
    cfg = copy.deepcopy(raw)
    ok = module.validate_group(cfg, "MESH_GROUP")
    flows = None
    if ok:
        generated, _ = module.generate_client_config_mesh(cfg, {})
        flows = {uid: {kind: sorted(map(repr, (node.get(kind) or {}).items())) for kind in ("LISTENERS", "CONNECTORS")}
                 for uid, node in sorted(generated.items())}
    return {"ok": ok, "groups": cfg["MESH_GROUP"], "flows": flows}


def digest(snapshots):
    return hashlib.sha256(json.dumps(snapshots, sort_keys=True, default=str).encode()).hexdigest()


# Empreinte calculée avec lib/st_conf_validation.py d'avant le lot 19 (git show HEAD, 2026-11-30)
HEALTHY_GRID_SIZE = 96
HEALTHY_GRID_DIGEST = "77cdc49d99ae3abfec6d9467fd30fce3a71da2a5c29b8955966a82c3b127168b"


def test_healthy_configurations_generate_exactly_the_same_flows_as_before():
    logging.disable(logging.CRITICAL)
    try:
        grid = healthy_grid()
        got = [snapshot(v, raw) for raw in grid]
    finally:
        logging.disable(logging.NOTSET)
    assert (len(grid), digest(got)) == (HEALTHY_GRID_SIZE, HEALTHY_GRID_DIGEST)
