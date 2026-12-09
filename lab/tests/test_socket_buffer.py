"""Tampon UDP d'iperf3 réglable par mesh group (SOCKET_BUFFER) : iperf3 -w, appliqué aux deux bouts.

Un tampon de socket trop petit fait perdre des datagrammes dans le poste qui reçoit (lib/st_local_loss.py). Vide :
le défaut du système. Attention (source d'iperf3, iperf_udp_buffercheck) : un tampon plus grand que ce que le système
accorde fait ÉCHOUER le flux ; Linux accorde au plus 2 × net.core.rmem_max."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_conf_validation as v  # noqa: E402
from lib import st_local_loss as ll  # noqa: E402


def test_valid_socket_buffers():
    for text in ("4096", "512K", "512k", "2M", "16M"):
        assert v.validate_socket_buffer(text), text
    for text in ("", "100", "17M", "1.5M", "abc", "2G", "-1", "2 M", None, True, 524288.0):
        assert not v.validate_socket_buffer(text), text


def test_socket_buffer_bytes_use_binary_units_like_iperf3():
    assert v.socket_buffer_bytes("512K") == 524288
    assert v.socket_buffer_bytes("2M") == 2 * 1024 * 1024
    assert v.socket_buffer_bytes("8192") == 8192
    assert v.socket_buffer_bytes("bad") is None


def test_the_mesh_group_keeps_a_valid_buffer_and_drops_an_invalid_one():
    good = {"UID": "grp1", "DSCP": "0", "BANDWIDTH": "1M", "PACKET_SIZE": "1200", "INTERVAL": "1",
            "SOCKET_BUFFER": "1M"}
    bad = dict(good, UID="grp2", SOCKET_BUFFER="-x")
    assert v.validate_group({"MESH_GROUP": [good, bad]}, "MESH_GROUP") is True
    assert good["SOCKET_BUFFER"] == "1M"
    assert "SOCKET_BUFFER" not in bad


def test_a_profile_brings_its_buffer():
    group = {"UID": "grp1", "IPERF3_PROFILE": "P"}
    v.explode_profile(group, {"IPERF3_PROFILE": [{"UID": "P", "BANDWIDTH": "1M", "SOCKET_BUFFER": "512K"}]})
    assert group["SOCKET_BUFFER"] == "512K"


def test_the_form_accepts_an_empty_buffer_and_refuses_a_bad_one():
    from lib import st_mesh_group_ops as ops
    values = {"UID": "grp1", "BANDWIDTH": "1M", "DSCP": "0", "PACKET_SIZE": "1200", "INTERVAL": "1"}
    assert ops.field_errors(dict(values, SOCKET_BUFFER="")) == {}
    assert ops.field_errors(values) == {}
    assert "SOCKET_BUFFER" in ops.field_errors(dict(values, SOCKET_BUFFER="lots"))
    assert ops.field_errors(dict(values, SOCKET_BUFFER="2M")) == {}


def connector(**extra):
    from lib.st_obj_mesh import st_obj_mesh
    return st_obj_mesh(syntraf_instance_type="CONNECTOR", UID_CLIENT="A", UID_SERVER="B", DESTINATION_ADDRESS="10.0.0.2",
                       PORT=5201, INTERVAL="1", BANDWIDTH="1M", DSCP="0", MESH_GROUP="G", PACKET_SIZE="1200",
                       PACKET_PACING=1000, BIDIR=False, **extra)


def test_a_connector_without_buffer_is_unchanged_and_one_with_a_buffer_restarts():
    plain, empty, sized = connector(), connector(SOCKET_BUFFER=""), connector(SOCKET_BUFFER="1M")
    assert plain.hash == empty.hash  # mise à jour du serveur : aucun connecteur relancé
    assert "SOCKET_BUFFER" not in plain.asdict() and "SOCKET_BUFFER" not in empty.asdict()
    assert sized.asdict()["SOCKET_BUFFER"] == "1M" and sized.hash != plain.hash


def test_the_connector_passes_a_valid_buffer_to_iperf3_only():
    from lib import st_iperf
    assert st_iperf.socket_buffer_args({"SOCKET_BUFFER": "1M"}) == ["-w", "1M"]
    assert st_iperf.socket_buffer_args({"SOCKET_BUFFER": "--logfile=/tmp/x"}) == []
    assert st_iperf.socket_buffer_args({}) == []


def test_the_generated_connectors_carry_the_buffer_of_their_group():
    from lib import st_conf_validation
    group = {"UID": "G", "BANDWIDTH": "1M", "DSCP": "0", "PACKET_SIZE": "1200", "INTERVAL": "1", "PACKET_PACING": 1000,
             "SOCKET_BUFFER": "1M"}
    assert st_conf_validation.connector_socket_buffer(group) == {"SOCKET_BUFFER": "1M"}
    assert st_conf_validation.connector_socket_buffer(dict(group, SOCKET_BUFFER="")) == {}
    assert st_conf_validation.connector_socket_buffer({"UID": "G"}) == {}


# ------------------------------------------------------------------------- diagnostic : tampon refusé

def test_the_largest_buffer_a_probe_takes_part_in():
    generated = {"W1": {"CONNECTORS": {"c": {"UID_SERVER": "A", "SOCKET_BUFFER": "512K"}}},
                 "A": {"CONNECTORS": {"c": {"UID_SERVER": "W1", "SOCKET_BUFFER": "2M"},
                                      "d": {"UID_SERVER": "B", "SOCKET_BUFFER": "8M"}}}}
    assert ll.wanted_buffer(generated, "W1") == 2 * 1024 * 1024
    assert ll.wanted_buffer(generated, "B") == 8 * 1024 * 1024
    assert ll.wanted_buffer({}, "W1") is None


def linux(rmax=212992):
    return {"os": "linux", "span_s": 600, "ports": {}, "rcvbuf_max": rmax, "totals": {}}


def test_a_buffer_above_what_linux_grants_fails_the_check():
    status, detail, action = ll.assess(linux(), {}, wanted_buffer=2 * 1024 * 1024)
    assert status == "fail"
    assert "2097152" in detail and "425984" in detail
    assert "net.core.rmem_max" in action


def test_a_buffer_within_what_linux_grants_is_fine():
    assert ll.assess(linux(), {}, wanted_buffer=400_000)[0] == "ok"
    assert ll.assess(linux(rmax=None), {}, wanted_buffer=8 * 1024 * 1024)[0] == "ok"  # plafond inconnu


# ------------------------------------------------------------------------------------------------- API

import pytest  # noqa: E402

try:
    from test_webui_api import env  # noqa: F401,E402 - fixture du serveur de test
except (ImportError, SystemExit, pytest.skip.Exception):
    pass


@pytest.fixture
def api_env(request):
    try:
        import test_webui_api  # noqa: F401
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return request.getfixturevalue("env")


def test_the_api_saves_the_buffer_and_the_connectors_carry_it(api_env):
    c = api_env["client"]
    r = c.put("/api/v1/mesh-groups/GROUP1", json={"BANDWIDTH": "50K", "DSCP": "0", "PACKET_SIZE": "100",
                                                  "INTERVAL": "1", "SOCKET_BUFFER": "lots"})
    assert r.status_code == 400 and "SOCKET_BUFFER" in r.json["error"]["fields"]
    r = c.put("/api/v1/mesh-groups/GROUP1", json={"BANDWIDTH": "50K", "DSCP": "0", "PACKET_SIZE": "100",
                                                  "INTERVAL": "1", "SOCKET_BUFFER": "1M"})
    assert r.status_code == 200, r.json
    assert c.get("/api/v1/mesh-groups/GROUP1").json["SOCKET_BUFFER"] == "1M"
    generated = api_env["app"].config["_dict_by_node_generated_config"]
    buffers = {cn.get("SOCKET_BUFFER") for cfg in generated.values()
               for cn in (cfg.get("CONNECTORS") or {}).values() if cn.get("MESH_GROUP") == "GROUP1"}
    assert buffers == {"1M"}
    r = c.put("/api/v1/mesh-groups/GROUP1", json={"BANDWIDTH": "50K", "DSCP": "0", "PACKET_SIZE": "100",
                                                  "INTERVAL": "1", "SOCKET_BUFFER": ""})
    assert r.status_code == 200 and "SOCKET_BUFFER" not in c.get("/api/v1/mesh-groups/GROUP1").json


def test_a_buffer_written_as_an_integer_by_hand_is_kept():
    assert v.socket_buffer_bytes(524288) == 524288
    group = {"UID": "grp1", "DSCP": "0", "BANDWIDTH": "1M", "PACKET_SIZE": "1200", "INTERVAL": "1",
             "SOCKET_BUFFER": 524288}
    assert v.validate_group({"MESH_GROUP": [group]}, "MESH_GROUP") is True
    assert group["SOCKET_BUFFER"] == "524288"
