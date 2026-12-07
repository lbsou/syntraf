"""Cibles externes : configuration et API (lib/st_mesh_group_ops.py, lib/webui/st_api_v1.py)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import toml
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
    from lib.webui import create_app
    from test_webui_api import DISK, FakeClient, FakeDb, FakeThread
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

from lib import st_mesh_group_ops as ops  # noqa: E402


def make_env(tmp_path, extra_probes=0):
    logdir = tmp_path / "logs"
    logdir.mkdir()
    clients = list(DISK["SERVER_CLIENT"]) + [{"UID": f"P{i:02d}", "IP_ADDRESS": "0.0.0.0",
                                               "MESH_GROUP_UID_LIST": ["SPARE"]} for i in range(extra_probes)]
    disk = dict(DISK, GLOBAL={"LOGDIR": str(logdir)}, SERVER_CLIENT=clients)
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(disk))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    probes = {"NODE_A": FakeClient("CONNECTED"), "NODE_B": FakeClient("DISCONNECTED")}
    probes["NODE_A"].platform, probes["NODE_A"].target_types = "linux-x86_64", ["PING", "STUN", "HTTP", "DNS"]
    app = create_app([FakeThread("SERVER", "SERVER"), FakeThread("WEBUI", "WEBUI")], {}, generated, tuples, {},
                     live, str(path), [FakeDb()], {}, probes)
    app.config["TESTING"] = True
    from lib.webui import st_auth
    client = app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + st_auth.store_of(app).create_token("tests")
    return {"client": client, "path": path, "live": live, "probes": probes}


@pytest.fixture
def env(tmp_path):
    return make_env(tmp_path)


STUN = {"UID": "TEAMS", "TYPE": "STUN", "EVERY": "1m", "SYNCHRONIZED": True, "MESH_GROUP_UID_LIST": ["GROUP1"],
        "PARAMS": {"HOST": "worldaz.tr.teams.microsoft.com", "DSCP": "46"}}


def test_create_list_update_delete(env):
    c = env["client"]
    r = c.post("/api/v1/config/targets", json=STUN)
    assert r.status_code == 201 and r.json["uid"] == "TEAMS"
    written = toml.loads(env["path"].read_text())["TARGET"]
    assert written[0]["UID"] == "TEAMS" and written[0]["PARAMS"]["DSCP"] == 46
    assert [t["UID"] for t in env["live"]["TARGET"]] == ["TEAMS"]           # config vivante (receive, tick)
    assert c.get("/api/v1/config/targets").json[0]["SYNCHRONIZED"] is True
    assert c.get("/api/v1/audit").json[0]["action"] == "CREATE_TARGET"
    assert c.post("/api/v1/config/targets", json=STUN).status_code == 409
    r = c.put("/api/v1/config/targets/TEAMS", json=dict(STUN, EVERY="5m"))
    assert r.status_code == 200 and toml.loads(env["path"].read_text())["TARGET"][0]["EVERY"] == "5m"
    assert c.put("/api/v1/config/targets/NOPE", json=STUN).status_code == 404
    assert c.post("/api/v1/config/targets/TEAMS/run").status_code == 200
    assert c.post("/api/v1/config/targets/NOPE/run").status_code == 404
    assert c.delete("/api/v1/config/targets/TEAMS").status_code == 200
    assert toml.loads(env["path"].read_text()).get("TARGET", []) == [] and env["live"]["TARGET"] == []


def test_invalid_field_and_dry_run(env):
    c = env["client"]
    r = c.post("/api/v1/config/targets", json={"UID": "P", "TYPE": "PING", "EVERY": "1m",
                                               "MESH_GROUP_UID_LIST": ["GROUP1"], "PARAMS": {"HOST": "-c 9"}})
    assert r.status_code == 400 and "PARAMS.HOST" in r.json["error"]["fields"]
    before = env["path"].read_text()
    r = c.post("/api/v1/config/targets?dry_run=1", json=STUN)
    assert r.status_code == 200 and "TEAMS" in r.json["diff"] and env["path"].read_text() == before


def test_preview_skips_mnat_on_linux(env):
    r = env["client"].post("/api/v1/config/targets/preview",
                           json={"UID": "MN", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["GROUP1"]})
    assert r.status_code == 200
    assert r.json["runs_on"] == ["NODE_B"] and r.json["skipped"] == {"NODE_A": "Windows only"}
    assert r.json["load_warning"] is None


def test_preview_load_warning(tmp_path):
    c = make_env(tmp_path, extra_probes=20)["client"]
    r = c.post("/api/v1/config/targets/preview", json=dict(STUN, MESH_GROUP_UID_LIST=["SPARE"]))
    assert r.json["load_warning"] == "20 probes will query worldaz.tr.teams.microsoft.com in the same second"


def test_iperf3_spacing_and_traffic(tmp_path):
    c = make_env(tmp_path, extra_probes=40)["client"]
    body = {"UID": "IP", "TYPE": "IPERF3", "EVERY": "15m", "MESH_GROUP_UID_LIST": ["SPARE"],
            "PARAMS": {"HOST": "iperf.example.net", "PROTOCOL": "UDP", "DIRECTION": "both", "DURATION_S": "10"}}
    r = c.post("/api/v1/config/targets", json=body)
    assert r.status_code == 400 and r.json["error"]["fields"]["EVERY"] == "Too short for 40 probes: at least 1500 s"
    assert "EVERY" in c.post("/api/v1/config/targets/preview", json=body).json["errors"]
    three = dict(body, MESH_GROUP_UID_LIST=[], CLIENT_UID_LIST=["P00", "P01", "P02"], EVERY="1h",
                 PARAMS=dict(body["PARAMS"], BANDWIDTH="10M"))
    p = c.post("/api/v1/config/targets/preview", json=three).json
    assert p["traffic"] == "75 MB per pass, 1.8 GB per day"
    assert c.post("/api/v1/config/targets", json=three).status_code == 201
    other = dict(three, UID="IP2")
    assert "iperf.example.net:5201" in c.post("/api/v1/config/targets/preview", json=other).json["load_warning"]
    tcp = dict(three, UID="IP3", PARAMS={"HOST": "x.example.net", "PROTOCOL": "TCP"})
    assert c.post("/api/v1/config/targets/preview", json=tcp).json["traffic"] == "unlimited"


def test_types_status_and_openapi(env):
    c = env["client"]
    t = c.get("/api/v1/targets/types").json
    assert set(t["types"]) == {"PING", "TCP_CONNECT", "DNS", "HTTP", "STUN", "MNAT", "IPERF3"}
    assert len(t["templates"]) == 6 and t["types"]["STUN"]["params"][0]["name"] == "HOST"
    c.post("/api/v1/config/targets", json=STUN)
    s = c.get("/api/v1/targets/status").json
    assert s["targets"][0]["uid"] == "TEAMS" and "TEAMS|NODE_A" in s["cells"]
    assert c.get("/api/v1/targets/TEAMS/history?client=NODE_A").status_code in (200, 409, 503)
    assert c.get("/api/v1/targets/NOPE/history").status_code == 404
    paths = c.get("/api/v1/openapi.json").json["paths"]
    for route in ("/api/v1/config/targets", "/api/v1/config/targets/{uid}", "/api/v1/config/targets/{uid}/run",
                  "/api/v1/config/targets/preview", "/api/v1/targets/types", "/api/v1/targets/status",
                  "/api/v1/targets/{uid}/history"):
        assert route in paths, route


def test_target_is_a_live_section():
    assert "TARGET" in ops.LIVE_SECTIONS


def test_trace_path_to_target(env, tmp_path, monkeypatch):
    from lib import st_paths
    monkeypatch.setattr(st_paths, "_STORE", [st_paths.PathStore(tmp_path / "paths.json")])  # jamais le vrai carnet
    c = env["client"]
    c.post("/api/v1/config/targets", json=STUN)
    r = c.post("/api/v1/targets/TEAMS/trace", json={"client": "NODE_A"})
    assert r.status_code == 200 and r.json["source"] == "NODE_A" and r.json["destination"] == "TEAMS"
    assert r.json["target_address"] == "worldaz.tr.teams.microsoft.com"
    assert c.post("/api/v1/targets/TEAMS/trace", json={"client": "SPARE_X"}).status_code == 400   # pas attribuée
    assert c.post("/api/v1/targets/NOPE/trace", json={"client": "NODE_A"}).status_code == 404
    mnat = {"UID": "MN", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["GROUP1"]}
    c.post("/api/v1/config/targets", json=mnat)
    assert c.post("/api/v1/targets/MN/trace", json={"client": "NODE_A"}).status_code == 409        # pas d'hôte
    assert "/api/v1/targets/{uid}/trace" in c.get("/api/v1/openapi.json").json["paths"]


def test_deleting_or_renaming_a_probe_or_a_group_keeps_the_targets(env):   # relecture finale I1
    c = env["client"]
    assert c.post("/api/v1/config/targets", json=dict(STUN, CLIENT_UID_LIST=["NODE_B"],
                                                      MESH_GROUP_UID_LIST=["GROUP1", "SPARE"])).status_code == 201
    assert c.post("/api/v1/config/clients/NODE_B/rename", json={"NEW_UID": "NODE_Z"}).status_code == 200
    assert toml.loads(env["path"].read_text())["TARGET"][0]["CLIENT_UID_LIST"] == ["NODE_Z"]
    assert c.delete("/api/v1/config/clients/NODE_Z").status_code == 200
    written = toml.loads(env["path"].read_text())["TARGET"][0]
    assert written["CLIENT_UID_LIST"] == [] and env["live"]["TARGET"][0]["CLIENT_UID_LIST"] == []
    assert c.delete("/api/v1/mesh-groups/SPARE").status_code == 200   # décision 1-b : jamais refusé
    assert toml.loads(env["path"].read_text())["TARGET"][0]["MESH_GROUP_UID_LIST"] == ["GROUP1"]


def test_deleting_the_only_probe_of_a_target_leaves_it_without_probe(env):   # décision de l'utilisateur (1-b)
    c = env["client"]
    only = dict(STUN, UID="SOLO", CLIENT_UID_LIST=["NODE_B"], MESH_GROUP_UID_LIST=[])
    assert c.post("/api/v1/config/targets", json=only).status_code == 201
    assert c.delete("/api/v1/config/clients/NODE_B").status_code == 200
    solo = next(t for t in c.get("/api/v1/targets/status").json["targets"] if t["uid"] == "SOLO")
    assert solo["error"] is None and solo["no_probe"] is True


def test_preview_says_a_connected_old_probe_is_too_old(env):        # mineur reporté n° 3
    env["probes"]["NODE_A"].target_types = None                        # connectée, n'annonce pas TARGET_TYPES
    r = env["client"].post("/api/v1/config/targets/preview", json=dict(STUN, TYPE="PING", PARAMS={"HOST": "h"}))
    assert r.json["skipped"] == {"NODE_A": "Probe too old"} and r.json["runs_on"] == ["NODE_B"]


def test_deleting_the_last_target_leaves_no_empty_table(env):       # mineur reporté n° 13
    c = env["client"]
    assert c.post("/api/v1/config/targets", json=STUN).status_code == 201
    assert c.delete("/api/v1/config/targets/TEAMS").status_code == 200
    assert "TARGET" not in env["path"].read_text()


def test_two_stun_targets_cannot_hold_the_same_source_port_too_long(env):   # mineur reporté n° 11
    c = env["client"]
    long_train = dict(STUN, PARAMS={"SOURCE_PORT": 50010, "COUNT": 100, "SPACING_MS": 50})   # 5 s + attente
    assert c.post("/api/v1/config/targets", json=long_train).status_code == 201
    r = c.post("/api/v1/config/targets", json=dict(STUN, UID="TEAMS2", PARAMS={"SOURCE_PORT": 50010}))
    assert r.status_code == 400 and "TEAMS" in r.json["error"]["fields"]["PARAMS.SOURCE_PORT"]
    assert c.post("/api/v1/config/targets", json=dict(STUN, UID="TEAMS3", PARAMS={"SOURCE_PORT": 50011})
                  ).status_code == 201
