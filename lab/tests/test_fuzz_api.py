"""Fuzz de l'API web /api/v1 (hypothesis, graine fixe) : jamais de 500, jamais de configuration invalide ni d'état
modifié par un refus, aucun secret dans un message d'erreur. Tourne dans l'image du lab (comme test_webui_api.py)."""
import copy
import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

try:
    import toml
    import test_webui_api as base
    from lib import st_toml
    from lib.st_conf_validation import validate_group
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

SECRET = "S3CR3T-token-value-0123456789"
FUZZ = settings(max_examples=30, deadline=None, derandomize=True, database=None,
                suppress_health_check=list(HealthCheck))

FIELDS = ["UID", "NEW_UID", "NAME", "BANDWIDTH", "DSCP", "PACKET_SIZE", "INTERVAL", "TOPOLOGY", "HUBS", "DISABLED",
          "IP_ADDRESS", "IP_MODE", "MESH_GROUP_UID_LIST", "DESCRIPTION", "EXTRA_ADDRESSES", "BEHIND_NAT", "MAX_BANDWIDTH",
          "DEPLOYMENT_GROUP", "ENABLED", "FORCED", "CLIENTS", "GROUPS", "FORCE", "TOKEN", "CONFIRM_NEW_KEY", "SOURCE",
          "DESTINATION", "CLIENT", "NAMES", "DAYS", "URL", "PEM", "KEY", "COMMON_NAME", "MESH_LISTENERS_PORT_RANGE",
          "BASELINE_SENSITIVITY", "LOGDIR", "PORT", "HOST", "TARGET", "TARGET_PORT", "START", "END", "ADDRESSES",
          "PROFILE", "IPERF3_PROFILE", "PARALLEL", "DURATION", "REVERSE", "PROTOCOL", "WINDOW", "TIMEOUT", "CODEC"]
SCALARS = st.one_of(
    st.none(), st.booleans(), st.integers(), st.sampled_from([0, 1, 65535, 65536, -1, 2 ** 64, 10 ** 400]),
    st.floats(allow_nan=True, allow_infinity=True), st.text(max_size=40),
    st.sampled_from(["", " ", "x" * 5000, "a\x00b", "a\nb", "‮", "\U0001F600", "\ud800", "10.0.0.0/33", "300.1.1.1",
                     "::1", "1.2.3.4/0", "100K", "1G", "-5", "15000-14000", "0-65536", "true", "null", "NODE_A", "GROUP1",
                     "../../etc", "a" * 300, "[\"x\"]", "2026-13-45", "0000-00-00", "²", "٣", "１２", "①", "{}", "[]", "9" * 40]))
JSON = st.recursive(SCALARS, lambda c: st.one_of(st.lists(c, max_size=4),
                                                 st.dictionaries(st.sampled_from(FIELDS) | st.text(max_size=8), c,
                                                                 max_size=4)), max_leaves=12)
BODIES = st.one_of(JSON, st.dictionaries(st.sampled_from(FIELDS), JSON, max_size=8))

ROUTES = [  # (méthode, chemin) : routes d'écriture
    ("POST", "/mesh-groups"), ("PUT", "/mesh-groups/GROUP1"), ("PATCH", "/mesh-groups/GROUP1"),
    ("POST", "/mesh-groups/GROUP1/duplicate"), ("POST", "/config/clients"), ("PUT", "/config/clients/NODE_A"),
    ("POST", "/config/clients/NODE_A/rename"), ("PUT", "/config/clients/NODE_A/addresses"),
    ("POST", "/clients/NODE_A/pause"), ("POST", "/updates"), ("PUT", "/config/global"), ("PUT", "/config/server"),
    ("POST", "/config/tokens"), ("POST", "/config/tokens/T1/reveal"), ("POST", "/config/profiles"),
    ("PUT", "/config/profiles/P1"), ("POST", "/config/tcp_tests"), ("PUT", "/config/tcp_tests/TT1"),
    ("POST", "/config/tcp_tests/TT1/run"), ("POST", "/config/maintenance"), ("PUT", "/config/maintenance/M1"),
    ("POST", "/config/databases/test"), ("POST", "/grafana/test"), ("POST", "/auth/users"),
    ("PUT", "/auth/users/alice"), ("POST", "/auth/tokens"),
    ("PUT", "/config/grafana"), ("PUT", "/config/syslog"), ("PUT", "/config/logging"), ("POST", "/paths"),
    ("POST", "/reachability"), ("POST", "/clients/pending/NODE_Z/approve"), ("POST", "/config/databases"),
    ("PUT", "/config/databases/DB1"), ("POST", "/certificates/webui/request"), ("POST", "/certificates/webui/install"),
    ("POST", "/config/clients/NODE_A/secure"), ("POST", "/config/clients/NODE_A/rotate-token"),
]
ROUTE_IDS = [m + " " + p for m, p in ROUTES]


VALID = {  # corps acceptés par les routes d'écriture : le fuzz en altère un ou deux champs
    "/mesh-groups": {"UID": "NEWGRP", "BANDWIDTH": "50K", "DSCP": "0", "PACKET_SIZE": "100", "INTERVAL": "1"},
    "/mesh-groups/GROUP1": {"BANDWIDTH": "120K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"},
    "/config/clients": {"UID": "NODE_C", "IP_ADDRESS": "10.0.0.3", "MESH_GROUP_UID_LIST": ["GROUP1"]},
    "/config/clients/NODE_A": {"IP_ADDRESS": "10.0.0.9", "MESH_GROUP_UID_LIST": ["GROUP1", "SPARE"],
                               "DESCRIPTION": "d"},
    "/config/clients/NODE_A/rename": {"NEW_UID": "NODE_AA"},
    "/config/clients/NODE_A/addresses": {"EXTRA_ADDRESSES": ["192.168.1.0/24"], "IP_ADDRESS": "10.0.0.1"},
    "/updates": {"CLIENTS": ["NODE_A"], "FORCE": True},
    "/config/global": {"WATCHDOG_CHECK_RATE": "5", "INTERNAL_NETWORKS": "10.0.0.0/8", "LATENCY": True},
    "/config/server": {"MESH_LISTENERS_PORT_RANGE": "15000-15200", "SERVER_PORT": "6531"},
    "/config/tokens": {"NAME": "T2"},
    "/config/profiles": {"UID": "P2", "BANDWIDTH": "1M", "CODEC": "G711"},
    "/config/profiles/P1": {"BANDWIDTH": "1M", "DSCP": "46"},
    "/config/tcp_tests": {"UID": "TT2", "MESH_GROUP": "GROUP1", "EVERY": "15m", "DURATION": "10"},
    "/config/tcp_tests/TT1": {"MESH_GROUP": "GROUP1", "EVERY": "1h"},
    "/config/maintenance": {"UID": "MAINT1", "TARGET_TYPE": "node", "TARGET": "NODE_A", "MODE": "weekly",
                            "DAYS": ["mon"], "FROM": "01:00", "TO": "02:00"},
    "/config/maintenance/M1": {"TARGET_TYPE": "node", "TARGET": "NODE_A", "MODE": "once",
                               "START": "2026-12-01T01:00", "END": "2026-12-01T02:00"},
    "/config/grafana": {"URL": "http://g.example:3000", "FOLDER": "F", "TOKEN": "x", "VERIFY_TLS": True},
    "/config/syslog": {"SYSLOG_HOST": "10.1.1.1", "SYSLOG_PORT": "514", "SYSLOG_PROTOCOL": "udp"},
    "/config/logging": {"LOG_LEVEL": "INFO", "LOG_FORWARD_LEVEL": "WARNING", "LOG_MAX_SIZE_PER_FILE_MB": "10",
                        "LOG_FILE_TO_KEEP": "5", "LOG_RETENTION_DAYS": "30"},
    "/paths": {"SOURCE": "NODE_A", "DESTINATION": "NODE_B"},
    "/reachability": {"CLIENT": "NODE_A"},
    "/clients/pending/NODE_Z/approve": {"IP_ADDRESS": "10.0.0.7"},
    "/config/databases": {"DB_UID": "DB2", "DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "10.0.0.5", "DB_PORT": "8428"},
    "/config/databases/test": {"DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "127.0.0.1", "DB_PORT": "1"},
    "/auth/users": {"NAME": "bobby", "PASSWORD": "a-long-enough-pw"},
    "/auth/users/alice": {"PASSWORD": "another-long-pw-1"},
    "/auth/tokens": {"NAME": "ci"},
    "/config/databases/DB1": {"DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "10.0.0.5", "DB_PORT": "8428"},
    "/certificates/webui/request": {"COMMON_NAME": "syntraf.example", "COUNTRY": "CA"},
    "/certificates/webui/install": {"PEM": "x"},
}


@st.composite
def mutated(draw, route):
    body = dict(VALID.get(route, {}))
    for _ in range(draw(st.integers(1, 2))):
        key = draw(st.sampled_from(sorted(body) + ["UNKNOWN_FIELD"] if body else FIELDS))
        if draw(st.integers(0, 5)) == 0:
            body.pop(key, None)
        else:
            body[key] = draw(JSON)
    return body


@pytest.fixture(autouse=True)
def _data_dir(tmp_path_factory, monkeypatch):
    """Les registres des traces (paths.json, reachability.json) s'écrivent dans le dossier de données : un dossier jetable."""
    from lib import st_paths, st_reach
    from lib.st_global import DefaultValues
    monkeypatch.setattr(DefaultValues, "SYNTRAF_DATA_DIR", tmp_path_factory.mktemp("data"))
    monkeypatch.setattr(st_paths, "_STORE", [])
    monkeypatch.setattr(st_reach, "_STORE", [])
    yield
    # Un PUT /config/syslog valide configure le renvoi syslog du module (état global) : sans remise à zéro, les tests
    # suivants (test_webui_api.py::test_syslog_api) trouvaient un renvoi actif
    from lib import st_syslog
    st_syslog.FORWARDER.configure(st_syslog.Settings.from_global({}))


def make_env(tmp):
    tmp = Path(tmp)
    logdir = tmp / "logs"
    logdir.mkdir()
    (logdir / "syntraf.log").write_text(" 2026-11-21 10:00:00 - INFO - a (f,1) - hello\n")
    disk = copy.deepcopy(base.DISK)
    disk["GLOBAL"] = {"LOGDIR": str(logdir)}
    disk["SERVER"]["TOKEN"] = {"T1": SECRET}
    disk["IPERF3_PROFILE"] = [{"UID": "P1", "PROTOCOL": "UDP"}]
    path = tmp / "config.toml"
    path.write_text(toml.dumps(disk))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = base.generate_client_config_mesh(live, generated)
    clients = {"NODE_A": base.FakeClient("CONNECTED"), "NODE_B": base.FakeClient("DISCONNECTED")}
    app = base.create_app([base.FakeThread("SERVER", "SERVER")], {}, generated, tuples, {}, live, str(path),
                          [base.FakeDb()], {}, clients)
    app.config["TESTING"] = True
    app.config["PROPAGATE_EXCEPTIONS"] = False  # une exception doit apparaître comme un 500, pas remonter
    from lib.webui import st_auth
    st_auth.store_of(app).add_user("alice", "a-long-enough-password")
    client = app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + st_auth.store_of(app).create_token("tests")
    return client, app, path


def snapshot(app, path):
    return path.read_text(), copy.deepcopy(app.config["config"]), copy.deepcopy(app.config["_dict_by_node_generated_config"])


def check_response(r, secret_ok=False, outbound=False):
    # 502 : un test de connexion sortante (Grafana, base de données) qui échoue, avec son message
    assert r.status_code < 500 or (outbound and r.status_code == 502), (r.status_code, r.get_data(as_text=True)[:300])
    if not secret_ok:
        assert SECRET not in r.get_data(as_text=True)
    if r.status_code >= 400 and r.is_json:
        assert r.json["error"]["message"]


def check_disk(path):
    cfg = st_toml.loads(path.read_text())  # doit se relire
    assert validate_group(copy.deepcopy(cfg), "MESH_GROUP")


@pytest.mark.parametrize("method,route", ROUTES, ids=ROUTE_IDS)
@FUZZ
@given(data=st.data(), dry=st.booleans())
def test_write_routes_never_500_nor_corrupt(method, route, data, dry):
    body = data.draw(st.one_of(BODIES, mutated(route)))
    with tempfile.TemporaryDirectory() as tmp:
        client, app, path = make_env(tmp)
        before = snapshot(app, path)
        r = client.open("/api/v1" + route + ("?dry_run=1" if dry else ""), method=method, json=body)
        check_response(r, secret_ok=route.endswith("/reveal"), outbound=route.endswith("/test"))
        if isinstance(body, dict) and isinstance(body.get("PASSWORD"), str) and len(body["PASSWORD"]) >= 8:
            assert body["PASSWORD"] not in r.get_data(as_text=True)
        check_disk(path)
        if r.status_code >= 400 or dry:
            assert snapshot(app, path) == before


QTEXT = st.one_of(st.text(max_size=30), st.sampled_from(
    ["", "nan", "inf", "-inf", "1e999", "-1e999", "1e18", "-1e18", "0", "-1", "abc", "99999999999999999999999", "9" * 400,
     "15m", "99999999999999999m", "0001-01-01", "9999-12-31T23:59:59Z", "2026-13-01", "٣m", "1.5", "0x10", "a\x00",
     "‮", "NODE_A", "GROUP1", "../x", "*", "(", "[", "\\"]))
READS = [("/topology/live", ["mesh_group", "at"]), ("/topology/timeline", ["from", "to", "mesh_group"]),
         ("/logs/search", ["nodes", "types", "level", "q", "since", "until", "limit", "format"]),
         ("/logs/syslog.log", ["lines", "level", "q", "download"]), ("/logs/syntraf.log", ["lines", "level", "q"]),
         ("/paths", ["source", "destination", "both", "limit"]), ("/reachability", ["client", "limit"]),
         ("/paths/x", []), ("/reachability/x", []), ("/mesh-groups/x", []), ("/config/clients/x", []),
         ("/config/clients/NODE_A/addresses", []), ("/alerts", []), ("/audit", ["limit"]), ("/config/versions/abc", []),
         ("/config/versions/1/diff", ["to"]), ("/databases", ["refresh"]),
         ("/status", []), ("/clients", [])]


_READ_ENV = []


@pytest.fixture
def read_env(tmp_path):
    _READ_ENV[:] = []
    client, app, path = make_env(tmp_path)
    _READ_ENV[:] = [(client, app, path), snapshot(app, path)]


@pytest.mark.parametrize("route,params", READS, ids=[r for r, _ in READS])
@FUZZ
@given(data=st.data())
def test_read_routes_never_500(route, params, data, read_env):
    query = {k: data.draw(QTEXT) for k in data.draw(st.lists(st.sampled_from(params), max_size=4))} if params else {}
    client, app, path = _READ_ENV[0]
    r = client.get("/api/v1" + route, query_string=query)
    check_response(r)
    assert snapshot(app, path) == _READ_ENV[1]


# ------------------------------------------------------------------------------ régressions déterministes (B030+)

@pytest.mark.parametrize("url", [
    "/topology/live?at=inf", "/topology/live?at=1e999", "/topology/timeline?from=inf",
    "/topology/timeline?from=1e999&to=5", "/topology/timeline?from=5&to=-inf",
    "/paths?limit=abc", "/paths?limit=inf", "/reachability?limit=abc", "/reachability?limit=1e999",
    "/logs/search?since=99999999999999999m", "/logs/search?until=99999999999d"])
def test_regression_hostile_query_values_are_a_400_not_a_500(url, tmp_path):
    client, app, path = make_env(tmp_path)
    r = client.get("/api/v1" + url)
    assert r.status_code == 400, (r.status_code, r.get_data(as_text=True)[:200])
    assert r.json["error"]["message"]


@pytest.mark.parametrize("method,url,body", [
    ("POST", "/config/clients", {"UID": "NODE_C", "IP_ADDRESS": "10.0.0.3", "MESH_GROUP_UID_LIST": False}),
    ("POST", "/config/clients", {"UID": "NODE_C", "IP_ADDRESS": "10.0.0.3", "MESH_GROUP_UID_LIST": 5}),
    ("PUT", "/config/clients/NODE_A", {"IP_ADDRESS": "10.0.0.9", "MESH_GROUP_UID_LIST": True}),
    ("PUT", "/config/clients/NODE_A/addresses", {"EXTRA_ADDRESSES": 5}),
    ("POST", "/updates", {"CLIENTS": True}),
    ("POST", "/updates", {"GROUPS": 5})])
def test_regression_list_field_of_the_wrong_type_is_a_400(method, url, body, tmp_path):
    client, app, path = make_env(tmp_path)
    before = snapshot(app, path)
    r = client.open("/api/v1" + url, method=method, json=body)
    assert r.status_code == 400, (r.status_code, r.get_data(as_text=True)[:200])
    assert r.json["error"]["message"]
    assert snapshot(app, path) == before


@pytest.mark.parametrize("method,url,body", [("POST", "/config/tokens", {"NAME": "T2"}),
                                             ("DELETE", "/config/tokens/T1", None)])
def test_regression_dry_run_does_not_touch_the_live_tokens(method, url, body, tmp_path):
    """Le dry_run partageait le dictionnaire des jetons de la configuration en mémoire : il créait ou révoquait le jeton
    pour l'authentification des sondes alors que rien n'était écrit."""
    client, app, path = make_env(tmp_path)
    assert client.post("/api/v1/config/tokens", json={"NAME": "T9"}).status_code == 201  # T1 n'est plus le dernier
    tokens = copy.deepcopy(app.config["config"]["SERVER"]["TOKEN"])
    r = client.open("/api/v1" + url + "?dry_run=1", method=method, json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert app.config["config"]["SERVER"]["TOKEN"] == tokens


@pytest.mark.parametrize("method,url", [("POST", "/auth/users"), ("PUT", "/auth/users/alice"), ("POST", "/auth/tokens"),
                                        ("POST", "/grafana/test"), ("POST", "/config/databases/test")])
@pytest.mark.parametrize("body", [[1], "x", 5, True, None])
def test_regression_json_body_that_is_not_an_object_is_refused_cleanly(method, url, body, tmp_path):
    from lib.webui import st_auth
    client, app, path = make_env(tmp_path)
    r = client.open("/api/v1" + url, method=method, json=body)
    assert r.status_code in (400, 502), (r.status_code, r.get_data(as_text=True)[:200])
    assert r.json["error"]["message"]


@pytest.mark.parametrize("password", ["\ud800" * 12, ["abcdef"] * 3, 123456789012345])
def test_regression_password_must_be_text_that_can_be_stored(password, tmp_path):
    from lib.webui import st_auth
    client, app, path = make_env(tmp_path)
    for method, url, body in (("POST", "/auth/users", {"NAME": "bobby", "PASSWORD": password}),
                              ("PUT", "/auth/users/alice", {"PASSWORD": password})):
        r = client.open("/api/v1" + url, method=method, json=body)
        assert r.status_code == 400, (url, r.status_code, r.get_data(as_text=True)[:200])
    assert "bobby" not in [u["NAME"] for u in st_auth.store_of(app).users()]
    assert st_auth.store_of(app).check_password("alice", "a-long-enough-password")


@pytest.mark.parametrize("method,url,key,value", [
    ("PUT", "/config/logging", "LOG_FILE_TO_KEEP", "²"),
    ("PUT", "/config/logging", "LOG_MAX_SIZE_PER_FILE_MB", "²"),
    ("PUT", "/config/logging", "LOG_RETENTION_DAYS", "²"),
    ("PUT", "/config/server", "SERVER_PORT", "²"),
    ("PUT", "/config/syslog", "SYSLOG_PORT", "²"),
    ("POST", "/config/databases", "DB_PORT", "²"),
    ("POST", "/config/tcp_tests", "DURATION", "²"),
    ("PUT", "/config/global", "LATENCY_PORT", "²"),
    ("POST", "/config/maintenance", "DAYS", 5),
    ("POST", "/config/maintenance", "DAYS", True),
    ("POST", "/mesh-groups", "BANDWIDTH", "5"),
    ("POST", "/mesh-groups", "BANDWIDTH", 5)])
def test_regression_numeric_field_values_that_crash_the_validators(method, url, key, value, tmp_path):
    """'²'.isdigit() est vrai mais int('²') échoue ; une charge de 5 bit/s donne 0 paquet par seconde (division par zéro)."""
    client, app, path = make_env(tmp_path)
    before = snapshot(app, path)
    body = dict(VALID[url], **{key: value})
    r = client.open("/api/v1" + url, method=method, json=body)
    assert 400 <= r.status_code < 500, (r.status_code, r.get_data(as_text=True)[:200])
    assert r.json["error"]["message"]
    assert snapshot(app, path) == before
