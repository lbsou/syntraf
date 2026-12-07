"""Cibles externes de bout en bout dans le lab (labctl up ; aucune autre session sur le lab).

Services « hors maillage » montés pour l'essai : un répondeur STUN et DNS dans le conteneur de LAB_C2, un iperf3 -s
dans celui du serveur ; HTTP et TCP connect visent l'interface web du serveur. Instances synchronisées sur LAB_MESH,
toutes les 30 s (IPERF3 : 5 min, deux sondes réparties). Vérifie la grille (même créneau, horloge alignée), les séries
dans VictoriaMetrics (route d'historique), l'iperf3 sans « busy », puis une panne (perte de tout le trafic de LAB_C1
vers LAB_C2) : l'alerte de la cible STUN s'ouvre et se referme au retour.
"""
import json
import time
import urllib.error
import urllib.request

import pytest

from lablib import docker, faults, topology

pytestmark = pytest.mark.docker

BASE = "http://127.0.0.1:18080/api/v1"
TOKEN_NAME = "e2e-targets"
SERVER_IP, C2_IP = topology.SERVICES["server"], topology.SERVICES["c2"]
IPERF_PORT = 5299
GROUP = "LAB_MESH"
MARK = "syntraf-e2e-responder"

RESPONDER = r'''
import socket, struct, threading  # syntraf-e2e-responder
def stun():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 3478))
    while True:
        q, (ip, port) = s.recvfrom(512)
        if len(q) < 20: continue
        x = bytes(a ^ b for a, b in zip(socket.inet_aton(ip), struct.pack("!I", 0x2112A442)))
        attr = struct.pack("!HHBBH", 0x0020, 8, 0, 1, port ^ 0x2112) + x
        s.sendto(struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + q[8:20] + attr, (ip, port))
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 53))
    while True:
        q, addr = s.recvfrom(512)
        end = q.index(b"\0", 12) + 5
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
        s.sendto(q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:end] + answer, addr)
threading.Thread(target=stun, daemon=True).start()
dns()
'''

FAST = {"EVERY": "30s", "SYNCHRONIZED": True, "MESH_GROUP_UID_LIST": [GROUP]}
INSTANCES = [
    dict(FAST, UID="E2E_PING", TYPE="PING", PARAMS={"HOST": SERVER_IP, "COUNT": 5}),
    dict(FAST, UID="E2E_TCP", TYPE="TCP_CONNECT", PARAMS={"HOST": SERVER_IP, "PORT": 5000}),
    dict(FAST, UID="E2E_HTTP", TYPE="HTTP", EVERY="1m", PARAMS={"URL": f"http://{SERVER_IP}:5000/", "EXPECT_STATUS": "200-499"}),
    dict(FAST, UID="E2E_DNS", TYPE="DNS", PARAMS={"NAME": "e2e.lab.test", "SERVER": C2_IP, "EXPECT": "192.0.2.1"}),
    dict(FAST, UID="E2E_STUN", TYPE="STUN", PARAMS={"HOST": C2_IP, "PORT": 3478, "COUNT": 5}),
]
IPERF = {"UID": "E2E_IPERF3", "TYPE": "IPERF3", "EVERY": "5m", "CLIENT_UID_LIST": ["LAB_C1", "LAB_C2"],
         "PARAMS": {"HOST": SERVER_IP, "PORT": IPERF_PORT, "PROTOCOL": "UDP", "DIRECTION": "both", "DURATION_S": 3,
                    "BANDWIDTH": "1M"}}
UIDS = [i["UID"] for i in INSTANCES] + [IPERF["UID"]]


def _server_py(code):
    return docker.exec_("server", ["sh", "-c", f'cd /app && python -c "{code}"'], timeout=60).stdout.strip()


@pytest.fixture(scope="module")
def api():
    token = _server_py("from lib.webui.st_auth import AccessStore; "
                       f"print(AccessStore('/etc/syntraf/config.toml.access.json').create_token('{TOKEN_NAME}'))")

    def call(method, path, body=None):
        req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"null")
    yield call
    _server_py("from lib.webui.st_auth import AccessStore; "
               f"AccessStore('/etc/syntraf/config.toml.access.json').revoke_token('{TOKEN_NAME}')")


def _clean(api):
    for uid in UIDS:
        api("DELETE", f"/config/targets/{uid}")
    docker.exec_("c2", ["pkill", "-f", MARK], check=False)
    docker.exec_("server", ["pkill", "-f", f"iperf3 -s -D -p {IPERF_PORT}"], check=False)


@pytest.fixture(scope="module")
def lab(api):
    status, clients = api("GET", "/clients")
    if status != 200 or not clients:
        pytest.skip("lab non démarré")
    _clean(api)                                     # restes d'un essai interrompu
    try:
        docker.run(["exec", "-d", topology.container("c2"), "python3", "-c", RESPONDER])
        docker.exec_("server", ["iperf3", "-s", "-D", "-p", str(IPERF_PORT)])
        for body in INSTANCES + [IPERF]:
            status, answer = api("POST", "/config/targets", body)
            assert status == 201, answer
        yield api
    finally:
        _clean(api)
        faults.heal("c1")


def wait_for(predicate, timeout_s, every_s=5):
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(every_s)
    return predicate()


def cells_of(api, uid):
    _, grid = api("GET", "/targets/status")
    return {k.split("|", 1)[1]: c for k, c in grid["cells"].items() if k.startswith(uid + "|")}


def test_synchronized_targets_run_aligned_on_every_probe(lab):
    probes = [c["uid"] for c in lab("GET", "/clients")[1]]

    def settled():
        out = {}
        for inst in INSTANCES:
            cells = cells_of(lab, inst["UID"])
            done = [c for c in cells.values() if c.get("fields")]
            if len(done) < len(probes) or len({c["fields"].get("SLOT") for c in done}) != 1:
                return None
            out[inst["UID"]] = cells
        return out
    result = wait_for(settled, 240)
    assert result, {i["UID"]: cells_of(lab, i["UID"]) for i in INSTANCES}
    for uid, cells in result.items():
        for probe, c in cells.items():
            assert c["state"] in ("ok", "warn"), (uid, probe, c)
            assert c["fields"]["ALIGNED"] == 1 and c["fields"]["CLOCK_BOUND_MS"] < 50, (uid, probe, c["fields"])
    assert result["E2E_DNS"]["LAB_C1"]["fields"]["MATCH"] == 1
    assert result["E2E_STUN"]["LAB_C1"]["detail"]["public_ip"]


def test_results_reach_victoriametrics(lab):
    def series():
        status, h = lab("GET", "/targets/E2E_PING/history?client=LAB_C1")
        return status == 200 and any(s["metric"] == "RTT_MS" and s["values"] for s in h["series"]) and h
    assert wait_for(series, 120), lab("GET", "/targets/E2E_PING/history?client=LAB_C1")


def test_iperf3_probes_take_turns_without_busy(lab):
    def done():
        cells = cells_of(lab, "E2E_IPERF3")
        return len([c for c in cells.values() if c.get("fields")]) == 2 and cells
    cells = wait_for(done, 420, every_s=10)
    assert cells, cells_of(lab, "E2E_IPERF3")
    for probe in ("LAB_C1", "LAB_C2"):
        c = cells[probe]
        assert c["fields"]["FAILED"] == 0, c
        assert c["fields"]["UP_BITRATE_MBPS"] > 0.5 and c["fields"]["DOWN_BITRATE_MBPS"] > 0.5, c["fields"]
        assert c["detail"]["attempts"] == 2, c["detail"]                # un essai par sens : jamais « busy »
    assert cells["LAB_C1"]["fields"]["SLOT"] != cells["LAB_C2"]["fields"]["SLOT"]   # réparties sur l'intervalle


def test_an_outage_opens_then_closes_a_target_alert(lab):
    def alert():
        _, a = lab("GET", "/alerts")
        return next((x for x in a["open"] if x.get("KIND") == "target" and x.get("TARGET") == "E2E_STUN"
                     and x.get("SERVER") == "LAB_C1"), None)
    assert alert() is None
    faults.cut("c1", "drop", to="c2")
    try:
        opened = wait_for(alert, 4 * 30 + 30)
        assert opened and opened["METRIC"] in ("FAILED", "LOSS_PCT"), opened
    finally:
        faults.heal("c1")
    assert wait_for(lambda: alert() is None, 4 * 30 + 30), alert()
