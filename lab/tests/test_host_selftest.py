"""Auto-test du poste d'une sonde (lib/st_host_selftest.py) : iperf3 UDP en boucle locale, au débit que la sonde
reçoit, avec le tampon par défaut puis un tampon agrandi. Une perte en boucle locale ne doit rien au réseau."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_host_selftest as hst  # noqa: E402


def client_json(packets=1000, lost=0, rcvbuf=212992, error=None):
    d = {"start": {"rcvbuf_actual": rcvbuf, "sndbuf_actual": rcvbuf},
         "end": {"sum_received": {"packets": packets, "lost_packets": lost, "lost_percent": 100.0 * lost / packets,
                                  "bits_per_second": 49_000_000.0, "sender": False},
                 "cpu_utilization_percent": {"host_total": 21.2, "remote_total": 7.4}}}
    if error:
        d = {"error": error}
    return json.dumps(d)


# ------------------------------------------------------------------------------------------------ sonde

def test_parse_reads_the_receiver_side():
    f = hst.parse_client(client_json(packets=2000, lost=20))
    assert f == {"PACKETS": 2000, "LOST": 20, "LOSS_PCT": 1.0, "BITRATE_MBPS": 49.0, "CPU_LOCAL": 21.2,
                 "CPU_REMOTE": 7.4, "RCVBUF_BYTES": 212992, "FAILED": 0}


def test_the_diagnosis_page_shows_only_fields_the_probe_sends():
    # c55a242 a retiré les hausses de compteurs (UDP_*) du résultat : la colonne « UDP buffer overflows » restait vide
    import re
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/diagnosis.html").read_text(encoding="utf-8")
    shown = set(re.findall(r'\bg\("([A-Z_]+)"\)', page))
    assert shown and shown <= set(hst.parse_client(client_json()))


def test_parse_falls_back_to_sum_for_an_older_iperf3():
    d = json.loads(client_json(packets=10, lost=1))
    d["end"]["sum"] = d["end"].pop("sum_received")
    assert hst.parse_client(json.dumps(d))["LOST"] == 1


def test_parse_failures():
    assert hst.parse_client(client_json(error="unable to connect"))["FAILED"] == 1
    assert hst.parse_client("not json")["FAILED"] == 1
    assert hst.parse_client(json.dumps({"end": {}}))["FAILED"] == 1
    assert hst.parse_client("[1, 2]")["FAILED"] == 1
    assert hst.parse_client(json.dumps({"end": []}))["FAILED"] == 1
    assert hst.parse_client(json.dumps({"end": [1]}))["FAILED"] == 1
    assert hst.parse_client(json.dumps({"end": {"sum": {"packets": "x"}}}))["FAILED"] == 1


def test_the_larger_buffer_stays_within_what_the_system_grants():
    assert hst.big_buffer(None) == hst.BIG_BUFFER  # mesure impossible
    assert hst.big_buffer(425984) == 425984  # Linux par défaut : 2 × rmem_max
    assert hst.big_buffer(64 * 1024 * 1024) == hst.BIG_BUFFER


def test_the_granted_buffer_is_measured_on_a_real_socket():
    granted = hst.granted_buffer(1024 * 1024)
    assert granted is None or granted >= 4096


def test_only_sane_commands_run():
    good = {"RUN_ID": "abc123", "RATE_BPS": 10_000_000, "LENGTH": 1400, "DURATION": 5}
    assert hst.command_problem(good) is None
    for bad in ({**good, "RATE_BPS": "1M; rm"}, {**good, "RATE_BPS": 10}, {**good, "LENGTH": 70000},
                {**good, "DURATION": 999}, {**good, "RUN_ID": "-w 9"}, None, {}):
        assert hst.command_problem(bad), bad


class FakeProc:
    def __init__(self, *a, **k):
        self.killed = False

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True

    def poll(self):
        return 0


def test_a_run_tries_both_buffers_and_sends_one_point(monkeypatch):
    calls = []

    def fake_run(args, **k):
        calls.append(args)
        lost = 30 if "-w" not in args else 0
        return SimpleNamespace(stdout=client_json(packets=3000, lost=lost), stderr="", returncode=0)
    monkeypatch.setattr(hst.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(hst.subprocess, "run", fake_run)
    monkeypatch.setattr(hst, "free_port", lambda: 5999)
    monkeypatch.setattr(hst, "_listening", lambda port: True)
    monkeypatch.setattr(hst.time, "sleep", lambda s: None)
    monkeypatch.setattr(hst, "granted_buffer", lambda wanted=0: 425984)
    sent = []
    hst._run({"GLOBAL": {"IPERF3_BINARY_PATH": "iperf3"}, "CLIENT": {"CLIENT_UID": "W1"}},
             {"RUN_ID": "r1", "RATE_BPS": 20_000_000, "LENGTH": 1200, "DURATION": 5}, [], lambda q, p: sent.append(p))
    assert len(calls) == 2
    assert calls[0][:3] == ["iperf3", "-c", "127.0.0.1"] and "-u" in calls[0] and "-w" not in calls[0]
    assert calls[1][calls[1].index("-w") + 1] == "425984"
    assert len(sent) == 1
    p = sent[0]
    assert p["measurement"] == "SYNTRAF_HOST_SELFTEST" and p["tags"] == {"SERVER": "W1", "CLIENT": "W1", "RUN_ID": "r1"}
    assert p["fields"]["LOSS_PCT"] == 1.0 and p["fields"]["LOSS_PCT_BIG"] == 0.0
    assert p["fields"]["BUFFER_BYTES"] == 425984 and p["fields"]["RATE_MBPS"] == 20.0 and p["fields"]["LENGTH"] == 1200
    assert not any(k.startswith("UDP_") for k in p["fields"])  # plus de hausses de compteurs : mis de côté


def test_a_run_that_cannot_start_iperf3_still_answers(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("iperf3")
    monkeypatch.setattr(hst.subprocess, "Popen", boom)
    monkeypatch.setattr(hst, "free_port", lambda: 5999)
    monkeypatch.setattr(hst.time, "sleep", lambda s: None)
    sent = []
    hst._run({"GLOBAL": {}, "CLIENT": {"CLIENT_UID": "W1"}},
             {"RUN_ID": "r1", "RATE_BPS": 20_000_000, "LENGTH": 1200, "DURATION": 5}, [], lambda q, p: sent.append(p))
    assert sent and sent[0]["fields"]["FAILED"] == 1


# ---------------------------------------------------------------------------------------------- serveur

def generated():
    return {"W1": {"CONNECTORS": {"c": {"UID_SERVER": "A", "BANDWIDTH": "100M", "PACKET_SIZE": "1400"}},
                   "LISTENERS": {"l1": {"UID_CLIENT": "A"}, "l2": {"UID_CLIENT": "B"}}},
            "A": {"CONNECTORS": {"c": {"UID_SERVER": "W1", "BANDWIDTH": "20M", "PACKET_SIZE": "1200"}}},
            "B": {"CONNECTORS": {"c": {"UID_SERVER": "W1", "BANDWIDTH": "10M", "PACKET_SIZE": "1200"},
                                 "d": {"UID_SERVER": "A", "BANDWIDTH": "500M", "PACKET_SIZE": "100"}}}}


def test_the_plan_is_what_the_probe_receives_with_a_margin():
    plan = hst.plan(generated(), "W1")
    assert plan == {"RATE_BPS": 45_000_000, "LENGTH": 1200}


def test_the_plan_has_a_floor_and_a_ceiling():
    assert hst.plan({}, "W1") == {"RATE_BPS": hst.MIN_RATE, "LENGTH": hst.DEFAULT_LENGTH}
    g = {"A": {"CONNECTORS": {"c": {"UID_SERVER": "W1", "BANDWIDTH": "9G", "PACKET_SIZE": "1400"}}}}
    assert hst.plan(g, "W1")["RATE_BPS"] == hst.MAX_RATE


def test_results_are_kept_per_probe_and_clear_the_pending_request():
    hst.PENDING.clear()
    hst.RESULTS.clear()
    hst.PENDING["W1"] = {"run_id": "r1", "requested_at": 100.0, "rate_mbps": 45.0, "length": 1200}
    point = {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "W1", "CLIENT": "W1", "RUN_ID": "r1"},
             "time": "2026-12-08T00:00:00+00:00", "fields": {"FAILED": 0, "LOSS_PCT": 0.0, "LOSS_PCT_BIG": 0.0,
                                                           "RATE_MBPS": 45.0, "LENGTH": 1200, "BUFFER_BYTES": 425984}}
    hst.record([{"measurement": "SYNTRAF"}, point])
    s = hst.status("W1", now=130.0)
    assert s["pending"] is None and s["result"]["run_id"] == "r1"
    point["time"] = "2026-12-09 04:32:16.111291+00:00"  # heure sérialisée par str() : ISO 8601 pour le navigateur
    hst.record([point])
    assert hst.status("W1", now=130.0)["result"]["time"] == "2026-12-09T04:32:16.111291+00:00"
    assert s["result"]["verdict"]["status"] == "ok"


def test_a_request_without_an_answer_times_out():
    hst.PENDING.clear()
    hst.RESULTS.clear()
    hst.PENDING["W1"] = {"run_id": "r1", "requested_at": 100.0, "rate_mbps": 45.0, "length": 1200}
    assert hst.status("W1", now=110.0)["pending"]["run_id"] == "r1"
    s = hst.status("W1", now=100.0 + hst.TIMEOUT_S + 1)
    assert s["pending"] is None and s["timed_out"] is True


def fields(a=0.0, b=0.0, failed=0, failed_big=0):
    return {"FAILED": failed, "FAILED_BIG": failed_big, "LOSS_PCT": a, "LOSS_PCT_BIG": b, "RATE_MBPS": 45.0,
            "LENGTH": 1200, "BUFFER_BYTES": 425984}


def test_verdicts():
    assert hst.verdict(fields())["status"] == "ok"
    v = hst.verdict(fields(a=2.5, b=0.0))
    assert v["status"] == "warn" and "425984" in v["action"] and "too small" in v["text"]
    v = hst.verdict(dict(fields(a=2.5, b=2.0), BUFFER_BYTES=hst.BIG_BUFFER))
    assert v["status"] == "fail" and "does not keep up" in v["text"]
    assert hst.verdict(fields(failed=1))["status"] == "fail"
    v = hst.verdict(fields(a=2.5, failed_big=1))
    assert v["status"] == "warn" and "could not be tested" in v["text"]


# ------------------------------------------------------------------------------------------------- API

import pytest  # noqa: E402

try:
    from test_webui_api import env  # noqa: F401,E402 - fixture du serveur de test
except (ImportError, SystemExit, pytest.skip.Exception):  # sans les dépendances : tests purs seulement
    pass


@pytest.fixture
def api_env(request):
    try:
        import test_webui_api  # noqa: F401
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return request.getfixturevalue("env")


def test_the_api_queues_the_self_test_and_reports_its_result(api_env):
    hst.PENDING.clear()
    hst.RESULTS.clear()
    c = api_env["client"]
    assert c.post("/api/v1/clients/NOPE/host-selftest").status_code == 404
    assert c.post("/api/v1/clients/NODE_B/host-selftest").status_code == 409  # pas connectée
    node_a = api_env["app"].config["dict_of_clients"]["NODE_A"]
    node_a.capabilities = set()  # sonde plus ancienne : rien n'est envoyé
    r = c.post("/api/v1/clients/NODE_A/host-selftest")
    assert r.status_code == 409 and "too old" in r.json["error"]["message"] and not hst.PENDING
    node_a.capabilities = {hst.CAPABILITY}
    r = c.post("/api/v1/clients/NODE_A/host-selftest")
    assert r.status_code == 202
    run_id = r.json["pending"]["run_id"]
    assert r.json["pending"]["rate_mbps"] >= hst.MIN_RATE / 1e6
    assert c.post("/api/v1/clients/NODE_A/host-selftest").status_code == 409  # déjà en cours
    queue = api_env["app"].config["dict_of_commands_for_network_clients"]["NODE_A"]
    assert [a["ACTION"] for a in queue].count("HOST_SELFTEST") == 1 and queue[-1]["RUN_ID"] == run_id
    hst.record([{"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "NODE_A", "CLIENT": "NODE_A",
                                                                  "RUN_ID": run_id},
                 "time": "t", "fields": {"FAILED": 0, "LOSS_PCT": 0.0, "RATE_MBPS": 10.0, "LENGTH": 1400}}])
    s = c.get("/api/v1/clients/NODE_A/host-selftest").json
    assert s["pending"] is None and s["result"]["verdict"]["status"] == "ok"
    assert "/api/v1/clients/{uid}/host-selftest" in c.get("/api/v1/openapi.json").json["paths"]


def test_the_server_files_self_test_points_and_accepts_the_measurement():
    from lib import st_channel_guard as guard
    assert "SYNTRAF_HOST_SELFTEST" in guard.CLIENT_MEASUREMENTS
    kept, rejected = guard.authorized_points([{"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "W1"}},
                                              {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "W2"}}], "W1")
    assert len(kept) == 1 and rejected == 1


# ------------------------------------------------------------------- relecture opus (2026-12-08)

def test_a_loss_with_a_capped_buffer_points_at_the_system_limit():
    v = hst.verdict(dict(fields(a=2.5, b=2.0), BUFFER_BYTES=425984))
    assert v["status"] == "fail" and "the most the system grants" in v["text"] and "rmem_max" in v["action"]
    v = hst.verdict(dict(fields(a=2.5, b=2.0), BUFFER_BYTES=hst.BIG_BUFFER))
    assert "does not keep up" in v["text"]


def test_only_one_self_test_can_be_reserved_at_a_time():
    hst.PENDING.clear()
    cmd = {"RUN_ID": "a1", "RATE_BPS": 10_000_000, "LENGTH": 1400}
    assert hst.reserve("W1", cmd, now=100.0) is True
    assert hst.reserve("W1", dict(cmd, RUN_ID="a2"), now=101.0) is False
    assert hst.PENDING["W1"]["run_id"] == "a1"
    assert hst.reserve("W1", dict(cmd, RUN_ID="a3"), now=100.0 + hst.TIMEOUT_S + 1) is True


def test_the_server_knows_when_the_self_test_traffic_ended():
    hst.PENDING.clear()
    hst.RESULTS.clear()
    hst.LAST_END.clear()
    assert hst.window_load("W1", now=1000.0) is None
    hst.reserve("W1", {"RUN_ID": "a1", "RATE_BPS": 10_000_000, "LENGTH": 1400}, now=1000.0)
    assert hst.window_load("W1", now=1010.0) == {"running": True}
    point = {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "W1", "RUN_ID": "a1"},
             "fields": {"LOSS_PCT": 0.0}}
    hst.record([point], now=1040.0)
    assert hst.window_load("W1", now=1100.0) == {"running": False, "ago_s": 60.0}
    # sonde muette : la demande expire, son trafic a pu avoir lieu jusque-là
    hst.reserve("W1", {"RUN_ID": "a2", "RATE_BPS": 10_000_000, "LENGTH": 1400}, now=2000.0)
    assert hst.window_load("W1", now=2000.0 + hst.TIMEOUT_S + 50) == {"running": False, "ago_s": 50.0}
    # audit 2 : résultat arrivé après l'expiration de la demande, toujours retenu
    hst.record([dict(point, tags={"SERVER": "W1", "RUN_ID": "a2"})], now=2400.0)
    assert hst.window_load("W1", now=2450.0)["ago_s"] == 50.0
    # un vieux résultat en retard ne recule pas la fin
    hst.record([dict(point, tags={"SERVER": "W1", "RUN_ID": "a0"})], now=2300.0)
    assert hst.window_load("W1", now=2450.0)["ago_s"] == 50.0


def test_the_self_test_port_is_free_in_tcp_too():
    import socket
    port = hst.free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", port))


def test_a_free_port_is_found_when_windows_reserves_a_block_of_tcp_ports(monkeypatch):
    # sonde Windows (2026-12-09) : les ports UDP éphémères se suivent (58247, 58248…) et Hyper-V/WSL réservent des
    # blocs de 100 à 300 ports TCP ; une suite entrée dans un bloc échouait 20 fois : second passage perdu
    import socket as real
    state = {"udp": 53240, "tcp": 60000}
    reserved_tcp = range(53240, 53540)

    class FakeSocket:
        def __init__(self, family, kind):
            self.kind, self.port = kind, None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def bind(self, addr):
            port = addr[1]
            if self.kind == real.SOCK_STREAM:
                if port == 0:
                    port, state["tcp"] = state["tcp"], state["tcp"] + 1
                elif port in reserved_tcp:
                    raise PermissionError(10013, "réservé")
            elif port == 0:
                port, state["udp"] = state["udp"], state["udp"] + 1
            self.port = port

        def getsockname(self):
            return ("127.0.0.1", self.port)

    fake = type("FakeSocketModule", (), {"AF_INET": real.AF_INET, "SOCK_DGRAM": real.SOCK_DGRAM,
                                         "SOCK_STREAM": real.SOCK_STREAM, "socket": FakeSocket})
    monkeypatch.setattr(hst, "socket", fake)
    port = hst.free_port()
    assert port not in reserved_tcp


def test_the_client_waits_until_the_server_listens(monkeypatch):
    # sans s'y connecter : une connexion de sondage terminerait iperf3 -s -1 (--one-off)
    answers = [False, False, True]
    monkeypatch.setattr(hst, "_listening", lambda port: answers.pop(0))
    monkeypatch.setattr(hst.time, "sleep", lambda s: None)
    assert hst.wait_listening(5999, timeout_s=5) is True and answers == []
    monkeypatch.setattr(hst, "_listening", lambda port: None)  # table illisible : l'ancienne pause
    assert hst.wait_listening(5999, timeout_s=5) is True


def test_an_older_probe_is_not_asked_for_a_self_test():
    assert hst.CAPABILITY == "HOST_SELFTEST"
    source = (Path(hst.__file__).parent / "st_mesh.py").read_text(encoding="utf-8")
    assert '"HOST_SELFTEST")  # auto-test du poste' in source  # annoncée dans CLIENT_CAPABILITIES


def test_no_free_port_is_an_error_not_a_busy_port(monkeypatch):
    import socket as real
    make = real.socket  # le vrai constructeur, avant le remplacement

    class Busy:  # le bind TCP échoue toujours
        def __init__(self, family, kind):
            self.kind = kind
            self.s = make(family, kind)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.s.close()

        def bind(self, addr):
            if self.kind == real.SOCK_STREAM:
                raise OSError("busy")
            self.s.bind(addr)

        def getsockname(self):
            return self.s.getsockname()
    monkeypatch.setattr(hst.socket, "socket", Busy)
    with pytest.raises(OSError):
        hst.free_port()


def test_only_a_listener_on_the_loopback_counts(monkeypatch):
    psutil = pytest.importorskip("psutil")
    conns = [SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="0.0.0.0", port=5999))]
    monkeypatch.setattr(psutil, "net_connections", lambda kind=None: conns)
    assert hst._listening(5999) is False
    conns.append(SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(ip="127.0.0.1", port=5999)))
    assert hst._listening(5999) is True


def test_a_self_test_command_that_waited_too_long_is_not_sent(monkeypatch):
    # audit c55a242 : une sonde reconnectée longtemps après la demande ne doit pas lancer un tir que la fenêtre de
    # mise de côté ne couvre plus
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    hst.PENDING.clear()
    hst.LAST_END.clear()
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c, **kw: sent.append(c))
    cmd = {"ACTION": "HOST_SELFTEST", "RUN_ID": "old1", "RATE_BPS": 10_000_000, "LENGTH": 1400, "DURATION": 10}
    hst.reserve("NODE_A", cmd, now=1000.0)
    monkeypatch.setattr(hst.time, "time", lambda: 1000.0 + hst.TIMEOUT_S + 1)
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [dict(cmd)]}, None)
    assert sent == ["NOP"]
    monkeypatch.setattr(hst.time, "time", lambda: 1010.0)
    hst.PENDING.clear()
    assert hst.reserve("NODE_A", dict(cmd, RUN_ID="new1"), now=1005.0)
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [dict(cmd, RUN_ID="new1")]}, None)
    assert sent[-1] == "HOST_SELFTEST"


def test_a_result_without_a_request_since_the_server_started_sets_nothing_aside():
    # audit c55a242 : serveur redémarré, résultat d'un ancien tir arrivé ensuite : son trafic précède l'historique
    hst.PENDING.clear()
    hst.RESULTS.clear()
    hst.LAST_END.clear()
    point = {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": "W9", "RUN_ID": "x"}, "fields": {"LOSS_PCT": 0.0}}
    hst.record([point], now=5000.0)
    assert hst.window_load("W9", now=5060.0) is None
    assert hst.status("W9", now=5060.0)["result"]["run_id"] == "x"  # le résultat reste affiché
