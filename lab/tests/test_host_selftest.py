"""Auto-test du poste d'une sonde (lib/st_host_selftest.py) : iperf3 UDP en boucle locale, au débit que la sonde
reçoit, avec le tampon par défaut puis un tampon agrandi. Une perte en boucle locale ne doit rien au réseau."""
import json
import threading
import time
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
    assert hst.command_problem({**good, "DURATION": 3600}) is None  # une heure par passe (HOST_SELFTEST_V2)
    for bad in ({**good, "RATE_BPS": "1M; rm"}, {**good, "RATE_BPS": 10}, {**good, "LENGTH": 70000},
                {**good, "DURATION": 3601}, {**good, "DURATION": 1}, {**good, "RUN_ID": "-w 9"},
                {**good, "RUN_ID": "abc\n"}, None, {}):
        assert hst.command_problem(bad), bad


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
    assert (hst.CAPABILITY, hst.CAPABILITY_V2) == ("HOST_SELFTEST", "HOST_SELFTEST_V2")
    source = (Path(hst.__file__).parent / "st_mesh.py").read_text(encoding="utf-8")
    caps = source[source.index("CLIENT_CAPABILITIES = ("):source.index("def client_no_inbound_greeting")]
    assert '"HOST_SELFTEST",' in caps and '"HOST_SELFTEST_V2")' in caps  # annoncées dans CLIENT_CAPABILITIES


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




# ------------------------------------------- durée et débit choisis, détail par seconde, historique (2026-12-14)

import io  # noqa: E402


def server_json(lost_per_second=(0, 0, 0), packets=1000, omitted=0):
    intervals = [{"sum": {"start": float(i), "end": i + 1.0, "packets": packets, "lost_packets": 0,
                          "lost_percent": 0.0, "omitted": True}} for i in range(omitted)]
    for i, lost in enumerate(lost_per_second):
        intervals.append({"sum": {"start": float(i), "end": i + 1.0, "packets": packets, "lost_packets": lost,
                                  "lost_percent": 100.0 * lost / packets, "omitted": False}})
    return json.dumps({"start": {}, "intervals": intervals, "end": {}})


class FakeIperf:
    """iperf3 simulé : le serveur (-s) écrit son JSON sur stdout, le client répond par communicate()."""
    made = []

    def __init__(self, args, **k):
        self.args, self.killed, self.terminated, self.waited, self.server = args, False, False, False, "-s" in args
        # seconde passe : le client porte -w ; le serveur, lui, est le second lancé
        big = "-w" in args if not self.server else any(p.server for p in FakeIperf.made)
        self.stdout = io.StringIO(server_json(self.plan["server_big" if big else "server"])) if self.server else None
        self.client_text = client_json(packets=3000, lost=self.plan["lost_big" if big else "lost"])
        FakeIperf.made.append(self)
        if not self.server and self.plan.get("on_client"):
            self.plan["on_client"](self)

    def communicate(self, timeout=None):
        return ("" if self.killed or self.terminated else self.client_text), ""

    def wait(self, timeout=None):
        self.waited = True
        return 0

    def kill(self):
        self.killed = True

    def terminate(self):
        self.terminated = True

    def poll(self):
        return 0 if self.waited or self.killed or self.terminated else None


def fake_iperf(monkeypatch, **plan):
    FakeIperf.plan = {"lost": 0, "lost_big": 0, "server": (0, 0, 0), "server_big": (0, 0, 0)} | plan
    FakeIperf.made = []
    monkeypatch.setattr(hst.subprocess, "Popen", FakeIperf)
    monkeypatch.setattr(hst, "free_port", lambda: 5999)
    monkeypatch.setattr(hst, "_listening", lambda port: True)
    monkeypatch.setattr(hst.time, "sleep", lambda s: None)
    monkeypatch.setattr(hst, "granted_buffer", lambda wanted=0: 425984)
    sent = []
    return sent, lambda q, p: sent.append(p)


CONFIG = {"GLOBAL": {"IPERF3_BINARY_PATH": "iperf3"}, "CLIENT": {"CLIENT_UID": "W1"}}


def command(run_id="r1", duration=5):
    return {"RUN_ID": run_id, "RATE_BPS": 20_000_000, "LENGTH": 1200, "DURATION": duration}


def test_a_lossy_first_pass_tries_the_larger_buffer_and_sends_one_point(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch, lost=30, server=(0, 25, 5))
    hst._run(CONFIG, command(), [], enqueue)
    clients = [p.args for p in FakeIperf.made if not p.server]
    assert len(clients) == 2
    assert clients[0][:3] == ["iperf3", "-c", "127.0.0.1"] and "-u" in clients[0] and "-w" not in clients[0]
    assert clients[1][clients[1].index("-w") + 1] == "425984"
    assert [p.args[-1] for p in FakeIperf.made if p.server] == ["-J", "-J"]  # le détail par seconde vient du serveur
    assert len(sent) == 1
    p = sent[0]
    assert p["measurement"] == "SYNTRAF_HOST_SELFTEST" and p["tags"] == {"SERVER": "W1", "CLIENT": "W1", "RUN_ID": "r1"}
    f = p["fields"]
    assert f["LOSS_PCT"] == 1.0 and f["LOSS_PCT_BIG"] == 0.0 and "SKIPPED_BIG" not in f and "STOPPED" not in f
    assert f["BUFFER_BYTES"] == 425984 and f["RATE_MBPS"] == 20.0 and f["LENGTH"] == 1200 and f["DURATION"] == 5
    assert f["SECONDS"] == 3 and f["LOSS_SECONDS"] == 2 and f["WORST_SECOND_PCT"] == 2.5
    assert json.loads(f["LOSS_EVENTS"]) == [[1, 25], [2, 5]] and f["LOSS_EVENTS_MORE"] == 0
    assert f["SECONDS_BIG"] == 3 and f["LOSS_SECONDS_BIG"] == 0
    assert not any(k.startswith("UDP_") for k in f)  # plus de hausses de compteurs : mis de côté


def test_a_clean_first_pass_skips_the_larger_buffer(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch, lost=0)
    hst._run(CONFIG, command(), [], enqueue)
    assert len([p for p in FakeIperf.made if not p.server]) == 1
    f = sent[0]["fields"]
    assert f["SKIPPED_BIG"] == 1 and "LOSS_PCT_BIG" not in f and hst.verdict(f)["status"] == "ok"


def test_a_failed_first_pass_does_not_try_the_larger_buffer(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch)
    FakeIperf.plan["on_client"] = lambda proc: setattr(proc, "client_text", client_json(error="unable to connect"))
    hst._run(CONFIG, command(), [], enqueue)
    f = sent[0]["fields"]
    assert f["FAILED"] == 1 and "SKIPPED_BIG" not in f and "SECONDS" not in f
    assert hst.verdict(f)["status"] == "fail"


def test_parse_seconds():
    f = hst.parse_seconds(server_json((0, 3, 0, 100), omitted=2))
    assert f["SECONDS"] == 4 and f["LOSS_SECONDS"] == 2 and f["WORST_SECOND_PCT"] == 10.0  # secondes omises ignorées
    assert json.loads(f["LOSS_EVENTS"]) == [[1, 3], [3, 100]]
    many = hst.parse_seconds(server_json([1] * (hst.MAX_EVENTS + 7)))
    assert len(json.loads(many["LOSS_EVENTS"])) == hst.MAX_EVENTS and many["LOSS_EVENTS_MORE"] == 7
    for junk in (None, "", "not json", "[]", json.dumps({"intervals": {}}), json.dumps({"intervals": [1, {"sum": []}]}),
                 json.dumps({"intervals": [{"sum": {"packets": "x"}}]})):
        assert hst.parse_seconds(junk) == {}, junk


def test_a_stop_kills_the_running_iperf3_and_reports_stopped(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch, lost=30)
    FakeIperf.plan["on_client"] = lambda proc: hst.stop_run("s1")  # arrêt reçu pendant la première passe
    hst._run(CONFIG, command("s1"), [], enqueue)
    assert next(p for p in FakeIperf.made if not p.server).terminated
    assert len([p for p in FakeIperf.made if not p.server]) == 1  # pas de seconde passe
    f = sent[0]["fields"]
    assert f["STOPPED"] == 1 and f["PARTIAL"] == 1 and hst.verdict(f)["status"] == "stopped"
    assert not hst._PROCS  # plus rien de suivi


def test_a_stop_received_before_the_run_prevents_it(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch)
    assert hst.stop_run("s2") == "unknown"
    hst._run(CONFIG, command("s2"), [], enqueue)
    assert FakeIperf.made == [] and sent[0]["fields"]["STOPPED"] == 1


def test_the_default_duration_is_what_installed_probes_accept():
    cmd = hst.new_command({"RATE_BPS": 10_000_000, "LENGTH": 1400})
    assert cmd["DURATION"] == hst.DURATION_S <= hst.OLD_MAX_DURATION_S
    assert hst.command_problem(cmd) is None
    assert hst.new_command({"RATE_BPS": 10_000_000, "LENGTH": 1400}, 3600)["DURATION"] == 3600


def test_requested_rate_and_duration():
    assert hst.requested({}, 45_000_000) == (45_000_000, hst.DURATION_S)
    assert hst.requested({"RATE_MBPS": "250", "DURATION_S": 3600}, 45_000_000) == (250_000_000, 3600)
    assert hst.requested({"RATE_MBPS": 0.1, "DURATION_S": "600"}, 1) == (100_000, 600)
    assert hst.requested({"RATE_MBPS": "", "DURATION_S": None}, 7) == (7, hst.DURATION_S)
    for bad in ({"RATE_MBPS": 0.05}, {"RATE_MBPS": 2001}, {"RATE_MBPS": "nan"}, {"RATE_MBPS": "inf"},
                {"RATE_MBPS": True}, {"RATE_MBPS": "1M"}, {"DURATION_S": 1}, {"DURATION_S": 3601},
                {"DURATION_S": 2.5}, {"DURATION_S": "x"}, {"DURATION_S": False}, {"DURATION_S": [5]}):
        with pytest.raises(ValueError):
            hst.requested(bad, 45_000_000)


# --------------------------------------------------------------------------------------------- carnet (serveur)

def point(uid="W1", run_id="r1", **fields):
    return {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": uid, "CLIENT": uid, "RUN_ID": run_id},
            "time": "2026-12-08T00:00:00+00:00",
            "fields": {"FAILED": 0, "LOSS_PCT": 0.0, "RATE_MBPS": 45.0, "LENGTH": 1200, "BUFFER_BYTES": 425984} | fields}


def cmd(run_id="r1", duration=30):
    return {"RUN_ID": run_id, "RATE_BPS": 45_000_000, "LENGTH": 1200, "DURATION": duration}


def test_results_are_kept_per_probe_and_clear_the_pending_request():
    assert hst.reserve("W1", cmd(), now=100.0, actor="alice")
    hst.record([{"measurement": "SYNTRAF"}, point()], now=130.0)
    s = hst.status("W1", now=130.0)
    assert s["pending"] is None and s["result"]["run_id"] == "r1" and s["result"]["verdict"]["status"] == "ok"
    assert s["result"]["requested_by"] == "alice" and s["result"]["status"] == "done"
    p = point(run_id="r2")
    p["time"] = "2026-12-09 04:32:16.111291+00:00"  # heure sérialisée par str() : ISO 8601 pour le navigateur
    hst.record([p], now=140.0)
    assert hst.status("W1", now=140.0)["result"]["time"] == "2026-12-09T04:32:16.111291+00:00"


def test_the_history_survives_a_server_restart(tmp_path):
    import time
    t0 = time.time() - 300  # dates réelles : la rétention (90 jours) s'applique au chargement
    path = tmp_path / "h.json"
    a = hst.SelfTestStore(path)
    a.reserve("W1", cmd("r1"), t0)
    a.mark_sent("W1", "r1", t0 + 1)
    a.record([point(LOSS_EVENTS="[[4,12]]", LOST=12)], t0 + 30)
    a.reserve("W1", cmd("r2", 3600), t0 + 100)
    a.mark_sent("W1", "r2", t0 + 101)
    b = hst.SelfTestStore(path)  # serveur redémarré pendant un tir d'une heure
    assert b.status("W1", t0 + 200)["pending"]["run_id"] == "r2"
    assert b.list("W1")[0]["events"] == [[4, 12]]
    assert b.window_load("W1", t0 + 200) == {"running": True}
    b.record([point(run_id="r2")], t0 + 3800)
    assert [r["run_id"] for r in hst.SelfTestStore(path).list("W1")] == ["r2", "r1"]


def test_a_request_never_sent_before_a_restart_is_closed(tmp_path):
    path = tmp_path / "h.json"
    a = hst.SelfTestStore(path)
    a.reserve("W1", cmd("r1"), 100.0)  # sonde déconnectée : la commande attend dans une file en mémoire
    b = hst.SelfTestStore(path)
    assert b.current("W1", 101.0) is None and b.list("W1")[0]["status"] == "timed_out"
    assert b.window_load("W1", 101.0) is None  # aucun trafic : rien à mettre de côté


def test_a_request_without_an_answer_times_out():
    hst.reserve("W1", cmd(duration=30), now=100.0)
    hst.mark_sent("W1", "r1", now=101.0)
    assert hst.status("W1", now=110.0)["pending"]["run_id"] == "r1"
    s = hst.status("W1", now=100.0 + hst.run_timeout(30) + 1)
    assert s["pending"] is None and s["timed_out"] is True
    assert hst.history("W1")[0]["status"] == "timed_out"


def test_the_deadline_follows_the_duration():
    hst.reserve("W1", cmd(duration=3600), now=0.0)
    hst.mark_sent("W1", "r1", now=1.0)
    assert hst.current("W1", now=2 * 3600.0)["run_id"] == "r1"  # deux passes d'une heure : toujours en cours
    assert hst.window_load("W1", now=2 * 3600.0) == {"running": True}
    assert hst.current("W1", now=hst.run_timeout(3600) + 1.0) is None


def test_only_one_self_test_can_be_reserved_at_a_time():
    assert hst.reserve("W1", cmd("a1"), now=100.0) is True
    assert hst.reserve("W1", cmd("a2"), now=101.0) is False
    assert hst.current("W1", now=101.0)["run_id"] == "a1"
    assert hst.reserve("W1", cmd("a3"), now=100.0 + hst.run_timeout(30) + 1) is True


def test_the_server_knows_when_the_self_test_traffic_ended():
    assert hst.window_load("W1", now=1000.0) is None
    hst.reserve("W1", cmd("a1"), now=1000.0)
    assert hst.window_load("W1", now=1010.0) == {"running": True}
    hst.mark_sent("W1", "a1", now=1001.0)
    hst.record([point(run_id="a1")], now=1040.0)
    assert hst.window_load("W1", now=1100.0) == {"running": False, "ago_s": 60.0}
    # sonde muette : la demande expire, son trafic a pu avoir lieu jusque-là
    hst.reserve("W1", cmd("a2"), now=2000.0)
    hst.mark_sent("W1", "a2", now=2001.0)
    end = 2000.0 + hst.run_timeout(30)
    assert hst.window_load("W1", now=end + 50) == {"running": False, "ago_s": 50.0}
    # audit 2 : résultat arrivé après l'expiration de la demande, toujours retenu, et rangé avec elle
    hst.record([point(run_id="a2", LOSS_PCT=3.0)], now=end + 400)
    assert hst.window_load("W1", now=end + 450)["ago_s"] == 50.0
    late = hst.history("W1")[0]
    assert late["run_id"] == "a2" and late["status"] == "done" and late["fields"]["LOSS_PCT"] == 3.0
    assert len(hst.history("W1")) == 2
    # un vieux résultat en retard ne recule pas la fin
    hst.record([point(run_id="a0")], now=end + 300)
    assert hst.window_load("W1", now=end + 450)["ago_s"] == 50.0


def test_a_command_that_never_left_sets_nothing_aside():
    hst.reserve("W1", cmd("a1"), now=1000.0)
    hst.mark_sent("W1", "a1", now=1001.0)
    hst.record([point(run_id="a1")], now=1040.0)
    hst.reserve("W1", cmd("a2"), now=2000.0)  # jamais partie (sonde déconnectée)
    assert hst.window_load("W1", now=2000.0 + hst.run_timeout(30) + 10) == {
        "running": False, "ago_s": 2000.0 + hst.run_timeout(30) + 10 - 1040.0}


def test_a_result_without_a_request_since_the_server_started_sets_nothing_aside():
    # audit c55a242 : serveur redémarré, résultat d'un ancien tir arrivé ensuite : son trafic précède l'historique
    hst.record([point(uid="W9", run_id="x")], now=5000.0)
    assert hst.window_load("W9", now=5060.0) is None
    assert hst.status("W9", now=5060.0)["result"]["run_id"] == "x"  # le résultat reste affiché


def test_a_command_waiting_too_long_is_closed_and_a_stopped_one_never_leaves():
    hst.reserve("W1", cmd("a1"), now=100.0)
    assert hst.still_wanted("W1", "a1", now=100.0 + hst.SEND_SLACK_S) is True
    assert hst.still_wanted("W1", "zz", now=101.0) is False
    assert hst.still_wanted("W1", "a1", now=100.0 + hst.SEND_SLACK_S + 1) is False
    assert hst.current("W1", now=100.0 + hst.SEND_SLACK_S + 1) is None
    assert hst.history("W1")[0]["status"] == "timed_out"


def test_stopping_a_command_not_yet_sent_cancels_it():
    hst.record([point(run_id="a0")], now=50.0)
    hst.reserve("W1", cmd("a1"), now=100.0)
    assert hst.stop("W1", now=110.0) == "cancelled"
    assert hst.still_wanted("W1", "a1", now=111.0) is False
    assert hst.current("W1", now=111.0) is None and hst.history("W1")[0]["status"] == "stopped"
    assert hst.window_load("W1", now=111.0) is None  # aucun trafic (le résultat a0 précédait toute demande)
    assert hst.stop("W1", now=112.0) is None


def test_stopping_a_running_test_waits_for_the_probe():
    hst.reserve("W1", cmd("a1", 3600), now=100.0)
    hst.mark_sent("W1", "a1", now=101.0)
    assert hst.stop("W1", now=200.0) == "stopping"
    assert hst.current("W1", now=200.0)["stopping"] is True
    assert hst.still_wanted("W1", "a1", now=201.0) is False
    hst.record([point(run_id="a1", STOPPED=1, LOSS_PCT=0.0)], now=210.0)
    s = hst.status("W1", now=211.0)
    assert s["pending"] is None and s["result"]["status"] == "stopped"
    assert s["result"]["verdict"]["status"] == "stopped"
    # sonde muette après l'arrêt : le tir peut durer jusqu'à la fin prévue, la demande aussi
    hst.reserve("W1", cmd("a2", 3600), now=1000.0)
    hst.mark_sent("W1", "a2", now=1001.0)
    hst.stop("W1", now=1100.0)
    assert hst.window_load("W1", now=1100.0 + 3600) == {"running": True}
    assert hst.current("W1", now=1000.0 + hst.run_timeout(3600) + 1) is None
    assert hst.history("W1")[0]["status"] == "stopped"


def test_the_history_is_bounded(tmp_path):
    st = hst.SelfTestStore(tmp_path / "h.json", keep=3, days=1)
    for i in range(5):
        st.reserve("W1", cmd(f"r{i}"), 1000.0 + i)
        st.mark_sent("W1", f"r{i}", 1000.0 + i)
        st.record([point(run_id=f"r{i}")], 1000.5 + i)
    assert [r["run_id"] for r in st.list("W1")] == ["r4", "r3", "r2"]
    st.reserve("W1", cmd("late"), 1000.0 + 86400 * 2)
    st.stop("W1", 1000.0 + 86400 * 2)
    assert [r["run_id"] for r in st.list("W1")] == ["late"]  # plus vieux qu'un jour : retirés


def test_loss_events_from_the_probe_are_checked():
    hst.record([point(LOSS_EVENTS="[[1,2],[3,\"x\"],[4],[5,6.0],true]", LOSS_EVENTS_BIG="not json")], now=1.0)
    r = hst.history("W1")[0]
    assert r["events"] == [[1, 2], [5, 6]] and r["events_big"] == []
    assert "LOSS_EVENTS" not in r["fields"]


def test_the_overview_lists_every_probe():
    hst.reserve("W1", cmd("a1"), now=100.0)
    hst.record([point(uid="W2", run_id="b1", LOSS_PCT=2.0, LOSS_PCT_BIG=0.0)], now=50.0)
    rows = {r["uid"]: r for r in hst.overview({"W1", "W2", "W3"}, now=101.0)}
    assert rows["W1"]["running"]["run_id"] == "a1" and rows["W1"]["last"] is None
    assert rows["W2"]["last"]["verdict"]["status"] == "warn" and rows["W2"]["runs"] == 1
    assert rows["W3"] == {"uid": "W3", "running": None, "last": None, "last_status": None, "runs": 0}
    assert "prev_last_end" not in rows["W1"]["running"]


def test_verdicts_with_the_new_fields():
    assert "without loss" in hst.verdict(fields())["text"]
    v = hst.verdict(dict(fields(a=0.05), LOST=12))
    assert v["status"] == "ok" and "12 datagrams lost (0.05%)" in v["text"]
    assert hst.verdict(dict(fields(), STOPPED=1))["status"] == "stopped"


# ------------------------------------------------------------------------------------------- canal de contrôle

def test_a_self_test_command_that_waited_too_long_is_not_sent(monkeypatch):
    # audit c55a242 : une sonde reconnectée longtemps après la demande ne doit pas lancer un tir que la fenêtre de
    # mise de côté ne couvre plus
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c, **kw: sent.append((c, p)))
    command_ = {"ACTION": "HOST_SELFTEST", "RUN_ID": "old1", "RATE_BPS": 10_000_000, "LENGTH": 1400, "DURATION": 10}
    hst.reserve("NODE_A", command_, now=1000.0)
    monkeypatch.setattr(hst.time, "time", lambda: 1000.0 + hst.SEND_SLACK_S + 1)
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [dict(command_)]}, None)
    assert [c for c, _ in sent] == ["NOP"]
    monkeypatch.setattr(hst.time, "time", lambda: 1010.0)
    assert hst.reserve("NODE_A", dict(command_, RUN_ID="new1"), now=1005.0)
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [dict(command_, RUN_ID="new1")]}, None)
    assert sent[-1][0] == "HOST_SELFTEST"
    assert hst.current("NODE_A", now=1010.0)["sent_at"] == 1010.0  # parti : son trafic compte désormais
    assert hst.stop("NODE_A", now=1011.0) == "stopping"
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": []}, None)  # file vide : l'arrêt tenu par le carnet part
    assert sent[-1] == ("HOST_SELFTEST_STOP", {"RUN_ID": "new1"})
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": []}, None)
    assert sent[-1] == ("NOP", "")  # une seule fois


def test_the_probe_stops_only_a_well_formed_run_id(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    stopped = []
    monkeypatch.setattr(hst, "stop_run", lambda run_id: stopped.append(run_id) or "running")
    st_mesh.client_command_host_selftest_stop(CONFIG, {"PAYLOAD": {"RUN_ID": "abc123"}}, [])
    for bad in ({"PAYLOAD": {"RUN_ID": "-w 9"}}, {"PAYLOAD": "x"}, {"PAYLOAD": None}, {}):
        st_mesh.client_command_host_selftest_stop(CONFIG, bad, [])
    assert stopped == ["abc123"]


# ------------------------------------------------------------------------------------------------------- API

def test_the_api_queues_the_self_test_and_reports_its_result(api_env):
    c = api_env["client"]
    assert c.post("/api/v1/clients/NOPE/host-selftest").status_code == 404
    assert c.post("/api/v1/clients/NODE_B/host-selftest").status_code == 409  # pas connectée
    node_a = api_env["app"].config["dict_of_clients"]["NODE_A"]
    node_a.capabilities = set()  # sonde plus ancienne : rien n'est envoyé
    r = c.post("/api/v1/clients/NODE_A/host-selftest")
    assert r.status_code == 409 and "too old" in r.json["error"]["message"] and hst.current("NODE_A") is None
    node_a.capabilities = {hst.CAPABILITY}
    r = c.post("/api/v1/clients/NODE_A/host-selftest", json={"DURATION_S": 600})  # sonde sans HOST_SELFTEST_V2
    assert r.status_code == 409 and "at most 30 seconds" in r.json["error"]["message"]
    assert c.post("/api/v1/clients/NODE_A/host-selftest", json={"RATE_MBPS": 5000}).status_code == 400
    r = c.post("/api/v1/clients/NODE_A/host-selftest", json={"RATE_MBPS": 12.5})
    assert r.status_code == 202
    run_id = r.json["pending"]["run_id"]
    assert r.json["pending"]["rate_mbps"] == 12.5 and r.json["pending"]["duration"] == hst.DURATION_S
    assert c.post("/api/v1/clients/NODE_A/host-selftest").status_code == 409  # déjà en cours
    queue = api_env["app"].config["dict_of_commands_for_network_clients"]["NODE_A"]
    assert [a["ACTION"] for a in queue].count("HOST_SELFTEST") == 1 and queue[-1]["RUN_ID"] == run_id
    hst.record([point(uid="NODE_A", run_id=run_id, RATE_MBPS=12.5, LENGTH=1400)])
    s = c.get("/api/v1/clients/NODE_A/host-selftest").json
    assert s["pending"] is None and s["result"]["verdict"]["status"] == "ok"
    assert s["max_duration_s"] == hst.OLD_MAX_DURATION_S and s["can_stop"] is False and s["connected"] is True
    assert s["plan"]["RATE_MBPS"] >= hst.MIN_RATE / 1e6 and s["history"][0]["run_id"] == run_id
    paths = c.get("/api/v1/openapi.json").json["paths"]
    for path in ("/api/v1/clients/{uid}/host-selftest", "/api/v1/clients/{uid}/host-selftest/stop",
                 "/api/v1/host-selftests"):
        assert path in paths


def test_the_api_runs_a_long_self_test_and_stops_it(api_env):
    c = api_env["client"]
    node_a = api_env["app"].config["dict_of_clients"]["NODE_A"]
    node_a.capabilities = {hst.CAPABILITY, hst.CAPABILITY_V2}
    assert c.get("/api/v1/clients/NODE_A/host-selftest").json["max_duration_s"] == 3600
    assert c.post("/api/v1/clients/NODE_A/host-selftest/stop").status_code == 409  # rien en cours
    r = c.post("/api/v1/clients/NODE_A/host-selftest", json={"DURATION_S": 3600})
    assert r.status_code == 202 and r.json["pending"]["duration"] == 3600
    run_id = r.json["pending"]["run_id"]
    hst.mark_sent("NODE_A", run_id)
    r = c.post("/api/v1/clients/NODE_A/host-selftest/stop")
    assert r.status_code == 200 and r.json["pending"]["stopping"] is True
    assert hst.next_stop("NODE_A") == run_id  # l'arrêt part au prochain échange avec la sonde
    rows = {p["uid"]: p for p in c.get("/api/v1/host-selftests").json["probes"]}
    assert rows["NODE_A"]["running"]["run_id"] == run_id and rows["NODE_A"]["can_stop"] is True
    assert rows["NODE_B"]["connected"] is False and rows["NODE_B"]["runs"] == 0


def test_an_older_probe_cannot_be_stopped_once_its_test_left(api_env):
    c = api_env["client"]
    api_env["app"].config["dict_of_clients"]["NODE_A"].capabilities = {hst.CAPABILITY}
    run_id = c.post("/api/v1/clients/NODE_A/host-selftest").json["pending"]["run_id"]
    hst.mark_sent("NODE_A", run_id)
    r = c.post("/api/v1/clients/NODE_A/host-selftest/stop")
    assert r.status_code == 409 and "ends by itself" in r.json["error"]["message"]


def test_a_short_last_interval_is_not_a_second():
    # lab, 2026-12-14 : 4 s à 2 Gb/s, le serveur iperf3 finit par un bout d'intervalle : 5 « secondes » comptées
    d = json.loads(server_json((0, 0, 0, 0)))
    d["intervals"].append({"sum": {"start": 4.0, "end": 4.08, "seconds": 0.08, "packets": 80, "lost_packets": 0,
                                   "lost_percent": 0.0, "omitted": False}})
    assert hst.parse_seconds(json.dumps(d))["SECONDS"] == 4
    d["intervals"][-1]["sum"]["lost_packets"] = 3  # une perte dans ce bout reste comptée
    f = hst.parse_seconds(json.dumps(d))
    assert f["SECONDS"] == 5 and json.loads(f["LOSS_EVENTS"]) == [[4, 3]]


# ------------------------------------------------------------------- relecture opus (2026-12-14)

def test_a_command_being_sent_is_stopped_not_cancelled():
    # P2 : l'API arrêtait entre still_wanted et l'envoi : « cancelled », alors que la sonde lançait le tir
    hst.reserve("W1", cmd("a1", 3600), now=100.0)
    assert hst.still_wanted("W1", "a1", now=101.0) is True  # l'envoi est réservé : sent_at posé
    assert hst.current("W1", now=101.0)["sent_at"] == 101.0
    assert hst.stop("W1", now=102.0) == "stopping"
    assert hst.window_load("W1", now=700.0) == {"running": True}  # le tir d'une heure tourne peut-être encore


def test_a_busy_probe_answers_instead_of_ignoring(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch)
    assert hst._RUNNING.acquire(blocking=False)
    try:
        hst._run(CONFIG, command("busy1"), [], enqueue)
    finally:
        hst._RUNNING.release()
    f = sent[0]["fields"]
    assert sent[0]["tags"]["RUN_ID"] == "busy1" and f["FAILED"] == 1 and f["BUSY"] == 1
    v = hst.verdict(f)
    assert v["status"] == "fail" and "already running" in v["text"]


def test_a_loss_already_judged_ok_skips_the_larger_buffer(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch, lost=1)  # 1 sur 3000 : 0,03 %, sous LOSS_OK_PCT
    hst._run(CONFIG, command(), [], enqueue)
    assert len([p for p in FakeIperf.made if not p.server]) == 1
    f = sent[0]["fields"]
    assert f["SKIPPED_BIG"] == 1 and hst.verdict(f)["status"] == "ok"


def test_a_stop_keeps_what_was_measured(monkeypatch):
    # P3 : un arrêt au bout de 50 min jetait les 50 min. Le client interrompu proprement ne rend rien d'utile, le
    # serveur iperf3 écrit quand même ses intervalles : ils font le résultat partiel.
    sent, enqueue = fake_iperf(monkeypatch, lost=30, server=(0, 10, 0))
    FakeIperf.plan["on_client"] = lambda proc: hst.stop_run("p1")
    hst._run(CONFIG, command("p1", 3600), [], enqueue)
    client = next(p for p in FakeIperf.made if not p.server)
    server = next(p for p in FakeIperf.made if p.server)
    assert client.terminated and not server.killed  # le serveur finit seul et écrit son JSON
    f = sent[0]["fields"]
    assert f["STOPPED"] == 1 and f["PARTIAL"] == 1 and f["FAILED"] == 0
    assert f["SECONDS"] == 3 and f["PACKETS"] == 3000 and f["LOST"] == 10 and f["LOSS_PCT"] == 0.33
    assert json.loads(f["LOSS_EVENTS"]) == [[1, 10]]
    v = hst.verdict(f)
    assert v["status"] == "stopped" and "10 datagrams lost (0.33%) over the 3 seconds measured" in v["text"]


def test_a_stop_before_the_client_started_kills_the_lone_server(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch)
    calls = []

    def listening(port):
        calls.append(port)
        hst.stop_run("p2")  # arrêt pendant l'attente du serveur iperf3
        return True
    monkeypatch.setattr(hst, "_listening", listening)
    hst._run(CONFIG, command("p2"), [], enqueue)
    assert [p.server for p in FakeIperf.made] == [True] and FakeIperf.made[0].killed
    assert sent[0]["fields"]["STOPPED"] == 1


def test_a_stop_is_sent_once_and_again_after_a_server_restart(tmp_path):
    # P3 : le HOST_SELFTEST_STOP vivait dans la file en mémoire ; perdu, la demande se closait « stopped » au bout
    # de 60 s alors que la sonde tirait encore jusqu'à 2 h
    path = tmp_path / "h.json"
    a = hst.SelfTestStore(path)
    a.reserve("W1", cmd("a1", 3600), 100.0)
    assert a.still_wanted("W1", "a1", 101.0)
    assert a.stop("W1", 200.0) == "stopping"
    assert a.next_stop("W1", 201.0) == "a1" and a.next_stop("W1", 202.0) is None
    assert a.current("W1", 900.0)["stopping"] is True  # attend la sonde, pas 60 s
    b = hst.SelfTestStore(path)  # serveur redémarré : l'arrêt repart
    assert b.next_stop("W1", 300.0) == "a1"
    assert b.current("W1", 100.0 + hst.run_timeout(3600) + 1) is None  # au plus la fin prévue d'origine
    assert b.list("W1")[0]["status"] == "stopped"


def test_an_older_probe_is_not_stopped_once_its_test_left():
    hst.reserve("W1", cmd("a1"), now=100.0)
    assert hst.still_wanted("W1", "a1", now=101.0)
    assert hst.stop("W1", now=102.0, can_stop=False) == "refused"
    assert hst.current("W1", now=102.0)["stopping"] is False
    hst.reserve("W2", cmd("b1"), now=100.0)
    assert hst.stop("W2", now=102.0, can_stop=False) == "cancelled"  # pas encore partie : rien à demander à la sonde


def test_a_request_never_sent_frees_the_probe_after_the_send_slack():
    # P3 : sonde déconnectée, demande d'une heure : « en cours » et 409 pendant 2 h
    hst.reserve("W1", cmd("a1", 3600), now=100.0)
    later = 100.0 + hst.SEND_SLACK_S + 1
    assert hst.window_load("W1", now=later) is None
    assert hst.current("W1", now=later) is None and hst.history("W1")[0]["status"] == "timed_out"
    assert hst.reserve("W1", cmd("a2"), now=later)


def test_an_unreadable_file_is_kept_aside_not_overwritten(tmp_path):
    path = tmp_path / "h.json"
    path.write_text('{"history": {"W1": [', encoding="utf-8")
    st = hst.SelfTestStore(path)
    st.reserve("W1", cmd("a1"), 100.0)
    bad = list(tmp_path.glob("h.json.bad-*"))
    assert len(bad) == 1 and bad[0].read_text(encoding="utf-8") == '{"history": {"W1": ['
    assert json.loads(path.read_text(encoding="utf-8"))["running"]["W1"]["run_id"] == "a1"


def test_unsolicited_results_are_checked():
    hst.record([point(run_id="-w 9"), point(run_id="ok1", JUNK=1e300, LOSS_PCT=0.0, LOSS_PCT_BIG=0.5, SECONDS_BIG=3)],
               now=1.0)
    rows = hst.history("W1")
    assert [r["run_id"] for r in rows] == ["ok1"]
    assert "JUNK" not in rows[0]["fields"] and rows[0]["fields"]["LOSS_PCT_BIG"] == 0.5
    assert rows[0]["fields"]["SECONDS_BIG"] == 3


def test_the_history_of_a_removed_probe_expires(tmp_path):
    path = tmp_path / "h.json"
    old = hst.SelfTestStore(path, days=1)
    old.record([point(uid="GONE", run_id="g1")], 1000.0)
    st = hst.SelfTestStore(path, days=1)
    assert st.overview(set(), 1000.0 + 2 * 86400) == []


def test_the_deadline_covers_the_slowest_pass():
    # client : délai de DURATION + 20 s ; serveur iperf3 : 5 s pour écouter, 3 s pour finir, 5 s pour le lire
    assert hst.PASS_SLACK_S >= 5 + 20 + 3 + 5


# ------------------------------------------------------------------------------ essai dans le lab (2026-12-14)

def test_a_host_that_cannot_reach_the_rate_does_not_keep_up():
    # lab : 600 Mb/s demandés, 275 envoyés (émetteur à bout de CPU) ; le verdict disait « le poste suit »
    v = hst.verdict(dict(fields(), RATE_MBPS=600.0, BITRATE_MBPS=275.3))
    assert v["status"] == "warn" and "275.3 of 600.0 Mb/s" in v["text"]
    assert hst.verdict(dict(fields(), RATE_MBPS=40.0, BITRATE_MBPS=39.2))["status"] == "ok"  # écart ordinaire
    assert hst.verdict(dict(fields(), RATE_MBPS=40.0))["status"] == "ok"  # ancienne sonde sans le champ : rien


def test_a_stopped_test_counts_its_lost_datagrams():
    # lab : 93 perdus sur 4,1 millions, affichés « 0.0% lost »
    v = hst.verdict(dict(fields(), STOPPED=1, PARTIAL=1, SECONDS=26, LOST=93, LOSS_PCT=0.0))
    assert "93 datagrams lost (0.0%) over the 26 seconds measured" in v["text"]


# ------------------------------------------------------------------- audit 2 (2026-12-14)

def test_a_malformed_file_never_breaks_the_store(tmp_path):
    # P2-1 : JSON valide de forme inattendue → TypeError au chargement, store() relevait à chaque échange de chaque sonde
    for content in ('{"history": {"W1": [{"run_id": "x1", "finished_at": "2026-12-14"}]}}',
                    '{"running": {"W1": {"run_id": "x1", "deadline": 1, "requested_at": 1, "sent_at": "oui"}}, '
                    '"last_end": [], "history": []}',
                    "[" * 100000 + "]" * 100000):
        path = tmp_path / "h.json"
        path.write_text(content, encoding="utf-8")
        st = hst.SelfTestStore(path)  # ne lève jamais
        st.reserve("W1", cmd("a1"), time.time())
        assert st.current("W1", time.time())["run_id"] == "a1"
        for f in tmp_path.glob("h.json*"):
            f.unlink()


def test_the_control_loop_survives_a_broken_self_test_store(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c, **kw: sent.append(c))
    monkeypatch.setattr(hst, "next_stop", lambda uid, now=None: (_ for _ in ()).throw(TypeError("carnet")))
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": []}, None)
    assert sent == ["NOP"]


def test_a_stop_for_a_run_the_probe_does_not_know_is_answered():
    # P2-2 : sonde redémarrée (ou commande jamais reçue) : sans réponse, « Arrêter » bloquait la sonde 2 h
    assert hst.stop_run("never1") == "unknown"
    p = hst.stopped_point(CONFIG, "never1")
    assert p["tags"]["RUN_ID"] == "never1" and p["fields"]["STOPPED"] == 1 and p["fields"]["FAILED"] == 1
    hst._ACCEPTED.append("known1")
    assert hst.stop_run("known1") == "pending"  # acceptée, tir pas encore inscrit : retenu pour le tir


def test_the_probe_answers_a_stop_it_cannot_apply(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    queue = {}  # la vraie file des points de la sonde (st_outage)
    st_mesh.client_command_host_selftest_stop(CONFIG, {"PAYLOAD": {"RUN_ID": "ghost1"}}, queue)
    queued = list(queue.values())
    assert len(queued) == 1 and queued[0]["fields"]["STOPPED"] == 1 and queued[0]["tags"]["RUN_ID"] == "ghost1"
    hst.reserve("W1", cmd("ghost1", 3600), now=100.0)  # côté serveur : la réponse clôt la demande
    hst.still_wanted("W1", "ghost1", now=101.0)
    hst.stop("W1", now=102.0)
    hst.record([dict(queued[0], tags=dict(queued[0]["tags"], SERVER="W1"))], now=103.0)
    assert hst.current("W1", now=104.0) is None and hst.history("W1")[0]["status"] == "stopped"


def test_a_stop_is_sent_again_until_the_probe_answers():
    # P3-3 : posé avant l'envoi, stop_sent_at ne repartait jamais si la session tombait
    hst.reserve("W1", cmd("a1", 3600), now=100.0)
    assert hst.still_wanted("W1", "a1", now=101.0)
    hst.stop("W1", now=200.0)
    assert hst.next_stop("W1", now=201.0) == "a1"
    assert hst.next_stop("W1", now=201.0 + hst.STOP_RESEND_S - 1) is None
    assert hst.next_stop("W1", now=201.0 + hst.STOP_RESEND_S + 1) == "a1"


def test_next_stop_neither_waits_nor_writes_when_nothing_is_stopping(monkeypatch):
    # P3-4 : appelé à chaque échange de chaque sonde ; prenait le verrou du carnet (réécrit avec fsync dessous)
    st = hst.store()
    writes = []
    monkeypatch.setattr(st, "_write", lambda data: writes.append(data))
    held, done = threading.Event(), threading.Event()

    def hold():
        with st.lock:
            held.set()
            done.wait(5)
    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    try:
        t0 = time.monotonic()
        assert hst.next_stop("W1") is None
        assert time.monotonic() - t0 < 0.5
    finally:
        done.set()
        t.join()
    hst.reserve("W1", cmd("a1", 3600), now=100.0)
    hst.still_wanted("W1", "a1", now=101.0)
    hst.stop("W1", now=102.0)
    n = len(writes)
    assert hst.next_stop("W1", now=103.0) == "a1" and len(writes) == n  # rien à écrire : renvoyé après un redémarrage


def test_only_the_last_runs_keep_their_seconds_detail():
    for i in range(hst.KEEP_EVENTS + 3):
        hst.record([point(run_id=f"r{i}", LOSS_EVENTS="[[1,2]]")], now=1000.0 + i)
    rows = hst.history("W1", limit=100)
    assert [bool(r["events"]) for r in rows] == [True] * hst.KEEP_EVENTS + [False] * 3
    assert [bool(r.get("events_dropped")) for r in rows] == [False] * hst.KEEP_EVENTS + [True] * 3  # la page le dit


def test_a_busy_answer_keeps_the_counters_set_aside():
    # P4-5 : la réponse BUSY fermait la fenêtre (last_end = maintenant) alors qu'un autre tir tournait
    hst.reserve("W1", cmd("b1"), now=1000.0)
    assert hst.still_wanted("W1", "b1", now=1001.0)
    hst.record([point(run_id="b1", FAILED=1, BUSY=1)], now=1002.0)
    assert hst.history("W1")[0]["status"] == "busy"
    assert hst.window_load("W1", now=1002.0 + 300) == {"running": False, "ago_s": 0.0}


def test_the_deadline_covers_the_slowest_pass_with_room():
    assert hst.PASS_SLACK_S >= 45


# ------------------------------------------------------------------- audit 3 (2026-12-14)

def test_a_busy_answer_sets_aside_only_what_the_running_test_has_left():
    # P3-1 : demande d'une heure refusée (BUSY) : mise de côté gardée ~2 h au lieu de la fin du tir qui tourne
    hst.reserve("W1", cmd("b1", 3600), now=1000.0)
    assert hst.still_wanted("W1", "b1", now=1001.0)
    hst.record([point(run_id="b1", FAILED=1, BUSY=1, BUSY_LEFT_S=120)], now=1002.0)
    assert hst.window_load("W1", now=1002.0 + 60) == {"running": False, "ago_s": 0.0}
    assert hst.window_load("W1", now=1002.0 + 300) == {"running": False, "ago_s": 180.0}


def test_the_probe_says_how_long_its_running_test_has_left(monkeypatch):
    sent, enqueue = fake_iperf(monkeypatch)
    monkeypatch.setattr(hst, "_CURRENT_END", [hst.time.monotonic() + 100])
    assert hst._RUNNING.acquire(blocking=False)
    try:
        hst._run(CONFIG, command("busy3"), [], enqueue)
    finally:
        hst._RUNNING.release()
    assert 95 <= sent[0]["fields"]["BUSY_LEFT_S"] <= 100


def test_a_late_busy_answer_does_not_move_the_window():
    # P4-1
    hst.record([point(run_id="a0")], now=900.0)  # une demande connue a déjà eu lieu
    hst.reserve("W1", cmd("b2"), now=1000.0)
    assert hst.still_wanted("W1", "b2", now=1001.0)
    end = 1000.0 + hst.run_timeout(30)
    assert hst.window_load("W1", now=end + 10) == {"running": False, "ago_s": 10.0}
    hst.record([point(run_id="b2", FAILED=1, BUSY=1)], now=end + 50)
    assert hst.window_load("W1", now=end + 60) == {"running": False, "ago_s": 60.0}


def test_a_result_without_measure_never_replaces_a_measure():
    # P4-2 : arrêts renvoyés, plusieurs STOPPED « sans mesure » ; le dernier écrasait un partiel réel
    hst.reserve("W1", cmd("s1", 3600), now=1000.0)
    assert hst.still_wanted("W1", "s1", now=1001.0)
    hst.stop("W1", now=1100.0)
    hst.record([point(run_id="s1", STOPPED=1, PARTIAL=1, SECONDS=90, LOST=4, LOSS_PCT=0.01)], now=1110.0)
    hst.record([point(run_id="s1", STOPPED=1, FAILED=1)], now=1500.0)
    r = hst.history("W1")[0]
    assert r["fields"]["SECONDS"] == 90 and r["received_at"] == 1110.0
    assert hst.window_load("W1", now=1510.0)["ago_s"] == 400.0  # le doublon ne repousse pas la fin


def test_a_second_stop_for_an_unknown_run_is_not_answered_twice():
    assert hst.stop_run("ghost2") == "unknown"
    assert hst.stop_run("ghost2") == "pending"


def test_no_stop_is_sent_after_the_deadline():
    # P4-3 : next_stop n'expirait pas : arrêt renvoyé toutes les 30 s pour toujours
    hst.reserve("W1", cmd("x1"), now=100.0)
    assert hst.still_wanted("W1", "x1", now=101.0)
    hst.stop("W1", now=102.0)
    assert hst.next_stop("W1", now=100.0 + hst.run_timeout(30) + 1) is None
    assert "W1" not in hst.store().stopping


def test_the_loader_checks_ids_and_fields(tmp_path):
    # P4-4 et P4-5 : run_id vide accepté ; champ non numérique chargé, puis 500 permanent (verdict)
    import time as _t
    now = _t.time()
    path = tmp_path / "h.json"
    path.write_text(json.dumps({
        "running": {"W1": {"run_id": "", "deadline": now + 999, "requested_at": now, "sent_at": now, "stopping": True},
                    "W2": {"run_id": "-w 9", "deadline": now + 999, "requested_at": now, "sent_at": now}},
        "history": {"W3": [{"run_id": "ok1", "finished_at": now, "fields": {"LOSS_PCT": "x", "LOST": 3, "JUNK": 1},
                            "events": [[1, 2], "x"], "rate_mbps": "fast", "status": 5}]}}), encoding="utf-8")
    st = hst.SelfTestStore(path)
    assert st.running == {} and st.stopping == set()
    r = st.list("W3")[0]
    assert r["fields"] == {"LOST": 3} and r["events"] == [[1, 2]] and r["rate_mbps"] is None
    assert r["verdict"]["status"] and st.overview({"W3"}, now)[0]["last"]["run_id"] == "ok1"


# ------------------------------------------------------------------- audit 4 (2026-12-14)

def test_a_row_without_fields_is_not_a_result(tmp_path):
    # P3 : "fields": null devenait {} : faux verdict « OK », et le vrai résultat en retard était refusé
    import time as _t
    now = _t.time()
    path = tmp_path / "h.json"
    path.write_text(json.dumps({"history": {"W1": [{"run_id": "t1", "finished_at": now, "status": "timed_out",
                                                    "fields": None}]}}), encoding="utf-8")
    st = hst.SelfTestStore(path)
    assert st.status("W1", now)["result"] is None and "fields" not in st.history["W1"][0]
    st.record([point(run_id="t1", LOSS_PCT=50.0, LOST=500, PACKETS=1000)], now + 1)
    assert st.history["W1"][0]["fields"]["LOSS_PCT"] == 50.0


def test_a_late_failed_pass_does_not_count_as_a_measure():
    hst.reserve("W1", cmd("f1"), now=1000.0)
    hst.still_wanted("W1", "f1", now=1001.0)
    bare = hst.stopped_point(CONFIG, "f1")  # le vrai point « arrêté, sans mesure » de la sonde
    hst.record([dict(bare, tags=dict(bare["tags"], SERVER="W1"))], now=1002.0)
    hst.record([point(run_id="f1", STOPPED=1, PARTIAL=1, SECONDS=12, LOSS_PCT=0.5, LOST=5, PACKETS=1000)],
               now=1003.0)
    assert hst.history("W1")[0]["fields"]["SECONDS"] == 12


def test_the_remaining_time_of_a_busy_probe_is_bounded():
    # P4 : BUSY_LEFT_S sans plafond : compteurs mis de côté pour toujours
    hst.reserve("W1", cmd("b3"), now=1000.0)
    hst.still_wanted("W1", "b3", now=1001.0)
    hst.record([point(run_id="b3", FAILED=1, BUSY=1, BUSY_LEFT_S=1e15)], now=1002.0)
    limit = 2 * (hst.MAX_DURATION_S + hst.PASS_SLACK_S)
    assert hst.window_load("W1", now=1002.0 + limit + 60) == {"running": False, "ago_s": 60.0}


def test_the_loader_wants_string_run_ids(tmp_path):
    import time as _t
    now = _t.time()
    path = tmp_path / "h.json"
    path.write_text(json.dumps({"history": {"W1": [{"run_id": 123, "finished_at": now},
                                                   {"run_id": True, "finished_at": now},
                                                   {"run_id": "ok2", "finished_at": now}]}}), encoding="utf-8")
    assert [r["run_id"] for r in hst.SelfTestStore(path).history["W1"]] == ["ok2"]


def test_a_stop_for_an_unknown_run_is_answered_again_after_a_while(monkeypatch):
    # P4 : la réponse peut se perdre (file bornée de la sonde) ; le renvoi d'arrêt doit en obtenir une autre
    clock = [1000.0]
    monkeypatch.setattr(hst.time, "monotonic", lambda: clock[0])
    assert hst.stop_run("zz1") == "unknown"
    assert hst.stop_run("zz1") == "pending"
    clock[0] += hst.STOP_RESEND_S + 1
    assert hst.stop_run("zz1") == "unknown"


def test_a_refused_test_reads_the_end_of_the_running_one(monkeypatch):
    # P4 : _CURRENT_END posé après l'acquisition : un refus entre les deux lisait 0
    sent, enqueue = fake_iperf(monkeypatch)
    monkeypatch.setattr(hst, "_CURRENT_END", [0.0])
    assert hst._claim(command("own1")) is True
    try:
        assert hst._CURRENT_END[0] > hst.time.monotonic() + 30
        hst._run(CONFIG, command("busy4"), [], enqueue)
    finally:
        hst._RUNNING.release()
    assert sent[0]["fields"]["BUSY_LEFT_S"] > 30


# ------------------------------------------------------------------- audit 5 (2026-12-14)

def test_no_ok_verdict_without_a_measured_loss():
    # P3 : {} (ou des métadonnées seules, ou FAILED: true écarté) donnait « The host keeps up … without loss »
    for f in ({}, {"RATE_MBPS": 45.0, "LENGTH": 1200}, hst._clean_fields({"FAILED": True})):
        assert hst.verdict(f)["status"] == "fail" and "no measure" in hst.verdict(f)["text"]


def test_a_stop_for_an_unknown_run_is_answered_despite_jitter(monkeypatch):
    # P4 : même seuil que le renvoi du serveur : un arrêt reçu à 29,9 s restait sans réponse un cycle de plus
    clock = [1000.0]
    monkeypatch.setattr(hst.time, "monotonic", lambda: clock[0])
    assert hst.stop_run("jj1") == "unknown"
    clock[0] += hst.STOP_RESEND_S - 0.1
    assert hst.stop_run("jj1") == "unknown"


def test_a_stop_for_a_finished_run_is_answered(monkeypatch):
    # P4 : tir connu mais fini, résultat perdu dans la file bornée : « pending » à chaque renvoi, serveur bloqué 2 h
    sent, enqueue = fake_iperf(monkeypatch)
    with hst._STOP_LOCK:  # ce que fait run_command, sans fil
        hst._ACCEPTED.append("done1")
    hst._run(CONFIG, command("done1"), [], enqueue)
    assert sent and "done1" not in hst._ACCEPTED
    assert hst.stop_run("done1") == "finished"


def test_record_wants_a_string_run_id():
    hst.record([dict(point(), tags={"SERVER": "W1", "RUN_ID": 123})], now=1000.0)
    assert hst.history("W1") == []


# ------------------------------------------------------------------- audit 6 (2026-12-14)

def test_a_stop_for_a_finished_run_says_so(monkeypatch):
    # P4 : journal « UNKNOWN » pour un tir que la sonde venait de faire (on croyait à une sonde redémarrée)
    sent, enqueue = fake_iperf(monkeypatch)
    with hst._STOP_LOCK:
        hst._ACCEPTED.append("fin1")
    hst._run(CONFIG, command("fin1"), [], enqueue)
    assert hst.stop_run("fin1") == "finished"


def test_the_probe_answers_a_stop_for_a_finished_run(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    monkeypatch.setattr(hst, "stop_run", lambda run_id: "finished")
    queue = {}
    st_mesh.client_command_host_selftest_stop(CONFIG, {"PAYLOAD": {"RUN_ID": "fin2"}}, queue)
    assert [p["fields"]["STOPPED"] for p in queue.values()] == [1]


def test_a_duplicate_command_does_not_forget_the_running_test(monkeypatch):
    # P4 : un RUN_ID reçu deux fois : la réponse BUSY retirait aussi l'entrée du tir en cours
    sent, enqueue = fake_iperf(monkeypatch)
    with hst._STOP_LOCK:
        hst._ACCEPTED.extend(["dup1", "dup1"])
    assert hst._claim(command("dup1"))
    try:
        hst._run(CONFIG, command("dup1"), [], enqueue)  # refusé : occupé
    finally:
        hst._RUNNING.release()
    assert sent[0]["fields"]["BUSY"] == 1
    assert hst.stop_run("dup1") == "pending"
