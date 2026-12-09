"""Cibles externes côté serveur (lib/st_targets_server.py) : réception des résultats, envoi des listes aux sondes,
grille de l'interface, garde du canal."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_channel_guard, st_targets, st_targets_server as srv  # noqa: E402


class Probe:
    def __init__(self, uid, status="CONNECTED", caps=("TARGETS",), types=("PING", "STUN", "HTTP", "DNS"),
                 platform="linux-x86_64", since="t0"):
        self.client_uid, self.status, self.capabilities = uid, status, set(caps)
        self.target_types, self.platform, self.status_since = (list(types) if types is not None else None), \
            platform, since


def config(*targets):
    return {"MESH_GROUP": [{"UID": "G"}],
            "SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}, {"UID": "B", "MESH_GROUP_UID_LIST": ["G"]},
                              {"UID": "SOLO", "MESH_GROUP_UID_LIST": []}],
            "TARGET": list(targets)}


STUN = {"UID": "TEAMS", "TYPE": "STUN", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"]}


def result_point(probe, target="TEAMS", type_name="STUN", **fields):
    item = {"UID": target, "TYPE": type_name}
    return st_targets.point(probe, item, dict({"RTT_MS": 30.0, "LOSS_PCT": 0.0}, **fields), {"public_ip": "x"},
                            1000.0, 1000.0, True, 0.4, 200.0)


def store(tmp_path):
    return srv.TargetStore(str(tmp_path / "targets.json"))


def test_receive_keeps_only_assigned(tmp_path):
    s = store(tmp_path)
    cfg = config(STUN)
    other = {"measurement": "SYNTRAF_LATENCY", "tags": {"SERVER": "A"}, "fields": {"RTT_MS": 1}}
    kept = srv.receive([result_point("A"), result_point("SOLO"), result_point("A", target="GONE"), other], cfg, "A",
                       target_store=s)
    targets = [p for p in kept if p["measurement"] == "SYNTRAF_TARGET"]
    assert other in kept and len(targets) == 1 and "DETAIL" not in targets[0]["fields"]
    latest = s.latest()
    assert set(latest) == {("TEAMS", "A")} and latest[("TEAMS", "A")]["detail"] == {"public_ip": "x"}
    assert srv.TargetStore(str(tmp_path / "targets.json")).latest().keys() == latest.keys()   # gardé sur disque


def test_receive_rejects_other_reporter_and_type(tmp_path):
    s = store(tmp_path)
    cfg = config(STUN)
    assert srv.receive([result_point("B")], cfg, "A", target_store=s) == []          # point d'une autre sonde
    assert srv.receive([result_point("A", type_name="PING")], cfg, "A", target_store=s) == []   # mauvais type
    assert s.latest() == {}


def test_tick_pushes_on_change_and_reconnect():
    sent = {}
    commands = {}
    probes = {"A": Probe("A")}
    cfg = config(STUN)
    assert srv.tick(cfg, probes, commands, sent=sent) == ["A"]
    action = commands["A"][-1]
    assert action["ACTION"] == "TARGETS" and [i["UID"] for i in action["TARGETS"]] == ["TEAMS"]
    commands.clear()
    assert srv.tick(cfg, probes, commands, sent=sent) == [] and commands == {}
    probes["A"].status_since = "t1"                                   # reconnectée
    assert srv.tick(cfg, probes, commands, sent=sent) == ["A"]
    cfg["TARGET"][0]["EVERY"] = "5m"                                  # instance modifiée
    assert srv.tick(cfg, probes, commands, sent=sent) == ["A"]
    cfg["TARGET"] = []                                                # plus rien : liste vide envoyée
    assert srv.tick(cfg, probes, commands, sent=sent) == ["A"] and commands["A"][-1]["TARGETS"] == []


def test_tick_pushes_to_probe_without_flows():                      # Review Focus 3
    sent, commands = {}, {}
    cfg = config(dict(STUN, MESH_GROUP_UID_LIST=[], CLIENT_UID_LIST=["SOLO"]))
    assert srv.tick(cfg, {"SOLO": Probe("SOLO")}, commands, sent=sent) == ["SOLO"]
    assert commands["SOLO"][-1]["TARGETS"][0]["UID"] == "TEAMS"


def test_tick_ignores_old_and_disconnected_probes():
    sent, commands = {}, {}
    probes = {"A": Probe("A", caps=(), types=None), "B": Probe("B", status="DISCONNECTED")}
    assert srv.tick(config(STUN), probes, commands, sent=sent) == [] and commands == {}


def test_run_now():
    commands = {}
    probes = {"A": Probe("A"), "B": Probe("B", types=("PING",)), "SOLO": Probe("SOLO")}
    assert srv.run_now(config(STUN), "TEAMS", probes, commands) == ["A"]
    assert commands["A"] == [{"ACTION": "TARGET_RUN", "UID": "TEAMS"}]


def test_grid_states(tmp_path):
    s = store(tmp_path)
    mnat = {"UID": "MN", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["G"]}
    cfg = config(STUN, mnat)
    s.record("A", "TEAMS", "STUN", {"RTT_MS": 30.0, "FAILED": 0}, {}, 1000.0)
    s.record("B", "TEAMS", "STUN", {"RTT_MS": 300.0, "FAILED": 0}, {}, 1000.0)
    probes = {"A": Probe("A"), "B": Probe("B"), "SOLO": Probe("SOLO")}
    g = srv.grid(cfg, probes, target_store=s)
    assert [t["uid"] for t in g["targets"]] == ["MN", "TEAMS"] and g["probes"][0]["uid"] == "A"
    cell = g["cells"]["TEAMS|A"]
    assert cell["state"] == "ok" and cell["value"] == 30.0 and cell["unit"] == "ms"
    assert g["cells"]["TEAMS|B"]["state"] == "warn"
    assert g["cells"]["TEAMS|SOLO"]["state"] == "unassigned"
    assert g["cells"]["MN|A"] == {"state": "skipped", "reason": "Windows only"}
    s.record("A", "TEAMS", "STUN", {"FAILED": 1}, {"error": "No answer"}, 1060.0)
    assert srv.grid(cfg, probes, target_store=s)["cells"]["TEAMS|A"]["state"] == "failed"
    probes["B"].status = "DISCONNECTED"
    s2 = store(tmp_path / "x")
    assert srv.grid(cfg, probes, target_store=s2)["cells"]["TEAMS|B"]["state"] == "pending"


def test_grid_with_invalid_instance(tmp_path):                      # Review Focus 2
    cfg = config(STUN, {"UID": "BAD", "TYPE": "WHAT", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"]})
    g = srv.grid(cfg, {"A": Probe("A")}, target_store=store(tmp_path))
    bad = next(t for t in g["targets"] if t["uid"] == "BAD")
    assert bad["error"] and not any(k.startswith("BAD|") for k in g["cells"])
    assert "TEAMS|A" in g["cells"]


def test_channel_guard_accepts_target():
    assert "SYNTRAF_TARGET" in st_channel_guard.CLIENT_MEASUREMENTS
    kept, rejected = st_channel_guard.authorized_points([result_point("A"), result_point("B")], "A")
    assert len(kept) == 1 and rejected == 1


def test_detail_is_json_text():
    p = result_point("A")
    assert json.loads(p["fields"]["DETAIL"]) == {"public_ip": "x"}


# --------------------------------------------------------------------------------------------- alertes

from lib import st_baseline, st_paths  # noqa: E402


class InMaintenance:
    def covers_node(self, node):
        return True


def paths(tmp_path):
    return st_paths.PathStore(tmp_path / "paths.json")


def test_target_alert_hysteresis(tmp_path):
    book, ps = st_baseline.AlertBook(open_after=3, close_after=3), paths(tmp_path)
    cfg = config(STUN)
    bad, good = {"RTT_MS": 300.0, "FAILED": 0}, {"RTT_MS": 30.0, "FAILED": 0}
    for i in range(2):
        assert srv.judge_result(book, cfg, "A", "TEAMS", bad, 1000 + i, path_store=ps) == []
    assert "open" in srv.judge_result(book, cfg, "A", "TEAMS", bad, 1002, path_store=ps)
    alert = book.open()[0]
    assert alert["KIND"] == "target" and alert["TARGET"] == "TEAMS" and alert["SERVER"] == "A"
    assert alert["METRIC"] == "RTT_MS" and alert["TYPE"] == "STUN" and "300" in alert["explanation"]
    events = [srv.judge_result(book, cfg, "A", "TEAMS", good, 1010 + i, path_store=ps) for i in range(3)]
    assert "close" in events[-1] and book.open() == []


def test_maintenance_suppresses(tmp_path):
    book = st_baseline.AlertBook(open_after=1, close_after=1)
    ev = srv.judge_result(book, config(STUN), "A", "TEAMS", {"FAILED": 1}, 1000, maintenance=InMaintenance(),
                          path_store=paths(tmp_path))
    assert ev == [] and book.open() == [] and book.state == {}


def test_alert_open_requests_path_to_host(tmp_path):
    book, ps = st_baseline.AlertBook(open_after=1, close_after=1), paths(tmp_path)
    srv.judge_result(book, config(STUN), "A", "TEAMS", {"FAILED": 1}, 1000, path_store=ps)
    recs = ps.list()
    assert len(recs) == 1 and recs[0]["source"] == "A" and recs[0]["destination"] == "TEAMS"
    assert recs[0]["target_address"] == "worldaz.tr.teams.microsoft.com"
    srv.judge_result(book, config(STUN), "A", "TEAMS", {"FAILED": 0}, 1001, path_store=ps)
    srv.judge_result(book, config(STUN), "A", "TEAMS", {"FAILED": 1}, 1002, path_store=ps)
    assert len(ps.list()) == 1                                     # une trace par période de refroidissement
    mnat = {"UID": "MN", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["G"]}
    ps2 = paths(tmp_path / "m")
    srv.judge_result(book, config(mnat), "A", "MN", {"FAILED": 1}, 1000, path_store=ps2)
    assert ps2.list() == []                                        # MNAT : pas d'hôte à tracer


def test_deleted_instance_cleans_up(tmp_path):                      # Review Focus 4
    book, s = st_baseline.AlertBook(open_after=1, close_after=1), store(tmp_path)
    cfg = config(STUN)
    srv.receive([result_point("A", FAILED=1)], cfg, "A", target_store=s, book=book, path_store=paths(tmp_path))
    assert book.open() and s.latest()
    gone = config()
    srv.tick(gone, {"A": Probe("A")}, {}, sent={}, book=book, target_store=s)
    assert book.open() == [] and s.latest() == {}
    assert srv.grid(gone, {"A": Probe("A")}, target_store=s)["targets"] == []
    assert srv.receive([result_point("A")], gone, "A", target_store=s, book=book) == []


def test_summary_includes_targets(tmp_path):
    tb = st_baseline.AlertBook(open_after=1, close_after=1)
    srv.judge_result(tb, config(STUN), "A", "TEAMS", {"FAILED": 1}, 1000, path_store=paths(tmp_path))
    s = st_baseline.summary(book=st_baseline.AlertBook(), health_book=st_baseline.AlertBook(), target_book=tb)
    assert [a["KIND"] for a in s["open"]] == ["target"]


def test_known_client_takes_the_target_types_of_its_session():
    """Trouvé au lab : la fiche du client (dict_of_clients) ne recevait pas les types annoncés par la session ; toutes
    les cases de la grille disaient « Probe too old » et aucune liste n'était envoyée."""
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    from lib.st_obj_cc_client import cc_client
    known, session = cc_client("NEW", None, "", False, "A"), cc_client("CONNECTED", None, "", False, "A")
    session.target_types = ["PING", "STUN"]
    st_mesh.adopt_session_fields(known, session)
    assert known.target_types == ["PING", "STUN"]
    old = cc_client("CONNECTED", None, "", False, "A")                     # session d'une sonde plus ancienne
    st_mesh.adopt_session_fields(known, old)
    assert known.target_types is None


def test_a_malformed_detail_never_lets_unfiltered_points_through(tmp_path):   # relecture finale (mineur 1)
    deep = result_point("A")
    deep["fields"]["DETAIL"] = "[" * 200000
    huge = result_point("A")
    huge["fields"]["DETAIL"] = json.dumps({"x": "y" * 100000})
    kept = srv.receive([deep, huge], config(STUN), "A", target_store=store(tmp_path),
                       book=__import__("lib.st_baseline", fromlist=["x"]).AlertBook(), path_store=paths(tmp_path))
    assert len(kept) == 2 and all("DETAIL" not in p["fields"] for p in kept)
    alien = result_point("A", target="NOT_MINE")
    def boom(*a, **k):
        raise RecursionError("deep")
    original, srv.receive = srv.receive, boom
    try:
        other = {"measurement": "SYNTRAF_RX", "tags": {}, "fields": {"X": 1}}
        assert srv.receive_safely([alien, other], config(STUN), "A") == [other]
    finally:
        srv.receive = original


def test_an_alert_closes_when_the_probe_can_no_longer_run_the_type(tmp_path):   # relecture finale (mineur 2)
    from lib import st_baseline
    mnat = {"UID": "M", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["G"]}
    book, s = st_baseline.AlertBook(open_after=1, close_after=1), store(tmp_path)
    cfg = config(mnat)
    win = {"A": Probe("A", types=("PING", "MNAT"), platform="windows-x86_64")}
    srv.receive([result_point("A", target="M", type_name="MNAT", FAILED=1)], cfg, "A", target_store=s, book=book,
                path_store=paths(tmp_path))
    assert book.open()
    srv.tick(cfg, win, {}, sent={}, book=book, target_store=s)
    assert book.open()                                                    # toujours exécutable : reste ouverte
    srv.tick(cfg, {"A": Probe("A", types=("PING",), platform="windows-x86_64")}, {}, sent={}, book=book,
             target_store=s)
    assert book.open() == []                                              # outil désinstallé : refermée


def test_refused_points_are_logged_once_per_probe_and_target(caplog):          # relecture finale (mineur 3)
    import logging
    caplog.set_level(logging.WARNING)
    srv._REFUSED.clear()                                   # d'autres tests ont déjà refusé des points
    points = [result_point("A", target="GONE") for _ in range(500)]
    srv.receive(points, config(STUN), "A")
    srv.receive(points, config(STUN), "A")
    refused = [r for r in caplog.records if "IGNORED" in r.getMessage()]
    assert len(refused) == 1                       # le premier tout de suite ; les suivants comptés pour la ligne suivante


def test_points_of_unknown_targets_share_one_refusal_entry(caplog):   # audit 1, P3 n° 2
    import logging
    caplog.set_level(logging.WARNING)
    srv._REFUSED.clear()
    srv.receive([result_point("A", target=f"X{i}") for i in range(300)], config(STUN), "A")
    assert len(srv._REFUSED) == 1
    assert len([r for r in caplog.records if "IGNORED" in r.getMessage()]) == 1


def test_one_malformed_point_never_drops_the_others(tmp_path, monkeypatch):   # audit 1, P3 n° 3
    isolated = store(tmp_path)                                # jamais <données>/targets.json du dépôt
    monkeypatch.setattr(srv, "store", lambda: isolated)
    monkeypatch.setattr(srv, "_maintenance", lambda now: None)
    srv._REFUSED.clear()
    good, bad = result_point("A"), dict(result_point("A"), fields=5)
    kept = srv.receive_safely([good, bad], config(STUN), "A")
    assert [p["tags"]["TARGET"] for p in kept] == ["TEAMS"] and ("TEAMS", "A") in isolated.latest()
    assert list(srv._REFUSED) == [("A", "#malformed")]           # audit 2 : compté à part des cibles inconnues


def test_a_store_failure_is_not_reported_as_a_malformed_point(tmp_path, monkeypatch, caplog):   # audit 2, P4
    import logging
    caplog.set_level(logging.WARNING)

    class Broken:
        def record(self, *a, **k):
            raise RuntimeError("disk full")
    from lib import st_baseline
    srv._REFUSED.clear()
    points = [result_point("A"), result_point("A"), result_point("A")]
    kept = srv.receive(points, config(STUN), "A", target_store=Broken(), book=st_baseline.AlertBook(),
                       path_store=paths(tmp_path))
    assert len(kept) == 3                                         # audit 3 : la mesure part en base quand même
    assert srv._REFUSED == {}
    assert len([r for r in caplog.records if "disk full" in r.getMessage()]) == 1   # journal limité


def test_tags_that_are_not_a_table_are_a_malformed_point(tmp_path):   # audit 3, P4
    srv._REFUSED.clear()
    p = dict(result_point("A"), tags=[["TARGET", "TEAMS"], ["SERVER", "A"], ["TYPE", "STUN"]])
    assert srv.receive([p], config(STUN), "A", target_store=store(tmp_path)) == []
    assert list(srv._REFUSED) == [("A", "#malformed")]


def test_the_grid_says_when_a_target_has_no_probe(tmp_path):      # décision de l'utilisateur (1-b)
    lonely = dict(STUN, UID="LONELY", MESH_GROUP_UID_LIST=[], CLIENT_UID_LIST=[])
    g = srv.grid(config(STUN, lonely), {"A": Probe("A")}, target_store=store(tmp_path))
    rows = {t["uid"]: t for t in g["targets"]}
    assert rows["LONELY"]["no_probe"] is True and rows["LONELY"]["error"] is None
    assert rows["TEAMS"]["no_probe"] is False


def test_an_unreachable_host_opens_one_alert_not_two(tmp_path):     # mineur reporté n° 7
    from lib import st_baseline
    book = st_baseline.AlertBook(open_after=1, close_after=1)
    ping = {"UID": "P", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"HOST": "h"}}
    srv.judge_result(book, config(ping), "A", "P", {"FAILED": 1, "LOSS_PCT": 100.0}, 1000,
                     path_store=paths(tmp_path))
    assert [a["METRIC"] for a in book.open()] == ["FAILED"]


def test_the_grid_dates_a_result_from_the_pass_not_its_arrival(tmp_path):   # mineur reporté n° 8
    s = store(tmp_path)
    from lib import st_baseline
    srv.receive([result_point("A")], config(STUN), "A", target_store=s, book=st_baseline.AlertBook(),
                now=5000.0, path_store=paths(tmp_path))
    assert s.latest()[("TEAMS", "A")]["at"] == 1000.0                 # début de la passe (point « time »)


def test_a_tick_stays_cheap_with_many_probes_and_targets():          # mineur reporté n° 4
    import time
    groups = [{"UID": f"G{i}"} for i in range(10)]
    probes = [{"UID": f"P{i:03d}", "MESH_GROUP_UID_LIST": [f"G{i % 10}"]} for i in range(200)]
    targets = [{"UID": f"T{i:02d}", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": [f"G{i % 10}"],
                "PARAMS": {"HOST": "h"}} for i in range(50)]
    cfg = {"MESH_GROUP": groups, "SERVER_CLIENT": probes, "TARGET": targets}
    clients = {p["UID"]: Probe(p["UID"]) for p in probes}
    sent = {}
    srv.tick(cfg, clients, {}, sent=sent)
    assert len(sent) == 200
    t0 = time.perf_counter()
    for _ in range(3):
        srv.tick(cfg, clients, {}, sent=sent)                       # régime établi : rien à envoyer
    assert (time.perf_counter() - t0) / 3 < 0.3                      # 1,6 s par tour avant


def test_a_precomputed_plan_gives_the_same_lists():
    cfg = config(STUN, {"UID": "I", "TYPE": "IPERF3", "EVERY": "5m", "CLIENT_UID_LIST": ["A", "B"],
                        "PARAMS": {"HOST": "h"}})
    plan = st_targets.assignments(cfg)
    for probe in ("A", "B", "SOLO"):
        assert st_targets.payload_for(probe, cfg, ["STUN", "IPERF3"], "linux-x86_64", plan) == \
            st_targets.payload_for(probe, cfg, ["STUN", "IPERF3"], "linux-x86_64")


def test_the_grid_warns_when_iperf3_probes_no_longer_fit_the_interval(tmp_path):   # mineur reporté n° 5
    heavy = {"UID": "I", "TYPE": "IPERF3", "EVERY": "5m", "CLIENT_UID_LIST": ["A", "B", "SOLO"],
             "PARAMS": {"HOST": "h", "DURATION_S": 60, "DIRECTION": "both"}}
    rows = {t["uid"]: t for t in srv.grid(config(STUN, heavy), {}, target_store=store(tmp_path))["targets"]}
    assert rows["I"]["warning"].startswith("Too short for 3 probes") and rows["TEAMS"]["warning"] is None


def test_results_still_unsaved_are_written_at_shutdown(tmp_path, monkeypatch):   # mineur reporté n° 1
    import atexit
    s = srv.TargetStore(tmp_path / "targets.json")
    s.record("A", "T", "PING", {"RTT_MS": 1.0}, {}, 100.0)
    s.record("A", "T", "PING", {"RTT_MS": 2.0}, {}, 160.0)           # dans les 10 s : pas encore écrit
    assert srv.TargetStore(tmp_path / "targets.json").latest()[("T", "A")]["at"] == 100.0
    s.flush()
    assert srv.TargetStore(tmp_path / "targets.json").latest()[("T", "A")]["at"] == 160.0
    registered = []
    monkeypatch.setattr(atexit, "register", registered.append)
    monkeypatch.setattr(srv, "_STORE", [])
    monkeypatch.setattr("lib.st_global.DefaultValues.SYNTRAF_DATA_DIR", str(tmp_path))
    assert registered == [srv.store().flush]                          # appelé à l'arrêt (sys.exit du signal)


def test_shutdown_writes_nothing_when_nothing_is_pending(tmp_path):
    # Sans quoi tout processus qui a touché au magasin (un test) laissait un targets.json vide à l'arrêt
    s = srv.TargetStore(tmp_path / "targets.json")
    s.flush()
    assert not (tmp_path / "targets.json").exists()
    s.record("A", "T", "PING", {"RTT_MS": 1.0}, {}, 100.0)          # premier résultat : écrit tout de suite
    (tmp_path / "targets.json").unlink()
    s.flush()
    assert not (tmp_path / "targets.json").exists()                  # rien en attente


def test_a_connected_probe_left_out_is_logged_once(tmp_path, caplog):   # audit 5 : diagnostic de B308 au lab
    import logging
    caplog.set_level(logging.INFO)
    srv.CONTEXT["forgot"], srv.CONTEXT["skipped"] = None, None
    old = {"A": Probe("A", types=None)}
    for _ in range(3):
        srv.tick(config(STUN), old, {}, sent={}, target_store=store(tmp_path))
    lines = [r.getMessage() for r in caplog.records if "LEFT OUT" in r.getMessage()]
    assert len(lines) == 1 and "A" in lines[0] and "Probe too old" in lines[0]
