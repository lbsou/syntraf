"""Planificateur des cibles externes sur la sonde (lib/st_target_scheduler.py), sur une horloge simulée : créneaux
synchronisés alignés, décalages stables, créneau sauté si la passe précédente tourne encore, exclusivité de MNAT et
d'IPERF3, horloge non synchronisée, pas de rafale après une veille, exécutant qui lève."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_targets, st_target_scheduler as ts  # noqa: E402

BASE = 1_000_000.0  # heure SYNTRAF = monotone + BASE


class Clock:
    def __init__(self, synced=True):
        self.synced = synced

    def read(self, mono=None):
        return (mono + BASE, 0.5, 1) if self.synced else None


def item(uid="T", type_name="PING", every=60, sync=True, **extra):
    i = {"UID": uid, "TYPE": type_name, "EVERY_S": every, "SYNCHRONIZED": sync, "PARAMS": {"HOST": "h"}, **extra}
    i["FP"] = st_targets.fingerprint(i)
    return i


def sched(probe="A", clock=None, runners=None):
    return ts.Scheduler(probe, runners=runners if runners is not None else {}, clock=clock or Clock(),
                        wall=lambda: 42.0)


def test_synchronized_slots_align():
    a, b = sched("A"), sched("B")
    for s in (a, b):
        s.set_targets([item()], mono_now=0.0)
    assert a.due(19.0) == [] and b.due(19.0) == []
    ja, jb = a.due(20.0), b.due(20.0)                    # BASE + 20 = 1 000 020, multiple de 60
    assert len(ja) == len(jb) == 1 and ja[0]["slot"] == jb[0]["slot"] and ja[0]["slot"] % 60 == 0
    assert ja[0]["aligned"] is True


def test_unsynchronized_offsets_stable():
    s = sched("A")
    s.set_targets([item(sync=False)], mono_now=0.0)
    first = s.next_slot_of("T")
    assert (first - st_targets.offset_for("A", "T", 60, False)) % 60 == 0
    s.set_targets([item(sync=False)], mono_now=5.0)       # même empreinte : même rythme
    assert s.next_slot_of("T") == first


def test_skip_when_still_running():
    s = sched()
    s.set_targets([item()], mono_now=0.0)
    jobs = s.due(100.0)
    assert len(jobs) == 1
    assert s.due(200.0) == [] and s.skipped("T") == 1      # toujours en cours : créneau sauté
    s.finish("T")
    assert len(s.due(300.0)) == 1


def test_mnat_exclusive():
    s = sched()
    s.set_targets([item("M", "MNAT", 900, True), item("I", "IPERF3", 900, False, OFFSET_S=0.0)], mono_now=0.0)
    jobs = s.due(2000.0)
    assert len(jobs) == 1
    other = "I" if jobs[0]["uid"] == "M" else "M"
    assert s.next_slot_of(other) > 2000.0 + BASE            # l'autre attend le créneau suivant


def test_iperf3_imposed_offset():
    s = sched()
    s.set_targets([item("I", "IPERF3", 900, False, OFFSET_S=300.0)], mono_now=0.0)
    assert (s.next_slot_of("I") - 300.0) % 900 == 0


def test_unsynced_clock_runs_unaligned():
    s = sched(clock=Clock(synced=False))
    s.set_targets([item()], mono_now=0.0)
    jobs = s.due(100.0)
    assert len(jobs) == 1 and jobs[0]["aligned"] is False
    p = s.execute(jobs[0], runners={"PING": lambda params, deadline: ({"RTT_MS": 1.0}, {})})
    assert p["fields"]["ALIGNED"] == 0 and p["fields"]["FAILED"] == 0 and p["tags"]["SERVER"] == "A"


def test_no_catch_up_burst():                           # Review Focus 1
    s = sched()
    s.set_targets([item()], mono_now=0.0)
    assert len(s.due(100.0)) == 1
    s.finish("T")
    assert len(s.due(100.0 + 7200)) == 1                 # deux heures de veille : une seule passe
    s.finish("T")
    assert s.due(100.0 + 7201) == []
    assert s.next_slot_of("T") <= BASE + 100.0 + 7200 + 60


def test_runner_exception_becomes_failed():
    s = sched()
    s.set_targets([item()], mono_now=0.0)
    job = s.due(100.0)[0]

    def boom(params, deadline):
        raise RuntimeError("kaboom")
    p = s.execute(job, runners={"PING": boom})
    assert p["fields"]["FAILED"] == 1 and "kaboom" in json.loads(p["fields"]["DETAIL"])["error"]
    p = s.execute(job, runners={})
    assert p["fields"]["FAILED"] == 1 and "not available" in json.loads(p["fields"]["DETAIL"])["error"]


def test_set_targets_changed_fp_resets():
    s = sched()
    s.set_targets([item(every=60)], mono_now=0.0)
    s.set_targets([item(every=3600)], mono_now=1.0)
    assert (s.next_slot_of("T")) % 3600 == 0
    s.set_targets([], mono_now=2.0)
    assert s.due(10_000.0) == [] and s.next_slot_of("T") is None


def test_run_now():
    s = sched()
    s.set_targets([item(every=3600)], mono_now=0.0)
    assert s.run_now("T") is True and s.run_now("NOPE") is False
    jobs = s.due(1.0)
    assert len(jobs) == 1 and jobs[0]["uid"] == "T"


def test_probe_commands(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import st_mesh
    calls = []
    monkeypatch.setattr(ts.MANAGER, "sync", lambda config, q, e: calls.append(("sync", config.get("TARGETS"))))
    monkeypatch.setattr(ts.MANAGER, "run_now", lambda uid: calls.append(("run", uid)))
    cfg = {"CLIENT": {"CLIENT_UID": "A"}, "GLOBAL": {}}
    st_mesh.client_command_targets(cfg, {"PAYLOAD": {"TARGETS": [item()]}}, {})
    st_mesh.client_command_target_run(cfg, {"PAYLOAD": {"UID": "T"}})
    assert cfg["TARGETS"][0]["UID"] == "T" and calls == [("sync", cfg["TARGETS"]), ("run", "T")]
    st_mesh.client_command_targets(cfg, {"PAYLOAD": {"TARGETS": "junk"}}, {})
    assert cfg["TARGETS"] == []                                   # liste illisible : plus aucune cible
    assert "TARGETS" in st_mesh.CLIENT_CAPABILITIES
    greeting = st_mesh.client_target_greeting(cfg)
    assert {"PING", "TCP_CONNECT", "DNS", "HTTP", "STUN"} <= set(greeting["TARGET_TYPES"])


class SlowClock:
    """Horloge SYNTRAF qui avance 100 ppm moins vite que la monotone (QPC sous Windows, NTP qui ralentit)."""

    def read(self, mono=None):
        return (mono * 0.9999 + BASE, 0.5, 1)


def test_a_drifting_clock_keeps_the_planned_slot():          # relecture finale I2
    s = sched(clock=SlowClock())
    s.set_targets([item()], mono_now=0.0)
    slots = []
    for _ in range(5):
        at = s.entries["T"]["due"]
        jobs = s.due(at)
        assert len(jobs) == 1, (at, jobs)
        assert jobs[0]["aligned"] is True and jobs[0]["slot"] % 60 == 0
        slots.append(jobs[0]["slot"])
        s.finish("T")
        assert s.due(at + 0.001) == []                      # jamais deux passes pour un créneau
    assert [b - a for a, b in zip(slots, slots[1:])] == [60] * 4 and s.skipped("T") == 0


def test_a_late_pass_says_it_is_not_aligned():               # réveil de veille, saut d'horloge
    s = sched()
    s.set_targets([item()], mono_now=0.0)
    jobs = s.due(20.0 + 3600)
    assert len(jobs) == 1 and jobs[0]["aligned"] is False and jobs[0]["slot"] == 20.0 + 3600 + BASE


SHUTDOWN = """
import sys, threading, time
sys.path.insert(0, sys.argv[1])
from lib import st_targets, st_target_scheduler as ts
started = threading.Event()
def slow(params, deadline):
    started.set()
    time.sleep(30)
    return {"RTT_MS": 1.0}, {}
class Clock:
    def read(self, mono=None):
        return (mono, 0.5, 1)
i = {"UID": "T", "TYPE": "PING", "EVERY_S": 60, "SYNCHRONIZED": True, "PARAMS": {"HOST": "h"}}
i["FP"] = st_targets.fingerprint(i)
s = ts.Scheduler("A", runners={"PING": slow}, clock=Clock())
s.set_targets([i])
s.run_now("T")
s.start([], lambda q, p: q.append(p))
assert started.wait(10)
sys.exit(0)
"""


def test_a_running_pass_never_delays_the_probe_shutdown():   # relecture finale I3
    import subprocess
    import time
    t0 = time.monotonic()
    r = subprocess.run([sys.executable, "-c", SHUTDOWN, str(Path(__file__).resolve().parents[2])],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert time.monotonic() - t0 < 10, "la sortie a attendu la passe en cours"


def test_a_pass_late_beyond_the_clock_drift_is_not_aligned():  # audit 1, P3 n° 1
    """La tolérance couvre la dérive possible de l'horloge sur un intervalle (500 ppm), pas un retard de veille."""
    s = sched()
    s.set_targets([item(every=86400)], mono_now=0.0)
    at = s.entries["T"]["due"]
    assert s.due(at + 40)[0]["aligned"] is True               # 40 s sur un jour : dans la dérive possible
    s.finish("T")
    s.set_targets([item(every=86400, sync=False)], mono_now=0.0)
    at = s.entries["T"]["due"]
    job = s.due(at + 600)[0]                                  # 10 min de retard sur un jour : pas aligné
    assert job["aligned"] is False and job["slot"] == at + 600 + BASE


def test_a_runner_that_kills_its_worker_never_stops_the_others():  # audit 1, P4 n° 7
    import threading
    import time

    class Boom(BaseException):
        pass
    calls, results = [], []
    done = threading.Event()

    def runner(params, deadline):
        calls.append(1)
        if len(calls) == 1:
            raise Boom()
        done.set()
        return {"RTT_MS": 1.0}, {}
    s = ts.Scheduler("A", runners={"PING": runner}, clock=Clock(), workers=1)
    s.set_targets([item()])
    s.start(results, lambda q, p: q.append(p))
    s.run_now("T")
    deadline = time.monotonic() + 5
    while len(calls) < 1 and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.2)
    s.run_now("T")
    assert done.wait(5), "le seul exécutant est mort : plus aucune passe"


def test_a_manual_run_waits_while_an_exclusive_pass_runs():          # mineur reporté n° 11
    s = sched()
    s.set_targets([item("M", "MNAT", 900, True), item("I", "IPERF3", 900, False, OFFSET_S=0.0)], mono_now=0.0)
    s.run_now("M")
    assert [j["uid"] for j in s.due(1.0)] == ["M"]
    s.run_now("I")
    assert s.due(2.0) == []                                          # MNAT tourne : iperf3 attend…
    assert s.due(950.0) == [] and s.entries["I"]["due"] > 950.0      # échéance passée : replanifiée (pas de boucle)
    s.finish("M")
    assert [j["uid"] for j in s.due(951.0)] == ["I"]                  # …mais la demande n'est pas perdue


def test_an_older_server_stops_the_targets(monkeypatch):            # mineur reporté n° 15
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    s = sched()
    s.set_targets([item()], mono_now=0.0)
    monkeypatch.setattr(ts.MANAGER, "scheduler", s)
    cfg = {"CLIENT": {}, "TARGETS": [item()]}
    st_mesh.client_note_acceptance(cfg, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": {"CAPABILITIES": ["PMTU"]}})
    assert cfg["TARGETS"] == [] and s.entries == {}
