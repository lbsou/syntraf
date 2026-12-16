"""W4 — diagnostic d'une sonde Windows : auto-test du poste, sonde saine, puis une cause provoquée à la fois.

Le diagnostic (GET /api/v1/clients/<uid>/diagnosis) doit nommer la cause provoquée, pas une autre :
- pause : contrôle « paused » ;
- horloge avancée de 30 s : contrôle « clock » (limite 1 s), la session reste ouverte (la preuve de clé tolère 300 s) ;
- iperf3 tués sans relâche 150 s dans la VM : aucune autre cause que « listeners » ou les données, puis retour.
Chaque remise en état est faite en finally (reprise, resynchronisation de l'horloge vérifiée).
"""
import threading
import time

import pytest

from lablib import topology, winvm

pytestmark = pytest.mark.win

UID = topology.WIN_VM_UID
DIAG = f"/api/v1/clients/{UID}/diagnosis"
SELFTEST = f"/api/v1/clients/{UID}/host-selftest"


def wait_diagnosis(api, done, timeout=180, every=10):
    """Dernier diagnostic pour lequel done(d) est vrai ; AssertionError avec le dernier vu sinon."""
    deadline = time.time() + timeout
    while True:
        d = api.get(DIAG)
        if done(d):
            return d
        assert time.time() < deadline, f"diagnostic inattendu après {timeout} s : {d['failed']} — {d['cause']}"
        time.sleep(every)


def resync_clock():
    winvm.ps("Start-Service w32time -ErrorAction SilentlyContinue; w32tm /resync /force | Out-Null", timeout=60)
    deadline = time.time() + 60
    while abs(winvm.clock_skew_s()) >= 5:
        assert time.time() < deadline, "horloge de la VM non resynchronisée"
        time.sleep(5)


def test_selftest_runs(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    before = (api.get(SELFTEST).get("result") or {}).get("run_id")
    api.post(SELFTEST, {"DURATION_S": 10, "RATE_MBPS": 20})
    deadline = time.time() + 240
    while True:
        st = api.get(SELFTEST)
        result = st.get("result") or {}
        if not st.get("pending") and result.get("run_id") not in (None, before):
            break
        assert time.time() < deadline, f"auto-test sans résultat après 240 s : {st}"
        time.sleep(5)
    assert result["verdict"]["status"] in ("ok", "warn"), result["verdict"]


def test_healthy_probe_has_no_failed_check(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    d = wait_diagnosis(api, lambda d: d["status"] != "fail")
    local = next(c for c in d["checks"] if c["id"] == "local")
    assert local["status"] != "skip", local   # compteurs de pertes locales de Windows reçus


def test_pause_is_named(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    try:
        api.post(f"/api/v1/clients/{UID}/pause", {})
        wait_diagnosis(api, lambda d: d["failed"] == "paused", timeout=60, every=5)
    finally:
        api.post(f"/api/v1/clients/{UID}/resume", {})
    wait_diagnosis(api, lambda d: d["failed"] != "paused", timeout=60, every=5)


def test_clock_ahead_is_named(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    try:
        winvm.ps("Stop-Service w32time -ErrorAction SilentlyContinue; Set-Date (Get-Date).AddSeconds(30) | Out-Null")
        d = wait_diagnosis(api, lambda d: d["failed"] is not None)
        assert d["failed"] == "clock", f"{d['failed']} — {d['cause']}"
    finally:
        resync_clock()
    wait_diagnosis(api, lambda d: d["failed"] != "clock")


KILL_IPERF3_PS = r"""
$end = (Get-Date).AddSeconds(150)
while ((Get-Date) -lt $end) {
    Get-Process iperf3* -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}
"""


def test_killed_iperf3_is_not_misdiagnosed(win_ready, lab_up, api):
    """iperf3 tués sans relâche pendant 150 s : aucune autre cause que les écouteurs ou les mesures, puis retour sans
    échec. Le diagnostic ne la nomme pas forcément, et c'est voulu : il ne signale des mesures absentes qu'après
    NO_DATA_S (600 s, lib/st_flow_watch.py) et la sonde relance ses iperf3 en quelques secondes (vu sur la VM,
    2026-12-16 : rien de signalé en 150 s). Une panne de plus de 10 min doublerait la durée des scénarios."""
    winvm.ensure_reference(api)
    killer = threading.Thread(target=winvm.ps, args=(KILL_IPERF3_PS,), kwargs={"timeout": 210}, daemon=True)
    killer.start()
    seen = set()
    while killer.is_alive():
        seen.add(api.get(DIAG)["failed"])
        time.sleep(5)
    assert seen <= {None, "listeners", "data"}, seen
    wait_diagnosis(api, lambda d: d["status"] != "fail", timeout=240)
