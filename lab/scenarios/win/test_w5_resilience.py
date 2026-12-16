"""W5 — robustesse de la sonde Windows en service : iperf3 tués, processus SYNTRAF tués, redémarrage de Windows.

La sonde doit revenir seule à chaque fois (superviseur, puis tâche planifiée qui se relance), et les six flux LAB_WIN
reprendre.
"""
import time
from datetime import datetime, timezone

import pytest

from lablib import winvm

pytestmark = pytest.mark.win

PROBE_PROCS_PS = r"""
$root = Join-Path $env:ProgramFiles 'SYNTRAF\probe'
$all = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -like "$root\*" })
$ids = $all | ForEach-Object { $_.ProcessId }
# superviseur : son parent n'est pas un python de la sonde (cmd.exe de la tâche) ; enfant : lancé par le superviseur
$all | ForEach-Object { "$($_.ProcessId) $(if ($ids -contains $_.ParentProcessId) { 'enfant' } else { 'superviseur' })" }
"""
REBOOT_TIMEOUT_S = 600
# Mise à jour Windows qui attend un redémarrage : Restart-Computer l'installe, la VM reste inutilisable des heures puis
# redémarre seule (KB5143579, 2026-12-16) ; le scénario ne mesure alors plus la sonde
UPDATE_REBOOT_PENDING_PS = r"""
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
@($keys | Where-Object { Test-Path $_ }).Count
"""


def probe_processes() -> dict[str, list[int]]:
    out = {"superviseur": [], "enfant": []}
    for line in winvm.ps(PROBE_PROCS_PS).split("\n"):
        if line.strip():
            pid, role = line.split()
            out[role].append(int(pid))
    return out


def test_killed_iperf3_comes_back(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    since = datetime.now(timezone.utc)
    winvm.ps("Get-Process iperf3* -ErrorAction SilentlyContinue | Stop-Process -Force")
    winvm.wait_win_flows(since, timeout=240)


def test_killed_probe_child_is_restarted_by_its_supervisor(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    procs = probe_processes()
    assert procs["superviseur"] and procs["enfant"], procs
    since = datetime.now(timezone.utc)
    winvm.ps(f"Stop-Process -Id {','.join(map(str, procs['enfant']))} -Force")
    winvm.wait_connected(api, timeout=240, approve=False)
    assert probe_processes()["superviseur"] == procs["superviseur"]   # le superviseur, lui, n'a pas bougé
    winvm.wait_win_flows(since, timeout=240)


def test_killed_supervisor_is_restarted_by_its_launcher(win_ready, lab_up, api):
    winvm.ensure_reference(api)
    procs = probe_processes()
    since = datetime.now(timezone.utc)
    winvm.ps(f"Stop-Process -Id {','.join(map(str, procs['superviseur'] + procs['enfant']))} -Force")
    deadline = time.time() + 120   # le lanceur de la tâche relance le superviseur après 10 s (B407)
    while not probe_processes()["superviseur"]:
        assert time.time() < deadline, "superviseur non relancé après 120 s"
        time.sleep(10)
    winvm.wait_connected(api, timeout=240, approve=False)
    winvm.wait_win_flows(since, timeout=240)


def test_windows_reboot(win_ready, lab_up, api):
    if int(winvm.ps(UPDATE_REBOOT_PENDING_PS)):
        pytest.skip("mise à jour Windows en attente de redémarrage : l'installer d'abord (redémarrage de plusieurs heures)")
    winvm.ensure_reference(api)
    since = datetime.now(timezone.utc)
    winvm.run("Restart-Computer -Force", timeout=60)
    deadline = time.time() + REBOOT_TIMEOUT_S
    while winvm.reachable(timeout=2):            # attendre la coupure
        assert time.time() < deadline, "la VM n'a pas redémarré"
        time.sleep(3)
    while not winvm.reachable(timeout=2):        # puis le retour de SSH
        assert time.time() < deadline, f"VM injoignable {REBOOT_TIMEOUT_S} s après le redémarrage"
        time.sleep(5)
    # SSH répond des minutes avant PowerShell (3 min de lenteur au démarrage) : attendre une vraie réponse
    winvm.wait_responsive(max(deadline - time.time(), 30))
    assert winvm.install_state()["task"] == "Running"
    winvm.wait_connected(api, timeout=300, approve=False)
    winvm.wait_win_flows(since, timeout=300)
