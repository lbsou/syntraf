"""W2 — sonde installée sans droits d'administrateur (install.ps1 -User), par un compte standard de la VM.

En mode utilisateur la sonde n'ouvre aucun port (NO_INBOUND) : elle ouvre elle-même ses mesures. Les pairs du groupe
LAB_WIN (c6, c4, c5) sont tous derrière un NAT et n'en ouvrent aucune vers elle : aucun flux n'y est possible, par
construction. Le scénario vérifie donc l'installation, la connexion, la survie de la sonde à la fin de la session
qui l'a lancée, puis une désinstallation qui ne laisse rien. Le compte standard est ouvert par une tâche planifiée
ponctuelle (winvm.run_as_user) : par SSH avec une clé, il recevrait un jeton que WMI refuse. install.ps1 -User refuse tant que la configuration de la
sonde administrateur existe : celle-ci est désinstallée avec -Purge (rétablie ensuite, nouvelle clé approuvée).
"""
import time

import pytest

from lablib import winpkg, winvm

pytestmark = pytest.mark.win

USER = winvm.USER_ACCOUNT
USER_PROBE_PS = rf"""
$base = 'C:\Users\{USER}\AppData\Local'
$left = @()
foreach ($p in "$base\Programs\SYNTRAF\probe", "$base\SYNTRAF\probe",
               "C:\Users\{USER}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\SYNTRAF probe.lnk") {{
    if (Test-Path $p) {{ $left += $p }}
}}
$left -join '|'
"""
OWNER_PS = rf"""
Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like 'C:\Users\{USER}\AppData\Local\Programs\SYNTRAF\probe\*' }} |
    ForEach-Object {{ (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User }} | Sort-Object -Unique
"""


def install_user_mode(api):
    winvm.ensure_user_account()
    if winvm.install_state().get("mode") == "admin":
        winvm.uninstall(purge=True)
    winvm.deploy_package(winpkg.probe_zip(), user_mode=True)
    return winvm.wait_connected(api)  # données du compte : nouvelle clé, changement de clé approuvé


def test_user_mode_install_runs_and_connects(win_ready, lab_up, api, reference_restored):
    install_user_mode(api)
    state = winvm.install_state()
    assert state["mode"] == "user" and state["task"] is None  # aucune tâche planifiée : raccourci du dossier Démarrage
    assert winvm.ps(OWNER_PS).split() == [USER]               # elle tourne sous le compte standard, pas en SYSTEM
    time.sleep(30)                                            # la session qui l'a lancée est fermée depuis
    assert winvm.wait_connected(api, timeout=30, approve=False)["connected"]


def test_user_mode_uninstall_leaves_nothing(win_ready, lab_up, api, reference_restored):
    if winvm.install_state().get("mode") != "user":
        install_user_mode(api)
    winvm.uninstall(purge=True, user_mode=True)
    assert winvm.ps(USER_PROBE_PS).strip() == ""
    assert winvm.ps(OWNER_PS).strip() == ""
