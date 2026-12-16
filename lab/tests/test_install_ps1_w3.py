"""install.ps1, lot W3 (audit des commits 1900298 et 8b4c596) : lanceurs arrêtés, ancêtre de l'installateur épargné,
sonde en mode utilisateur remplacée par une installation en service, échec avant remplacement.

Chaque test tourne sous pwsh 7 ET sous Windows PowerShell 5.1 (install.cmd utilise powershell.exe)."""
import os
import shutil
import subprocess
import time

import pytest

from test_data_dir_lot42 import TEMPLATES, ps_functions

SHELLS = [s for s in (shutil.which("pwsh"), shutil.which("powershell")) if s]
SHELL = pytest.mark.parametrize("shell", SHELLS, ids=lambda s: os.path.basename(s).lower())
WINDOWS = pytest.mark.skipif(os.name != "nt" or not SHELLS, reason="PowerShell sous Windows")


def run_with(shell, tmp_path, body, timeout=240):
    script = tmp_path / "run.ps1"
    script.write_text(body, encoding="utf-8-sig")
    out = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                         capture_output=True, text=True, timeout=timeout)
    assert out.returncode == 0, out.stdout[-1500:] + out.stderr[-1500:]
    return out.stdout


def template_text(name):
    return (TEMPLATES / name).read_text(encoding="utf-8-sig")


@WINDOWS
@SHELL
def test_the_cmd_running_the_installer_is_not_a_launcher(tmp_path, shell):
    """Le cmd.exe d'un « cmd /c ""<ancien>\\paquets\\...\\install.cmd"" » (outil de déploiement) contient le préfixe et
    « .cmd » : il n'est pas un lanceur et ne doit pas être arrêté (code de sortie perdu pour l'appelant)."""
    funcs = ps_functions("install.ps1", ("Test-UnderPrefix", "Test-ReusedParent", "Stop-PrefixProcesses"))
    new, old = tmp_path / "nouveau", tmp_path / "ancien"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{new}"\n$old = "{old}"\n' + funcs + r"""
New-Item -ItemType Directory -Force "$old\paquets\syntraf-probe", $Prefix | Out-Null
Set-Content "$old\paquets\syntraf-probe\install.cmd" "@echo off`r`nping -n 60 127.0.0.1 >nul`r`n"
Set-Content "$old\syntraf-service.cmd" "@echo off`r`nping -n 60 127.0.0.1 >nul`r`n"
$installer = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"`"$old\paquets\syntraf-probe\install.cmd`" -Server x`"" -WindowStyle Hidden -PassThru
$launcher = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"$old\syntraf-service.cmd`"" -WindowStyle Hidden -PassThru
try {
    Start-Sleep -Milliseconds 800
    Stop-PrefixProcesses -Dir $old
    if (Get-Process -Id $launcher.Id -ErrorAction SilentlyContinue) { throw "lanceur encore là" }
    if (-not (Get-Process -Id $installer.Id -ErrorAction SilentlyContinue)) { throw "cmd.exe de l'installateur arrêté" }
    "ok"
} finally { foreach ($x in $installer, $launcher) { Stop-Process -Id $x.Id -Force -ErrorAction SilentlyContinue } }
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


@WINDOWS
@SHELL
def test_an_ancestor_of_the_installer_is_never_stopped(tmp_path, shell):
    """Installateur lancé par un cmd.exe qui exécute lui-même <dossier>\\syntraf-service.cmd : il en est l'ancêtre."""
    funcs = ps_functions("install.ps1", ("Test-UnderPrefix", "Test-ReusedParent", "Stop-PrefixProcesses"))
    old, new = tmp_path / "ancien", tmp_path / "nouveau"
    old.mkdir()
    new.mkdir()
    inner = tmp_path / "inner.ps1"
    inner.write_text(f'$ErrorActionPreference = "Stop"\n$Prefix = "{new}"\n' + funcs + f"""
$parent = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
Stop-PrefixProcesses -Dir "{old}"
Start-Sleep -Milliseconds 500
Set-Content "{tmp_path}\\result.txt" $(if (Get-Process -Id $parent -ErrorAction SilentlyContinue) {{ "ancetre-vivant" }} else {{ "ancetre-arrete" }})
""", encoding="utf-8-sig")
    (old / "syntraf-service.cmd").write_text(
        f'@echo off\r\n"{shell}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{inner}" > "{tmp_path}\\inner.log" 2>&1\r\n', encoding="utf-8")
    proc = subprocess.Popen(f'cmd.exe /c ""{old}\\syntraf-service.cmd""', creationflags=0x08000000)
    try:
        proc.wait(timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
    log = (tmp_path / "inner.log").read_text(errors="replace") if (tmp_path / "inner.log").exists() else ""
    assert (tmp_path / "result.txt").exists(), log
    assert (tmp_path / "result.txt").read_text().strip() == "ancetre-vivant"


# ------------------------------------------------------------------------------ 6 : échec avant remplacement

@WINDOWS
@SHELL
def test_a_failed_stop_restarts_the_tasks_that_were_running(tmp_path, shell):
    """Ancienne installation arrêtée (B416), puis l'arrêt du dossier courant échoue : « rien n'a été remplacé » doit
    rester vrai pour la sonde, dont la tâche est relancée ; une tâche qui ne tournait pas n'est pas démarrée."""
    funcs = ps_functions("install.ps1", ("Stop-BeforeReplacement",))
    body = '$ErrorActionPreference = "Stop"\n$Prefix = "C:\\courant"\n' + funcs + r"""
$script:log = @()
function Get-ScheduledTask { param($TaskName, $ErrorAction) [pscustomobject]@{ State = $(if ($TaskName -eq "SYNTRAF probe") { "Running" } else { "Ready" }) } }
function Stop-ScheduledTask { param($TaskName, $ErrorAction) $script:log += "stop:$TaskName" }
function Start-ScheduledTask { param($TaskName, $ErrorAction) $script:log += "start:$TaskName" }
function Stop-PrefixProcesses { param([string]$Dir, [string]$Hint, $TimeoutMs) if (-not $Dir) { throw "Processus encore en marche sous C:\courant. Rien n'a été remplacé." } }
$message = ""
try { Stop-BeforeReplacement -TaskNames @("SYNTRAF probe", "SYNTRAF autre") -PreviousDirs @("C:\ancien") -StopTasks $true 3>$null }
catch { $message = "$_" }
if ($message -notlike "*Rien n'a été remplacé*") { throw "erreur d'origine perdue : $message" }
if (($script:log -join ",") -ne "stop:SYNTRAF probe,stop:SYNTRAF autre,start:SYNTRAF probe") { throw "journal : $($script:log -join ',')" }
# l'avertissement dit que l'installation existante a été relancée
$warnings = @()
try { Stop-BeforeReplacement -TaskNames @("SYNTRAF probe") -PreviousDirs @() -StopTasks $true 3>&1 | ForEach-Object { $warnings += "$_" } } catch { }
if (-not ($warnings -like "*relancées*SYNTRAF probe*")) { throw "avertissement : $warnings" }
# mode utilisateur : aucune tâche touchée
$script:log = @()
try { Stop-BeforeReplacement -TaskNames @("SYNTRAF probe") -PreviousDirs @() -StopTasks $false 3>$null } catch { }
if ($script:log.Count) { throw "tâche touchée en mode utilisateur : $($script:log -join ',')" }
"ok"
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


def test_install_calls_the_guarded_stop_before_replacing_anything():
    text = template_text("install.ps1")
    assert text.index("Stop-BeforeReplacement -TaskNames") < text.index("New-Item -ItemType Directory -Force $Prefix, $DataDir")


# ------------------------------------------------------------------------------ 4 : sonde en mode utilisateur

@WINDOWS
@SHELL
def test_a_service_install_removes_the_user_mode_shortcut_it_stopped_and_says_so(tmp_path, shell):
    """Le message disait « elle ne démarre plus » alors que le raccourci de démarrage la relançait à l'ouverture de
    session ; la commande conseillée (sans -User) ne le retirait pas. Règle : install.ps1 refuse -User quand une sonde
    admin existe (une seule sonde par poste) ; l'inverse la remplace, arrêt ET raccourci retiré."""
    funcs = ps_functions("install.ps1", ("Get-ShortcutPrefix", "Select-OtherPrefixes", "Get-UserShortcutPrefix",
                                         "Remove-ReplacedUserShortcut", "Get-PreviousInstallLine"))
    user, startup, new = tmp_path / "user prefix", tmp_path / "Startup", tmp_path / "nouveau"
    body = f'$ErrorActionPreference = "Stop"\n$role = "probe"\n$Prefix = "{new}"\n$user = "{user}"\n$startup = "{startup}"\n' + funcs + r"""
New-Item -ItemType Directory -Force $user, $startup, $Prefix | Out-Null
$lnk = Join-Path $startup "SYNTRAF probe.lnk"
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath = "$env:SystemRoot\System32\cmd.exe"
$s.Arguments = "`"$user\syntraf-user.pyw`" `"$user\data`""
$s.Save()
if ((Get-UserShortcutPrefix -Startup $startup) -ne $user) { throw "dossier du raccourci : $(Get-UserShortcutPrefix -Startup $startup)" }
$userPrefixes = @(Select-OtherPrefixes @(Get-UserShortcutPrefix -Startup $startup))
if ($userPrefixes.Count -ne 1) { throw "dossier utilisateur non retenu" }
if (Remove-ReplacedUserShortcut @() -Startup $startup) { throw "retiré sans sonde utilisateur" }
if (-not (Test-Path -LiteralPath $lnk)) { throw "raccourci retiré à tort" }
if (-not (Remove-ReplacedUserShortcut $userPrefixes -Startup $startup)) { throw "raccourci non retiré" }
if (Test-Path -LiteralPath $lnk) { throw "raccourci encore là" }
$line = Get-PreviousInstallLine $userPrefixes[0] $true $true
if ($line -notlike "*raccourci de démarrage est retiré*" -or $line -notlike "*uninstall.ps1 -User -Prefix*") { throw "message : $line" }
$line = Get-PreviousInstallLine "C:\x" $false $false
if ($line -like "*-User*" -or $line -like "*raccourci*") { throw "message d'une installation en service : $line" }
"ok"
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


# ------------------------------------------------------------------------------ W4

@WINDOWS
@SHELL
def test_a_reused_pid_is_not_an_ancestor_of_the_installer(tmp_path, shell):
    """W4 : la recherche des ancêtres suivait ParentProcessId sans comparer les heures de création ; le parent mort d'un
    processus dont le numéro a été réutilisé par un python de la sonde faisait épargner ce python. Un ancêtre a été créé
    avant son enfant : le « parent » créé après ne l'est pas (arrêté), un vrai ancêtre plus ancien reste épargné."""
    funcs = ps_functions("install.ps1", ("Test-UnderPrefix", "Test-ReusedParent", "Stop-PrefixProcesses"))
    prefix = tmp_path / "probe"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{prefix}"\n' + funcs + r"""
New-Item -ItemType Directory -Force "$Prefix\python" | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$Prefix\python\holder.exe"
function Start-Holder { Start-Process -FilePath "$Prefix\python\holder.exe" -ArgumentList "-n", "120", "127.0.0.1" -WindowStyle Hidden -PassThru }
$realCim = Get-Command Get-CimInstance -CommandType Cmdlet
$script:holder = $null; $script:holderDate = $null
function Get-CimInstance {
    [CmdletBinding()] param([Parameter(Position = 0)]$ClassName)
    $mine = & $realCim -ClassName Win32_Process -Filter "ProcessId=$PID"
    & $realCim -ClassName Win32_Process | ForEach-Object {
        $parent = $_.ParentProcessId; $date = $_.CreationDate
        if ($_.ProcessId -eq $PID) { $parent = $script:holder.Id }
        if ($_.ProcessId -eq $script:holder.Id) { $date = $script:holderDate }
        [pscustomobject]@{ Name = $_.Name; ProcessId = $_.ProcessId; ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; ParentProcessId = $parent; CreationDate = $date }
    }
}
$me = & $realCim -ClassName Win32_Process -Filter "ProcessId=$PID"
# 1. « parent » créé APRÈS ce processus : numéro réutilisé, ce n'est pas un ancêtre
$script:holder = Start-Holder; $script:holderDate = $me.CreationDate.AddHours(1)
Start-Sleep -Milliseconds 500
Stop-PrefixProcesses
if (Get-Process -Id $script:holder.Id -ErrorAction SilentlyContinue) { Stop-Process -Id $script:holder.Id -Force; throw "python au numéro réutilisé épargné" }
# 2. vrai ancêtre : créé avant
$script:holder = Start-Holder; $script:holderDate = $me.CreationDate.AddHours(-1)
Start-Sleep -Milliseconds 500
try {
    $caught = ""
    try { Stop-PrefixProcesses -TimeoutMs 3000 } catch { $caught = "$_" }
    if (-not (Get-Process -Id $script:holder.Id -ErrorAction SilentlyContinue)) { throw "vrai ancêtre arrêté" }
} finally { Stop-Process -Id $script:holder.Id -Force -ErrorAction SilentlyContinue }
"ok"
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


@WINDOWS
@SHELL
def test_a_service_install_in_the_folder_of_a_user_mode_probe_removes_its_shortcut(tmp_path, shell):
    """W4 : Select-OtherPrefixes écarte $Prefix, donc le raccourci de la sonde en mode utilisateur installée dans le même
    dossier n'était pas retiré (une seconde sonde revenait à l'ouverture de session)."""
    funcs = ps_functions("install.ps1", ("Get-ShortcutPrefix", "Select-OtherPrefixes", "Get-UserShortcutPrefix",
                                         "Test-UserShortcutIsHere", "Remove-ReplacedUserShortcut"))
    here, other, startup = tmp_path / "sonde", tmp_path / "autre", tmp_path / "Startup"
    body = f'$ErrorActionPreference = "Stop"\n$role = "probe"\n$Prefix = "{here}"\n$other = "{other}"\n$startup = "{startup}"\n' + funcs + r"""
New-Item -ItemType Directory -Force $Prefix, $other, $startup | Out-Null
function New-Shortcut($dir) {
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $startup "SYNTRAF probe.lnk"))
    $s.TargetPath = "$env:SystemRoot\System32\cmd.exe"
    $s.Arguments = "`"$dir\syntraf-user.pyw`" `"$dir\data`""
    $s.Save()
}
New-Shortcut $Prefix
$others = @(Select-OtherPrefixes @(Get-UserShortcutPrefix -Startup $startup))
if ($others.Count -ne 0) { throw "le dossier courant ne devrait pas être « autre »" }
if (-not (Test-UserShortcutIsHere -Startup $startup)) { throw "raccourci du dossier courant non reconnu" }
if (-not (Remove-ReplacedUserShortcut (@($others) + @($Prefix)) -Startup $startup)) { throw "raccourci non retiré" }
if (Test-Path -LiteralPath (Join-Path $startup "SYNTRAF probe.lnk")) { throw "raccourci encore là" }
# raccourci d'un autre dossier : pas « ici »
New-Shortcut $other
if (Test-UserShortcutIsHere -Startup $startup) { throw "raccourci d'un autre dossier pris pour celui d'ici" }
Remove-Item (Join-Path $startup "SYNTRAF probe.lnk")
if (Test-UserShortcutIsHere -Startup $startup) { throw "sans raccourci" }
"ok"
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


def test_install_removes_the_shortcut_of_the_user_probe_in_its_own_folder():
    text = template_text("install.ps1")
    assert "Remove-ReplacedUserShortcut (@($userPrefixes) + @(if ($userShortcutHere) { $Prefix }))" in text


# ------------------------------------------------------------------------------ W5

@WINDOWS
@SHELL
def test_a_real_parent_is_not_reused_in_the_repeated_hour_of_a_clock_change(tmp_path, shell):
    """W5 : à l'heure répétée de novembre, deux heures locales ne se comparent pas : le parent créé à 01:30 (heure d'été,
    première fois) paraît plus jeune que l'enfant créé à 01:20 (heure normale, seconde fois). Tolérance quand
    les deux heures sont ambiguës (audit 5 : une seule ne suffit pas) ; hors de cette heure, comparaison stricte."""
    funcs = ps_functions("install.ps1", ("Test-ReusedParent",))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + r"""
$z = [TimeZoneInfo]::FindSystemTimeZoneById("Eastern Standard Time")
$t = { param($p, $c) Test-ReusedParent $(if ($p) { [datetime]$p }) $(if ($c) { [datetime]$c }) $z }
if (& $t "2026-11-01 01:30" "2026-11-01 01:20") { throw "vrai parent de l'heure répétée jugé réutilisé" }
if (& $t "2026-11-01 01:10" "2026-11-01 01:20") { throw "parent plus ancien jugé réutilisé" }
if (-not (& $t "2026-11-01 03:30" "2026-11-01 01:20")) { throw "numéro réutilisé deux heures plus tard non détecté" }
# audit 5 : une seule des deux heures ambiguë, l'ordre est certain (l'autre est avant ou après toute l'heure répétée)
if (-not (& $t "2026-11-01 01:30" "2026-11-01 00:50")) { throw "parent ambigu postérieur à un enfant d'avant l'heure répétée non détecté" }
if (-not (& $t "2026-11-01 02:10" "2026-11-01 01:30")) { throw "parent d'après l'heure répétée non détecté" }
if (-not (& $t "2026-06-15 10:30" "2026-06-15 10:20")) { throw "hors changement d'heure : comparaison stricte" }
if (& $t "2026-06-15 10:10" "2026-06-15 10:20") { throw "hors changement d'heure : vrai parent" }
if (& $t $null "2026-06-15 10:20") { throw "heure inconnue : jamais réutilisé" }
"ok"
"""
    assert run_with(shell, tmp_path, body).strip().endswith("ok")


def test_the_ancestor_walk_uses_the_clock_change_safe_comparison():
    text = template_text("install.ps1")
    assert "Test-ReusedParent $me.CreationDate $childStart" in text and "$me.CreationDate -gt $childStart" not in text
