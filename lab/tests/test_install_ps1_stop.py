"""install.ps1 par-dessus une sonde Windows en service : ses processus doivent être finis avant de remplacer python\\.

Vu sur la VM Windows du lab (2026-12-15, scénario w6) : Stop-ScheduledTask rend la main avant que Python soit
arrêté ; « Remove-Item python » échouait alors sur python\\DLLs\\libcrypto-3-x64.dll encore tenue (1 fois sur 3).
"""
import pytest

from test_data_dir_lot42 import PS_ONLY, ps_functions, run_ps

SCRIPTS = pytest.mark.parametrize("script", ["install.ps1", "uninstall.ps1"])


@PS_ONLY
@SCRIPTS
def test_install_waits_for_the_probe_processes_before_replacing_python(tmp_path, script):
    funcs = ps_functions(script, ("Test-UnderPrefix", "Stop-PrefixProcesses") + (("Test-ReusedParent",) if script == "install.ps1" else ()))
    prefix = tmp_path / "Program Files" / "SYNTRAF" / "probe"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{prefix}"\n' + funcs + r"""
New-Item -ItemType Directory -Force "$Prefix\python" | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$Prefix\python\holder.exe"
$p = Start-Process -FilePath "$Prefix\python\holder.exe" -ArgumentList "-n", "120", "127.0.0.1" -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 500
Stop-PrefixProcesses
Remove-Item -Recurse -Force "$Prefix\python"
if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { throw "processus encore là" }
"fini"
"""
    assert run_ps(tmp_path, body).strip().endswith("fini")


@PS_ONLY
@SCRIPTS
def test_stop_prefix_processes_leaves_other_programs_alone(tmp_path, script):
    funcs = ps_functions(script, ("Test-UnderPrefix", "Stop-PrefixProcesses") + (("Test-ReusedParent",) if script == "install.ps1" else ()))
    prefix = tmp_path / "probe"
    other = tmp_path / "probe-autre"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{prefix}"\n$other = "{other}"\n' + funcs + r"""
New-Item -ItemType Directory -Force $Prefix, $other | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$other\holder.exe"
$p = Start-Process -FilePath "$other\holder.exe" -ArgumentList "-n", "30", "127.0.0.1" -WindowStyle Hidden -PassThru
try {
    Stop-PrefixProcesses
    if (-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { throw "programme d'un autre dossier arrêté" }
    "intact"
} finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
"""
    assert run_ps(tmp_path, body).strip().endswith("intact")


@PS_ONLY
@SCRIPTS
def test_user_startup_falls_back_when_windows_gives_none(tmp_path, script):
    """Profil jamais ouvert dans Explorer (installé par un outil de gestion, session « batch ») : GetFolderPath
    rend une chaîne vide ; install.ps1 -User plantait alors sur Join-Path (VM Windows du lab, 2026-12-15)."""
    funcs = ps_functions(script, ("Get-UserStartup",))
    body = f'$ErrorActionPreference = "Stop"\n$env:APPDATA = "{tmp_path / "Roaming"}"\n' + funcs + r"""
$folder = Get-UserStartup -Known ""
if ($folder -ne (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup")) { throw "dossier : $folder" }
if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "dossier absent" }
if ((Get-UserStartup -Known "C:\Ailleurs") -ne "C:\Ailleurs") { throw "dossier connu ignoré" }
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


@PS_ONLY
@SCRIPTS
def test_stop_prefix_processes_does_not_give_up_when_wmi_fails(tmp_path, script):
    # relecture finale : Get-CimInstance en échec (-ErrorAction SilentlyContinue) rendait une liste vide, et l'attente
    # était annulée en silence
    funcs = ps_functions(script, ("Test-UnderPrefix", "Stop-PrefixProcesses") + (("Test-ReusedParent",) if script == "install.ps1" else ()))
    prefix = tmp_path / "probe"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{prefix}"\n' + funcs + r"""
function Get-CimInstance { throw "WMI en panne" }
New-Item -ItemType Directory -Force "$Prefix\python" | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$Prefix\python\holder.exe"
$p = Start-Process -FilePath "$Prefix\python\holder.exe" -ArgumentList "-n", "60", "127.0.0.1" -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 500
Stop-PrefixProcesses 3>$null
if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { Stop-Process -Id $p.Id -Force; throw "processus encore là" }
"fini"
"""
    assert run_ps(tmp_path, body).strip().endswith("fini")


def test_uninstall_does_not_claim_nothing_was_replaced():
    # uninstall.ps1 a déjà retiré la tâche quand il attend les processus : « Rien n'a été remplacé » était faux
    from pathlib import Path
    text = (Path(__file__).resolve().parents[2] / "packaging" / "templates" / "uninstall.ps1").read_text(encoding="utf-8-sig")
    call = next(line for line in text.splitlines() if line.startswith("Stop-PrefixProcesses"))
    assert "-Hint" in call and "uninstall.ps1" in call
