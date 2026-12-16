"""install.ps1, lot W2b : installation dans un autre préfixe alors qu'une sonde tourne ailleurs (B416), Windows réglé
en UTF-8 (page OEM 65001), iperf3 choisi par l'utilisateur dans un dossier « bin ».

Vu sur la VM Windows du lab (audit W1, 2026-12-16) : installer dans un autre préfixe laissait le superviseur, l'enfant,
iperf3 et le cmd.exe du lanceur de l'ancienne installation à côté de la nouvelle, avec la même identité de sonde.
"""
import os
import re
import subprocess
from pathlib import Path

import pytest

from test_data_dir_lot42 import PS_ONLY, TEMPLATES, ps_functions, run_ps

ROOT = Path(__file__).resolve().parents[2]


def template_text(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8-sig")


# ------------------------------------------------------------------------------ 1 : l'ancienne installation s'arrête

@PS_ONLY
def test_previous_install_folder_is_found_from_the_task_action_and_the_shortcut(tmp_path):
    funcs = ps_functions("install.ps1", ("Get-LauncherPrefix", "Get-ShortcutPrefix"))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + r"""
if ((Get-LauncherPrefix '"C:\Anciens Fichiers\SYNTRAF\probe\syntraf-service.cmd"') -ne 'C:\Anciens Fichiers\SYNTRAF\probe') { throw "tâche" }
if ((Get-LauncherPrefix 'C:\x\y\syntraf-service.cmd') -ne 'C:\x\y') { throw "sans guillemets" }
if (Get-LauncherPrefix 'C:\Windows\System32\cmd.exe') { throw "autre programme pris pour un lanceur" }
if ((Get-ShortcutPrefix '"C:\Users\a\Programs\probe\syntraf-user.pyw" "C:\d" -c "C:\c"') -ne 'C:\Users\a\Programs\probe') { throw "raccourci" }
if (Get-ShortcutPrefix '"C:\Users\a\autre.pyw" x') { throw "raccourci étranger" }
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


@PS_ONLY
def test_only_other_existing_folders_are_candidates(tmp_path):
    funcs = ps_functions("install.ps1", ("Select-OtherPrefixes",))
    mine, other, gone = tmp_path / "nouveau", tmp_path / "ancien", tmp_path / "disparu"
    mine.mkdir()
    other.mkdir()
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{mine}"\n' + funcs + f"""
$got = @(Select-OtherPrefixes @("{mine}", "{str(mine).upper()}\\", "{other}", "{str(other).lower()}", "{gone}", ""))
if ($got.Count -ne 1 -or $got[0] -ine "{other}") {{ throw "candidats : $got" }}
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


@PS_ONLY
def test_old_prefix_processes_are_stopped_and_nothing_else(tmp_path):
    funcs = ps_functions("install.ps1", ("Test-UnderPrefix", "Test-ReusedParent", "Stop-PrefixProcesses"))
    new, old, third = tmp_path / "nouveau", tmp_path / "ancien", tmp_path / "tiers"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{new}"\n$old = "{old}"\n$third = "{third}"\n' + funcs + r"""
New-Item -ItemType Directory -Force "$old\python", "$third", $Prefix | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$old\python\holder.exe"
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$third\holder.exe"
# lanceur de l'ancien dossier : cmd.exe (exécutable de System32) reconnu à sa ligne de commande
Set-Content "$old\syntraf-service.cmd" "@echo off`r`nping -n 120 127.0.0.1 >nul`r`n"
$launcher = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"$old\syntraf-service.cmd`"" -WindowStyle Hidden -PassThru
$a = Start-Process -FilePath "$old\python\holder.exe" -ArgumentList "-n", "120", "127.0.0.1" -WindowStyle Hidden -PassThru
$b = Start-Process -FilePath "$third\holder.exe" -ArgumentList "-n", "60", "127.0.0.1" -WindowStyle Hidden -PassThru
try {
    Start-Sleep -Milliseconds 800
    Stop-PrefixProcesses -Dir $old
    if (Get-Process -Id $a.Id -ErrorAction SilentlyContinue) { throw "processus de l'ancien dossier encore là" }
    if (Get-Process -Id $launcher.Id -ErrorAction SilentlyContinue) { throw "lanceur de l'ancien dossier encore là" }
    if (-not (Get-Process -Id $b.Id -ErrorAction SilentlyContinue)) { throw "processus d'un tiers arrêté" }
    "ok"
} finally { foreach ($x in $a, $b, $launcher) { Stop-Process -Id $x.Id -Force -ErrorAction SilentlyContinue } }
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


@PS_ONLY
def test_a_process_that_will_not_stop_names_the_old_folder_and_how_to_remove_it(tmp_path):
    funcs = ps_functions("install.ps1", ("Test-UnderPrefix", "Test-ReusedParent", "Stop-PrefixProcesses"))
    new, old = tmp_path / "nouveau", tmp_path / "ancien"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{new}"\n$old = "{old}"\n' + funcs + r"""
function Stop-Process { }
New-Item -ItemType Directory -Force "$old\python", $Prefix | Out-Null
Copy-Item "$env:SystemRoot\System32\PING.EXE" "$old\python\holder.exe"
$a = Start-Process -FilePath "$old\python\holder.exe" -ArgumentList "-n", "20", "127.0.0.1" -WindowStyle Hidden -PassThru
try {
    try { Stop-PrefixProcesses -TimeoutMs 1500 -Dir $old -Hint "uninstall.ps1 -Prefix '$old'"; throw "aucune erreur" }
    catch { if ("$_" -notlike "*sous $old*holder*uninstall.ps1 -Prefix*") { throw "message : $_" } }
    "ok"
} finally { Microsoft.PowerShell.Management\Stop-Process -Id $a.Id -Force -ErrorAction SilentlyContinue }
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


def test_install_stops_the_previous_install_before_anything_is_replaced():
    text = template_text("install.ps1")
    # W3 : l'arrêt est dans Stop-BeforeReplacement (qui relance ce qui tournait si l'arrêt échoue), appelée avant tout remplacement
    stop_old = text.index("Stop-BeforeReplacement -TaskNames")
    assert text.index("@(Get-OtherPrefixes)") < stop_old < text.index("New-Item -ItemType Directory -Force $Prefix, $DataDir")
    assert "Stop-PrefixProcesses -Dir $previous" in text
    assert "uninstall.ps1$(if ($UserPrevious) { ' -User' }) -Prefix '$Previous'" in text   # dit comment retirer l'ancien dossier


@PS_ONLY
def test_uninstall_of_the_old_folder_leaves_the_task_of_the_newer_install(tmp_path):
    funcs = ps_functions("uninstall.ps1", ("Test-UnderPrefix", "Test-OwnedLauncher"))
    old, new = tmp_path / "ancien", tmp_path / "nouveau"
    body = f'$ErrorActionPreference = "Stop"\n$Prefix = "{old}"\n' + funcs + f"""
New-Item -ItemType Directory -Force "{old}", "{new}" | Out-Null
Set-Content "{new}\\syntraf-service.cmd" "x"
if (Test-OwnedLauncher '"{new}\\syntraf-service.cmd"') {{ throw "tâche d'une autre installation prise pour la sienne" }}
if (-not (Test-OwnedLauncher '"{old}\\syntraf-service.cmd"')) {{ throw "sa propre tâche refusée" }}
if (-not (Test-OwnedLauncher '{tmp_path}\\disparu\\syntraf-service.cmd')) {{ throw "installation disparue" }}
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


# ------------------------------------------------------------------------------ 2 : Windows en UTF-8 (OEMCP 65001)

@PS_ONLY
def test_utf8_codepage_accepts_accents_and_writes_no_bom(tmp_path):
    funcs = ps_functions("install.ps1", ("Get-CmdEncoding", "Test-CmdReadable", "Write-CmdFile"))
    out = tmp_path / "u.cmd"
    body = '$ErrorActionPreference = "Stop"\n' + funcs + f"""
$enc = Get-CmdEncoding -CodePage 65001
foreach ($p in "C:\\Users\\B\u00eata", "C:\\Users\\\u0141ukasz", "C:\\SYNTRAF\\Pr\u0f40") {{
    if (-not (Test-CmdReadable $p $enc)) {{ throw "refusé sous UTF-8 : $p" }}
}}
Write-CmdFile '{out}' "@echo off`ncd /d `"C:\\Users\\B\u00eata`"" $enc
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")
    raw = out.read_bytes()
    assert raw == '@echo off\r\ncd /d "C:\\Users\\B\u00eata"\r\n'.encode("utf-8")   # pas de BOM, \xc3\xaa pour « ê »


@PS_ONLY
@pytest.mark.parametrize("page,ok,refused", [(932, "C:\\Users\u30c6\u30b9\u30c8", "C:\\Users\u0f40"),
                                             (936, "C:\\Users\u6d4b\u8bd5", "C:\\Users\u0f40"),
                                             (850, "C:\\Users\\\u00c9ric", "C:\\Users\u0141")])
def test_multibyte_and_single_byte_pages_rely_on_the_strict_encoding(tmp_path, page, ok, refused):
    # pages multioctets (932, 936, 949, 950) : IsSingleByte est faux, mais le texte y est écrivable
    funcs = ps_functions("install.ps1", ("Get-CmdEncoding", "Test-CmdReadable"))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + f"""
$enc = Get-CmdEncoding -CodePage {page}
if (-not (Test-CmdReadable "{ok}" $enc)) {{ throw "refusé : {ok}" }}
if (Test-CmdReadable "{refused}" $enc) {{ throw "accepté : {refused}" }}
if (-not (Test-CmdReadable "C:\\Program Files\\SYNTRAF" $enc)) {{ throw "ASCII" }}
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


# ------------------------------------------------------------------------------ 4 : iperf3 choisi par l'utilisateur

def iperf_run(tmp_path, old_path: str):
    funcs = ps_functions("install.ps1", ("Write-Utf8", "Update-IperfPath"))
    conf = tmp_path / "config.toml"
    original = f'[GLOBAL]\r\nIPERF3_BINARY_PATH = "{old_path}"\r\nLOG_TO = "file"\r\n'
    conf.write_bytes(original.encode("utf-8"))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + f"""
Update-IperfPath '{conf}' 'C:/Nouveau/bin/iperf3v.exe'
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")
    return original, conf.read_bytes().decode("utf-8")


@PS_ONLY
def test_an_existing_iperf3v_chosen_by_the_user_elsewhere_is_kept(tmp_path):
    mine = tmp_path / "outils" / "bin"
    mine.mkdir(parents=True)
    (mine / "iperf3v.exe").write_bytes(b"MZ")
    path = str(mine / "iperf3v.exe").replace("\\", "/")
    original, text = iperf_run(tmp_path, path)
    assert text == original


@PS_ONLY
def test_the_iperf3_of_an_existing_syntraf_install_is_replaced(tmp_path):
    old = tmp_path / "ancien"
    (old / "bin").mkdir(parents=True)
    (old / "app").mkdir()
    (old / "bin" / "iperf3v.exe").write_bytes(b"MZ")
    (old / "app" / "syntraf.py").write_text("x")
    path = str(old / "bin" / "iperf3v.exe").replace("\\", "/")
    original, text = iperf_run(tmp_path, path)
    assert text == original.replace(path, "C:/Nouveau/bin/iperf3v.exe")


@PS_ONLY
def test_a_missing_iperf3v_is_replaced(tmp_path):
    path = str(tmp_path / "disparu" / "bin" / "iperf3v.exe").replace("\\", "/")
    original, text = iperf_run(tmp_path, path)
    assert text == original.replace(path, "C:/Nouveau/bin/iperf3v.exe")
