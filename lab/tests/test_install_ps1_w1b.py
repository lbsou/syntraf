"""install.ps1, lot W1b : préfixe accentué (P3), réinstallation dans un autre préfixe (iperf3, P4).

Vu sur la VM Windows du lab (chasse W1, 2026-12-16) : `install.ps1 -Prefix 'C:\\SYNTRAF-tests\\Pré dir'` écrivait le
lanceur syntraf-service.cmd en ASCII (« é » devenait « ? ») : python ne démarrait jamais, la tâche restait Running et
l'installateur disait « installé ». Réinstaller dans un autre préfixe sans -Purge laissait IPERF3_BINARY_PATH de
l'ancien préfixe : la sonde sortait en code 79 en boucle.
"""
import subprocess
import sys
from pathlib import Path

import pytest

from test_data_dir_lot42 import PS_ONLY, TEMPLATES, powershell, ps_functions, run_ps

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_updater  # noqa: E402


def oem_codepage() -> int:
    import winreg  # Windows seulement : importé ici pour que le module se collecte sous Linux
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Nls\CodePage") as key:
        return int(winreg.QueryValueEx(key, "OEMCP")[0])


# ----------------------------------------------------------------------------------- P3 : lanceur et préfixe accentué

@PS_ONLY
def test_launcher_is_written_in_the_oem_codepage_cmd_reads(tmp_path):
    # cmd.exe lit un .cmd dans la page de code OEM (sous SYSTEM : OEMCP du système), pas en ASCII
    funcs = ps_functions("install.ps1", ("Get-CmdEncoding", "Write-CmdFile"))
    prefix = "C:\\SYNTRAF-tests\\Pr\u00e9 \u00e8 \u00e0 \u00e7 \u00c9"
    body = '$ErrorActionPreference = "Stop"\n' + funcs + f"""
Write-CmdFile '{tmp_path / "l.cmd"}' "@echo off`ncd /d `"{prefix}`"" (Get-CmdEncoding)
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")
    expected = f'@echo off\r\ncd /d "{prefix}"\r\n'.encode(f"cp{oem_codepage()}")
    assert (tmp_path / "l.cmd").read_bytes() == expected


@PS_ONLY
def test_cmd_encoding_refuses_what_cmd_cannot_read(tmp_path):
    funcs = ps_functions("install.ps1", ("Get-CmdEncoding", "Test-CmdReadable"))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + """
$enc = Get-CmdEncoding
if (-not (Test-CmdReadable "C:\\SYNTRAF-tests\\Pr\u00e9 \u00c9 \u00e8 \u00e0 \u00e7" $enc)) { throw "accents courants refusés" }
if (-not (Test-CmdReadable "C:\\Program Files\\SYNTRAF\\probe" $enc)) { throw "ASCII refusé" }
if (Test-CmdReadable "C:\\SYNTRAF\\Pr\u0f40" $enc) { throw "caractère illisible accepté" }
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")


def package_copy(tmp_path: Path) -> Path:
    pkg = tmp_path / "pkg"
    (pkg / "payload").mkdir(parents=True)
    (pkg / "payload" / "ROLE").write_text("probe")
    (pkg / "payload" / "VERSION").write_text("0.0.0-test")
    (pkg / "install.ps1").write_text((TEMPLATES / "install.ps1").read_text(encoding="utf-8"), encoding="utf-8-sig")
    return pkg


@PS_ONLY
def test_install_refuses_an_unreadable_prefix_before_touching_anything(tmp_path):
    pkg = package_copy(tmp_path)
    prefix, data = tmp_path / "Pr\u0f40", tmp_path / "data"
    out = subprocess.run([powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                          str(pkg / "install.ps1"), "-NoService", "-Server", "10.0.0.1", "-Token", "abcde",
                          "-Prefix", str(prefix), "-DataDir", str(data)],
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240)
    assert out.returncode != 0
    assert "cmd.exe" in out.stdout + out.stderr, out.stdout + out.stderr
    assert not prefix.exists() and not data.exists()   # rien n'a été créé


# ----------------------------------------------------------------------------------- P3 (d) : le superviseur

def test_upgrade_leaves_a_non_ascii_launcher_alone(tmp_path):
    prefix = tmp_path / "Pr\u00e9 dir"
    (prefix / "app").mkdir(parents=True)
    launcher = prefix / "syntraf-service.cmd"
    for text in ('@echo off\r\ncd /d "C:\\Pr\u00e9 dir"\r\n"C:\\Pr\u00e9 dir\\python.exe" "C:\\Pr\u00e9 dir\\app\\syntraf.py"\r\n',
                 '@echo off\r\n"C:\\Pr\u00e9 dir\\python.exe" "C:\\Pr\u00e9 dir\\app\\syntraf.py"\r\n'
                 + st_updater.LAUNCHER_MARKER + "\r\n"):
        raw = text.encode("cp850")
        launcher.write_bytes(raw)
        assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
        assert launcher.read_bytes() == raw


def test_upgrade_does_not_raise_on_an_old_launcher_in_an_accented_prefix(tmp_path):
    # lanceur d'avant W1b écrit en ASCII : « é » y est devenu « ? » ; la mise à niveau ne lève pas, ne touche à rien
    prefix = tmp_path / "Pr\u00e9 dir"
    (prefix / "app").mkdir(parents=True)
    launcher = prefix / "syntraf-service.cmd"
    raw = b'@echo off\r\n"C:\\Pr? dir\\python\\python.exe" "C:\\Pr? dir\\app\\syntraf.py" -c x\r\n'
    launcher.write_bytes(raw)
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    assert launcher.read_bytes() == raw


# ----------------------------------------------------------------------------------- P4 : iperf3 d'un autre préfixe

PS_IPERF = ("Write-Utf8", "Update-IperfPath")


def iperf_after(tmp_path, value_line):
    funcs = ps_functions("install.ps1", PS_IPERF)
    conf = tmp_path / "config.toml"
    original = f'[CLIENT]\r\nTOKEN = "x"\r\n\r\n[GLOBAL]\r\n{value_line}\r\nLOG_TO = "file"\r\n'
    conf.write_bytes(original.encode("utf-8"))
    body = '$ErrorActionPreference = "Stop"\n' + funcs + f"""
Update-IperfPath '{conf}' 'C:/Nouveau $1/bin/iperf3v.exe'
"ok"
"""
    assert run_ps(tmp_path, body).strip().endswith("ok")
    return original, conf.read_bytes().decode("utf-8")


@PS_ONLY
@pytest.mark.parametrize("old", ["C:/Program Files/SYNTRAF/probe/bin/iperf3v.exe",
                                 "C:/SYNTRAF-tests/Pr\u00e9 dir/bin/iperf3v.exe",
                                 "c:/old/BIN/IPERF3V.EXE"])
def test_reinstall_points_iperf3_to_the_new_prefix(tmp_path, old):
    original, text = iperf_after(tmp_path, f'IPERF3_BINARY_PATH = "{old}"')
    assert text == original.replace(old, "C:/Nouveau $1/bin/iperf3v.exe")   # seul le chemin change (CRLF gardés)


@PS_ONLY
@pytest.mark.parametrize("line", ['IPERF3_BINARY_PATH = "D:/outils/iperf3.exe"', 'IPERF3_BINARY_PATH = "DISABLE"',
                                  'IPERF3_BINARY_PATH = "D:/outils/iperf3v.exe"', "# IPERF3_BINARY_PATH = \"C:/x/bin/iperf3v.exe\""])
def test_reinstall_never_touches_an_iperf3_chosen_by_the_user(tmp_path, line):
    original, text = iperf_after(tmp_path, line)
    assert text == original
