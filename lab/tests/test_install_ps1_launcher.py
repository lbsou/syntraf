"""Lanceur de la tâche planifiée Windows (syntraf-service.cmd, écrit par install.ps1) : un superviseur qui meurt
(tué, plantage de Python) doit être relancé (B407).

Vu sur la VM Windows du lab (2026-12-16, scénario w5) : superviseur tué, la tâche passe à « Ready » (code -1) et
n'est jamais relancée — RestartCount ne couvre que l'échec du lancement, pas une sortie en erreur. La sonde restait
arrêtée jusqu'au redémarrage de Windows (l'enfant orphelin tournait encore, sans personne pour le relancer).

Relecture finale : le lanceur garde ses quatre lignes d'avant B407 et la boucle vient après, pour que le superviseur
puisse l'ajouter aux lanceurs déjà installés (st_updater.upgrade_service_launcher) pendant que cmd.exe les exécute ;
les orphelins du préfixe (python, iperf3) sont arrêtés avant la relance ; l'attente double jusqu'à 300 s.
"""
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_updater  # noqa: E402

CMD_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe")
NEWLINES = pytest.mark.parametrize("newline", ["\r\n", "\n"])   # \n : paquet construit sous Linux

# Faux app\syntraf.py : rend les codes de codes.txt dans l'ordre ; actions.txt, par passage : « orphan » (laisse un
# iperf3 du préfixe derrière lui), « upgrade » (le superviseur met le lanceur à niveau pendant qu'il tourne)
FAKE = r'''import subprocess, sys
from pathlib import Path
here = Path(__file__).parent
runs = here / "runs.txt"
n = len(runs.read_text().splitlines()) if runs.exists() else 0
codes = [int(c) for c in (here / "codes.txt").read_text().split()]
actions = (here / "actions.txt").read_text().split() if (here / "actions.txt").exists() else []
action = actions[n] if n < len(actions) else "-"
if action == "orphan":
    p = subprocess.Popen([str(here.parent / "bin" / "iperf3v.exe"), "-n", "120", "127.0.0.1"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=0x00000008 | 0x00000200)   # détaché, groupe à part, sans les flux du test
    (here / "orphan.pid").write_text(str(p.pid))
if action == "upgrade":
    sys.path.insert(0, ROOT)
    from lib import st_updater
    st_updater.upgrade_service_launcher(str(here), windows=True)
with runs.open("a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
sys.exit(codes[min(n, len(codes) - 1)])
'''


def install_ps1() -> str:
    return (ROOT / "packaging" / "templates" / "install.ps1").read_text(encoding="utf-8-sig")


def launcher_body() -> str:
    text = install_ps1()
    return re.search(r'Set-Content -Path \$launcher -Encoding ASCII -Value @"\r?\n(.*?)\r?\n"@', text, re.S).group(1)


def expand(body: str, tmp_path: Path) -> str:
    """Le lanceur tel qu'install.ps1 l'écrit, ses variables PowerShell remplacées comme PowerShell le ferait."""
    prefix, data = tmp_path / "probe", tmp_path / "data"
    values = {"$dataSub": data, "$py": sys.executable, "$Prefix": prefix, "$conf": tmp_path / "config.toml",
              "$logDir": tmp_path / "log"}
    line = f'"{values["$py"]}" "{prefix}\\app\\syntraf.py" -c "{values["$conf"]}" -l "{values["$logDir"]}"'
    body = body.replace("$cmdLine", line).replace("$q", str(prefix).replace("'", "''")).replace("`$", "$")
    for name, value in values.items():
        body = body.replace(name, str(value))
    return body


def setup(tmp_path: Path, codes, actions=(), newline="\r\n", body=None):
    prefix, data = tmp_path / "probe", tmp_path / "data"
    (prefix / "app").mkdir(parents=True)
    (prefix / "bin").mkdir()
    data.mkdir()
    subprocess.run(["cmd", "/c", "copy", str(Path(r"C:\Windows\System32\PING.EXE")), str(prefix / "bin" / "iperf3v.exe")],
                   check=True, capture_output=True)
    (prefix / "app" / "syntraf.py").write_text(FAKE.replace("ROOT)", repr(str(ROOT)) + ")"), encoding="utf-8")
    (prefix / "app" / "codes.txt").write_text(" ".join(map(str, codes)), encoding="utf-8")
    (prefix / "app" / "actions.txt").write_text(" ".join(actions) or "-", encoding="utf-8")
    text = expand(launcher_body() if body is None else body, tmp_path)
    assert "$" not in text.replace("$_", ""), text
    cmd = prefix / "syntraf-service.cmd"
    cmd.write_bytes(text.replace("\r\n", "\n").replace("\n", newline).encode("ascii") + newline.encode())
    return cmd, prefix / "app"


def run(cmd, timeout=180):
    # stdin fermé : comme sous la tâche planifiée, sans console
    return subprocess.run(["cmd.exe", "/d", "/c", str(cmd)], stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout)


def runs(app: Path) -> int:
    return len((app / "runs.txt").read_text().splitlines())


def alive(pid: int) -> bool:
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    return str(pid) in out


@CMD_ONLY
@NEWLINES
def test_killed_supervisor_is_restarted(tmp_path, newline):
    cmd, app = setup(tmp_path, [-1, 0], newline=newline)   # tué (Stop-Process : -1), puis arrêt voulu
    result = run(cmd)
    assert runs(app) == 2, result.stdout + result.stderr
    assert result.returncode == 0


@CMD_ONLY
@pytest.mark.parametrize("code", [0, 2, 78])   # DELIBERATE_EXITS de lib/st_updater.py
def test_deliberate_exit_is_not_restarted(tmp_path, code):
    cmd, app = setup(tmp_path, [code, 0])
    result = run(cmd)
    assert runs(app) == 1
    assert result.returncode == code


@CMD_ONLY
def test_orphans_of_the_prefix_are_stopped_before_the_restart(tmp_path):
    # superviseur seul tué : son enfant (et ses iperf3) continuait, et le nouveau superviseur voyait le sien refusé
    cmd, app = setup(tmp_path, [-1, 0], actions=["orphan"])
    run(cmd)
    pid = int((app / "orphan.pid").read_text())
    deadline = time.time() + 10
    while alive(pid) and time.time() < deadline:
        time.sleep(0.5)
    assert not alive(pid)


def test_wait_doubles_up_to_300_s():
    body = launcher_body()
    assert "set /a SYNTRAF_WAIT=SYNTRAF_WAIT*2" in body and "if %SYNTRAF_WAIT% gtr 300 set SYNTRAF_WAIT=300" in body
    assert "|| powershell" in body   # ping en échec : pas de boucle sans pause


def test_deliberate_exits_match_the_supervisor():
    stops = {int(c) for c in re.findall(r"if %code%==(\d+) exit /b", launcher_body())}
    assert stops == set(st_updater.DELIBERATE_EXITS)


def old_launcher_body() -> str:
    """Lanceur d'avant B407 (0.45.452 et avant) : les quatre premières lignes de celui d'aujourd'hui."""
    return "\n".join(launcher_body().replace("\r\n", "\n").split("\n")[:4])


def test_new_launcher_starts_with_the_old_one():
    lines = launcher_body().replace("\r\n", "\n").split("\n")
    assert lines[:3] == ["@echo off", "set SYNTRAF_BASE_DIR=$dataSub", 'cd /d "$dataSub"'] and lines[3] == "$cmdLine"


@NEWLINES
def test_supervisor_upgrades_an_old_launcher_to_the_new_one(tmp_path, newline):
    prefix = tmp_path / "probe"
    (prefix / "app").mkdir(parents=True)
    old = expand(old_launcher_body(), tmp_path).replace("\n", newline) + newline
    (prefix / "syntraf-service.cmd").write_bytes(old.encode("ascii"))
    assert st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    got = (prefix / "syntraf-service.cmd").read_bytes().decode("ascii")
    assert got.startswith(old)                                   # ajout seulement : cmd.exe lit au fil de l'eau
    assert got.replace("\r\n", "\n") == expand(launcher_body(), tmp_path).replace("\r\n", "\n") + "\n"
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)   # une seule fois


def test_supervisor_leaves_an_unknown_launcher_alone(tmp_path):
    prefix = tmp_path / "probe"
    (prefix / "app").mkdir(parents=True)
    custom = "@echo off\r\nrem lanceur maison\r\ncall autre.cmd\r\n"
    (prefix / "syntraf-service.cmd").write_text(custom, newline="")
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    assert (prefix / "syntraf-service.cmd").read_text(newline="") == custom
    assert not st_updater.upgrade_service_launcher(str(tmp_path / "absent" / "app"), windows=True)
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=False)   # Linux : rien


@CMD_ONLY
def test_old_launcher_upgraded_while_running_restarts_the_supervisor(tmp_path):
    # le cas des sondes déjà installées : cmd.exe exécute l'ancien lanceur, le superviseur y ajoute la boucle, puis meurt
    cmd, app = setup(tmp_path, [-1, 0], actions=["upgrade"], body=old_launcher_body())
    result = run(cmd)
    assert runs(app) == 2, result.stdout + result.stderr
    assert result.returncode == 0


def test_supervisor_tick_upgrades_the_launcher_on_windows(monkeypatch):
    calls = []
    monkeypatch.setattr(st_updater, "upgrade_service_launcher", lambda base, windows=None: calls.append(base))
    monkeypatch.setattr(st_updater, "maybe_upgrade_supervisor", lambda log_dir=None: False)
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.setenv(st_updater.ENV_BASE, r"C:\Program Files\SYNTRAF\probe\app")
    monkeypatch.setattr(st_updater, "_STARTED", 0)
    monkeypatch.setitem(st_updater._TICK, "next", 0.0)
    monkeypatch.setitem(st_updater._TICK, "launcher", False)
    st_updater.supervisor_upgrade_tick()
    monkeypatch.setitem(st_updater._TICK, "next", 0.0)
    st_updater.supervisor_upgrade_tick()
    assert calls == [r"C:\Program Files\SYNTRAF\probe\app"]   # une fois par processus
