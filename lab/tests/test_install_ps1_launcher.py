"""Lanceur de la tâche planifiée Windows (syntraf-service.cmd, écrit par install.ps1) : un superviseur qui meurt
(tué, plantage de Python) doit être relancé (B407).

Vu sur la VM Windows du lab (2026-12-16, scénario w5) : superviseur tué, la tâche passe à « Ready » (code -1) et
n'est jamais relancée — RestartCount ne couvre que l'échec du lancement, pas une sortie en erreur. La sonde restait
arrêtée jusqu'au redémarrage de Windows (l'enfant orphelin tournait encore, sans personne pour le relancer).

Relecture finale : le lanceur garde ses quatre lignes d'avant B407 et la boucle vient après, pour que le superviseur
puisse l'ajouter aux lanceurs déjà installés (st_updater.upgrade_service_launcher) pendant que cmd.exe les exécute ;
les orphelins du préfixe (python, iperf3) sont arrêtés avant la relance ; l'attente double jusqu'à 300 s.
"""
import os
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
# upgrade_service_launcher ne sert que sous Windows et construit ses chemins avec ntpath : un chemin POSIX
# (/tmp/...) n'y est pas absolu, ces essais n'ont de sens que sur un vrai chemin Windows
WINDOWS_PATHS = pytest.mark.skipif(sys.platform != "win32", reason="chemins Windows (ntpath)")
NEWLINES = pytest.mark.parametrize("newline", ["\r\n", "\n"])   # \n : paquet construit sous Linux

# Faux app\syntraf.py : rend les codes de codes.txt dans l'ordre ; actions.txt, par passage : « orphan » (laisse un
# iperf3 du préfixe derrière lui), « upgrade » (le superviseur met le lanceur à niveau pendant qu'il tourne)
FAKE = r'''import os, subprocess, sys
from pathlib import Path
here = Path(__file__).parent
runs = here / "runs.txt"
n = len(runs.read_text().splitlines()) if runs.exists() else 0
codes = [int(c) for c in (here / "codes.txt").read_text().split()]
actions = (here / "actions.txt").read_text().split() if (here / "actions.txt").exists() else []
action = actions[n] if n < len(actions) else "-"
import time
with (here / "times.txt").open("a") as f:
    f.write(f"start {time.time()}\n")
if action == "orphan":
    p = subprocess.Popen([str(here.parent / "bin" / "iperf3v.exe"), "-n", "120", "127.0.0.1"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=0x00000008 | 0x00000200)   # détaché, groupe à part, sans les flux du test
    (here / "orphan.pid").write_text(str(p.pid))
if action in ("upgrade", "upgrade_sleep"):
    sys.path.insert(0, ROOT)
    from lib import st_updater
    st_updater.upgrade_service_launcher(str(here), windows=True)
if action in ("sleep", "upgrade_sleep"):   # un superviseur qui a tourné un moment avant de mourir
    time.sleep(float(os.environ.get("FAKE_SLEEP", "3")))
with runs.open("a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
sys.exit(codes[min(n, len(codes) - 1)])
'''


def install_ps1() -> str:
    return (ROOT / "packaging" / "templates" / "install.ps1").read_text(encoding="utf-8-sig")


def launcher_body() -> str:
    text = install_ps1()
    return re.search(r'(?:\$launcherText = |Set-Content -Path \$launcher -Encoding ASCII -Value )@"\r?\n(.*?)\r?\n"@', text, re.S).group(1)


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


def run(cmd, timeout=180, env=None):
    # stdin fermé : comme sous la tâche planifiée, sans console
    return subprocess.run(["cmd.exe", "/d", "/c", str(cmd)], stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout, env={**os.environ, **(env or {})})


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


def gaps(app: Path):
    """Écarts entre le début d'un passage du faux superviseur et la fin du précédent n'existent pas : on rend les
    écarts entre débuts successifs."""
    starts = [float(line.split()[1]) for line in (app / "times.txt").read_text().splitlines()]
    return [b - a for a, b in zip(starts, starts[1:])]


@CMD_ONLY
def test_wait_restarts_at_10_s_after_a_supervisor_that_ran_long_enough(tmp_path):
    # P4 : SYNTRAF_WAIT doublait à chaque mort, jamais remis à 10 (après ~5 morts espacées de semaines, chaque relance
    # attendait 5 min). SYNTRAF_STABLE_S (600 s par défaut) est abaissé pour le test seul ; SYNTRAF_WAIT=1 le garde court.
    cmd, app = setup(tmp_path, [-1, -1, 0], actions=["-", "sleep", "-"])
    result = run(cmd, env={"SYNTRAF_WAIT": "1", "SYNTRAF_STABLE_S": "2", "FAKE_SLEEP": "4"})
    assert result.returncode == 0, result.stdout + result.stderr
    first, second = gaps(app)
    assert 1 <= first < 5                     # plantage rapide : attente de 1 s (+ ping, powershell)
    assert second >= 4 + 9                    # a tourné 4 s >= 2 s : retour à 10 s au lieu des 2 s doublées


@CMD_ONLY
def test_wait_keeps_doubling_in_a_crash_loop(tmp_path):
    cmd, app = setup(tmp_path, [-1, -1, -1, 0])
    result = run(cmd, env={"SYNTRAF_WAIT": "1", "SYNTRAF_STABLE_S": "600"})
    assert result.returncode == 0, result.stdout + result.stderr
    g = gaps(app)
    assert len(g) == 3 and g[2] > g[0] + 2.5    # 1 s, 2 s, 4 s : le doublement continue


def test_launcher_stable_threshold_defaults_to_ten_minutes():
    body = launcher_body()
    assert "if not defined SYNTRAF_STABLE_S set SYNTRAF_STABLE_S=600" in body
    assert body.replace("\r\n", "\n").split("\n")[5] == "set code=%ERRORLEVEL%"   # première ligne après :check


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


@WINDOWS_PATHS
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


B407_TAIL = r"""
:check
set code=%ERRORLEVEL%
rem SYNTRAF B407: relance du superviseur sauf arret voulu (0, 2, 78)
if %code%==0 exit /b 0
if %code%==2 exit /b 2
if %code%==78 exit /b 78
if not defined SYNTRAF_WAIT set SYNTRAF_WAIT=10
powershell -NoProfile -NonInteractive -Command "Get-Process python, iperf3* -ErrorAction SilentlyContinue | Where-Object { $_.Path -like 'C:\p\*' } | Stop-Process -Force -ErrorAction SilentlyContinue"
set /a SYNTRAF_PINGS=SYNTRAF_WAIT+1
ping -n %SYNTRAF_PINGS% 127.0.0.1 >nul || powershell -NoProfile -NonInteractive -Command "Start-Sleep %SYNTRAF_WAIT%"
set /a SYNTRAF_WAIT=SYNTRAF_WAIT*2
if %SYNTRAF_WAIT% gtr 300 set SYNTRAF_WAIT=300
"C:\p\python.exe" "C:\p\app\syntraf.py"
goto check
"""


@WINDOWS_PATHS
def test_supervisor_adds_the_reset_once_to_a_b407_launcher(tmp_path):
    # W2b : un lanceur B407 (0.45.453 à 0.45.461, boucle sans SYNTRAF_STABLE_S) reçoit, en fin de fichier, la boucle
    # qui remet l'attente à 10 s (B414) ; une seule fois (marqueur), le début n'est jamais modifié
    prefix = tmp_path / "probe"
    (prefix / "app").mkdir(parents=True)
    raw = ('@echo off\r\nset SYNTRAF_BASE_DIR=d\r\ncd /d "d"\r\n"C:\\p\\python.exe" "C:\\p\\app\\syntraf.py"'
           + B407_TAIL.replace("\n", "\r\n")).encode("ascii")
    path = prefix / "syntraf-service.cmd"
    path.write_bytes(raw)
    assert st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    got = path.read_bytes()
    assert got.startswith(raw) and got.count(st_updater.LAUNCHER_RESET_MARKER.encode()) == 1
    assert b"SYNTRAF_STABLE_S" in got
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    assert path.read_bytes() == got


def test_supervisor_does_not_touch_a_launcher_that_already_has_the_reset(tmp_path):
    # un lanceur neuf (install.ps1 de cette version) a déjà SYNTRAF_STABLE_S : ni second boucle, ni second marqueur
    prefix = tmp_path / "probe"
    (prefix / "app").mkdir(parents=True)
    raw = expand(launcher_body(), tmp_path).replace("\n", "\r\n").encode("ascii") + b"\r\n"
    (prefix / "syntraf-service.cmd").write_bytes(raw)
    assert not st_updater.upgrade_service_launcher(str(prefix / "app"), windows=True)
    assert (prefix / "syntraf-service.cmd").read_bytes() == raw


def test_retrofit_tail_keeps_the_entry_contract():
    tail = st_updater.launcher_tail("C:\\p", '"C:\\p\\python.exe" "C:\\p\\app\\syntraf.py"', retrofit=True).split("\r\n")
    entries = [i for i, line in enumerate(tail) if line in (":check", ":check2")]
    assert [tail[i] for i in entries] == [":check", ":check2"]
    assert tail[entries[-1] + 1] == "set code=%ERRORLEVEL%"          # rien entre l'étiquette d'entrée et la lecture du code
    assert tail[-3] .startswith('"C:') and tail[-2] == "goto check2"
    assert {int(c) for c in re.findall(r"if %code%==(\d+) exit /b", "\n".join(tail))} == set(st_updater.DELIBERATE_EXITS)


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


def b407_launcher_body() -> str:
    """Lanceur des installations 0.45.453 à 0.45.461 : la boucle d'aujourd'hui sans la remise de l'attente (B414)."""
    drop = ("SYNTRAF_STABLE_S", "SYNTRAF_NOW", "SYNTRAF_RAN", "SYNTRAF_START")
    return "\n".join(line for line in launcher_body().replace("\r\n", "\n").split("\n") if not any(d in line for d in drop))


@CMD_ONLY
def test_b407_launcher_running_is_augmented_and_resets_its_wait_to_10_s(tmp_path):
    # P4 W2b : cmd.exe exécute le lanceur B407 ; le superviseur y ajoute en fin de fichier la boucle B414 ; le
    # « goto check » de l'ancienne boucle trouve l'étiquette ajoutée (cmd cherche vers l'avant avant de reprendre au
    # début), et l'attente repart à 10 s après un superviseur qui a tourné au moins SYNTRAF_STABLE_S
    body = b407_launcher_body()
    assert "SYNTRAF_STABLE_S" not in body and "goto check" in body
    cmd, app = setup(tmp_path, [-1, -1, -1, 0], actions=["upgrade", "-", "sleep", "-"], body=body)
    result = run(cmd, env={"SYNTRAF_WAIT": "1", "SYNTRAF_STABLE_S": "2", "FAKE_SLEEP": "4"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert runs(app) == 4
    assert st_updater.LAUNCHER_RESET_MARKER in cmd.read_text()
    g = gaps(app)
    assert g[2] >= 4 + 9, g        # a tourné 4 s >= 2 s : retour à 10 s (sans l'ajout : 4 s doublées)


@CMD_ONLY
@pytest.mark.parametrize("code", [0, 2, 78])
def test_augmented_b407_launcher_keeps_the_deliberate_exits(tmp_path, code):
    cmd, app = setup(tmp_path, [-1, -1, code, 0], body=b407_launcher_body())
    assert st_updater.upgrade_service_launcher(str(app), windows=True)
    result = run(cmd, env={"SYNTRAF_WAIT": "1"})
    assert result.returncode == code, result.stdout + result.stderr
    assert runs(app) == 3                       # le passage 3 s'est arrêté dans la boucle ajoutée


@CMD_ONLY
def test_goto_finds_the_appended_label_before_the_old_one(tmp_path):
    # la piste de W2b, sans rien de SYNTRAF : « goto x » cherche d'abord APRÈS la ligne courante
    f = tmp_path / "g.cmd"
    f.write_bytes(b"@echo off\r\nset n=0\r\n:x\r\necho old\r\nif %n%==1 exit /b 5\r\nset n=1\r\ngoto x\r\n:x\r\necho new\r\nexit /b 7\r\n")
    r = run(f)
    assert r.returncode == 7 and r.stdout.split() == ["old", "new"], r.stdout


@CMD_ONLY
def test_b407_launcher_upgraded_after_a_long_run_resets_its_wait_at_the_first_death(tmp_path):
    # W3 : l'ancienne boucle n'a jamais défini SYNTRAF_START ; sans heure connue, la première mort après l'ajout
    # (celle du superviseur relancé par l'ancienne boucle, qui ajoute la nouvelle) comptait SYNTRAF_RAN=0 et attendait
    # encore (20 s doublées ici, 300 s en vrai) au lieu de 10 s. SYNTRAF_WAIT non défini : le lanceur le fixe à 10 s.
    cmd, app = setup(tmp_path, [-1, -1, 0], actions=["-", "upgrade_sleep", "-"], body=b407_launcher_body())
    result = run(cmd, env={"SYNTRAF_STABLE_S": "2", "FAKE_SLEEP": "4"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert runs(app) == 3
    g = gaps(app)
    assert 4 + 9 <= g[1] < 4 + 18, g   # a tourné 4 s >= 2 s : retour à 10 s dès la première mort (sinon 4 + 20 s)


@CMD_ONLY
def test_b407_launcher_upgraded_by_the_first_supervisor_keeps_todays_behaviour(tmp_path):
    # le superviseur de la première ligne meurt dans l'ancienne boucle, qui en relance un autre dont l'heure de
    # démarrage est inconnue : pas d'heure inventée (SYNTRAF_RAN=0, attente doublée comme avant)
    cmd, app = setup(tmp_path, [-1, -1, 0], actions=["upgrade_sleep", "-", "-"], body=b407_launcher_body())
    result = run(cmd, env={"SYNTRAF_STABLE_S": "2", "FAKE_SLEEP": "4"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SYNTRAF_SEEDED" not in cmd.read_text()
    assert gaps(app)[1] >= 18


def test_retrofit_tail_without_a_known_start_keeps_todays_behaviour():
    assert "SYNTRAF_SEEDED" not in st_updater.launcher_tail("C:\\p", '"x"', retrofit=True)
    seeded = st_updater.launcher_tail("C:\\p", '"x"', retrofit=True, started=1700000123)
    assert "if 123 geq %SYNTRAF_CMDSTART% set SYNTRAF_START=123" in seeded   # W4 : seulement si postérieure au cmd.exe
    assert "SYNTRAF_SEEDED" not in st_updater.launcher_tail("C:\\p", '"x"')


@CMD_ONLY
@pytest.mark.parametrize("expected", ["stale", "fresh"])
def test_the_seeded_start_is_used_only_when_it_is_after_the_start_of_this_cmd_exe(tmp_path, monkeypatch, expected):
    # W4 : après un redémarrage de Windows, un nouveau cmd.exe (SYNTRAF_SEEDED non défini) reprenait l'heure semée par
    # le superviseur d'avant et remettait l'attente à 10 s à la première mort (1,6 s, 10,8 s, 20,9 s au lieu de 1, 2, 4 s).
    # Heure semée d'avant ce cmd.exe : ignorée (attente 1, 2, 4 s) ; postérieure : utilisée (remise à 10 s, un
    # superviseur stable). Vrai cmd.exe, SYNTRAF_STABLE_S=2 pour qu'une heure semée valide compte comme « stable ».
    fresh = expected == "fresh"
    cmd, app = setup(tmp_path, [-1, -1, 0], actions=["sleep" if fresh else "-"], body=b407_launcher_body())
    seed = time.time() + 2 if fresh else time.time() - 3600   # « fresh » : après le démarrage de ce cmd.exe
    monkeypatch.setattr(st_updater, "_supervisor_started", lambda: seed)
    assert st_updater.upgrade_service_launcher(str(app), windows=True)
    result = run(cmd, env={"SYNTRAF_WAIT": "1", "SYNTRAF_STABLE_S": "2", "FAKE_SLEEP": "5"})
    assert result.returncode == 0, result.stdout + result.stderr
    g = gaps(app)
    # g[0] : la première mort passe par l'ancienne boucle (celle du lanceur B407) ; g[1] : la boucle ajoutée, où l'heure
    # semée sert (ou non)
    if fresh:
        assert g[1] >= 9, g       # heure semée valide : superviseur stable, attente remise à 10 s
    else:
        assert g[1] < 8, g        # heure d'avant ce cmd.exe ignorée : 2 s (+ le coût de PowerShell), pas 10 s
