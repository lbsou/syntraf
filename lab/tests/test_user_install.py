"""Sonde Windows installée sans droits admin (mode utilisateur) : lanceur syntraf-user.pyw (pythonw.exe, raccourci du
dossier Démarrage), install.ps1 / uninstall.ps1 -User, et le paquet qui embarque le lanceur.
La validation réelle (installation, raccourci, désinstallation) se fait sur un poste Windows non administrateur."""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "packaging" / "templates"
LAUNCHER = TEMPLATES / "syntraf-user.pyw"

FAKE_APP = r'''
import os, sys
out = os.environ["SYNTRAF_TEST_OUT"]
with open(out, "w", encoding="utf-8") as f:
    f.write(os.environ.get("SYNTRAF_BASE_DIR", "") + "\n" + os.getcwd() + "\n" + "\x1f".join(sys.argv[1:]) + "\n"
            + sys.argv[0])
print("x")
sys.stderr.write("y\n")
'''


def layout(tmp_path):
    prefix = tmp_path / "Élodie Tremblay" / "Programs" / "SYNTRAF" / "probe"
    data = tmp_path / "Élodie Tremblay" / "SYNTRAF" / "probe" / "data"
    logs = data.parent / "log"
    (prefix / "app").mkdir(parents=True)
    data.mkdir(parents=True)
    logs.mkdir(parents=True)
    (prefix / "app" / "syntraf.py").write_text(FAKE_APP, encoding="utf-8")
    (prefix / "syntraf-user.pyw").write_bytes(LAUNCHER.read_bytes())
    return prefix, data, logs


def run(prefix, data, logs, tmp_path, **env):
    out = tmp_path / "out.txt"
    e = dict(os.environ, SYNTRAF_TEST_OUT=str(out), **env)
    e.pop("SYNTRAF_BASE_DIR", None)
    conf = data.parent / "config.toml"
    r = subprocess.run([sys.executable, str(prefix / "syntraf-user.pyw"), str(data), "-c", str(conf), "-l", str(logs)],
                       env=e, cwd=str(tmp_path), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    return r, out, conf


def test_user_launcher_sets_base_dir_and_runs_the_app(tmp_path):
    prefix, data, logs = layout(tmp_path)
    r, out, conf = run(prefix, data, logs, tmp_path)
    assert r.returncode == 0
    base, cwd, args, argv0 = out.read_text(encoding="utf-8").split("\n")
    assert base == str(data) and os.path.samefile(cwd, data)
    assert args.split("\x1f") == ["-c", str(conf), "-l", str(logs)]
    assert os.path.samefile(argv0, prefix / "app" / "syntraf.py")


def test_user_launcher_survives_without_console(tmp_path):
    prefix, data, logs = layout(tmp_path)
    r, out, _ = run(prefix, data, logs, tmp_path, SYNTRAF_TEST_NO_CONSOLE="1")
    assert r.returncode == 0 and out.exists()
    console = (logs / "console.log").read_text(encoding="utf-8")
    assert "x" in console and "y" in console


def ps1(name):
    return (TEMPLATES / name).read_text(encoding="utf-8")


def test_install_ps1_user_mode():
    s = ps1("install.ps1")
    assert re.search(r"param\([^)]*\[switch\]\$User", s, re.S)
    assert "$userMode = $User -or (-not $admin -and -not $NoService)" in s
    assert "LOCALAPPDATA" in s and r"Programs\SYNTRAF" in s
    assert "NO_INBOUND = true" in s
    assert "pythonw.exe" in s and "syntraf-user.pyw" in s and "CreateShortcut" in s
    assert '[Environment]::GetFolderPath("Startup")' in s
    assert "Le serveur s'installe en administrateur" in s
    assert "déjà installée en administrateur" in s
    assert "AppLocker" in s
    assert 'throw "Lancer PowerShell en administrateur, ou utiliser -NoService."' not in s
    # mode utilisateur : ni tâche planifiée ni ACL des administrateurs sur la config
    assert "if (-not $NoService -and -not $userMode)" in s
    assert "S-1-5-18" in s and "GetCurrent().User" in s


def test_uninstall_ps1_user_mode():
    s = ps1("uninstall.ps1")
    assert re.search(r"param\([^)]*\[switch\]\$User", s, re.S)
    assert "USER_MODE" in s and "SYNTRAF probe.lnk" in s
    assert "if (-not $userMode)" in s  # tâches planifiées seulement hors mode utilisateur
    assert 'Where-Object { Test-UnderPrefix $_.ExecutablePath }' in s


def test_windows_probe_zip_ships_the_user_launcher():
    src = (ROOT / "packaging" / "build_packages.py").read_text(encoding="utf-8")
    assert 'a.add_file("payload/syntraf-user.pyw", templates / "syntraf-user.pyw")' in src
    assert LAUNCHER.is_file()


def test_readme_explains_the_install_without_admin_rights():
    s = (TEMPLATES / "README.txt").read_text(encoding="utf-8")
    assert "Sans droits admin" in s and "-User" in s and "uninstall.cmd -User" in s


def test_syntraf_survives_without_console_streams(tmp_path):
    """Relecture finale : le superviseur lance l'enfant avec sys.executable, pythonw.exe en mode utilisateur ; ses
    sys.stdout et sys.stderr valent None et toute écriture console (print_sys à l'arrêt, argparse) levait
    AttributeError. syntraf.py remplace un flux absent par os.devnull dès son lancement."""
    script = ("import runpy, sys\n"
              "sys.stdout = sys.stderr = None\n"
              f"sys.argv = [{str(ROOT / 'syntraf.py')!r}, '--help']\n"
              "try:\n"
              f"    runpy.run_path({str(ROOT / 'syntraf.py')!r}, run_name='__main__')\n"
              "except SystemExit:\n"
              "    pass\n"
              "from lib.st_clean_close import print_sys\n"
              "print_sys('arret propre')\n")
    env = dict(os.environ, SYNTRAF_NO_SUPERVISOR="1", PYTHONPATH=str(ROOT))
    r = subprocess.run([sys.executable, "-c", script], env=env, cwd=str(tmp_path), capture_output=True, text=True,
                       timeout=120)
    assert r.returncode == 0, r.stderr[-800:]


def test_a_second_launch_of_the_shortcut_exits_without_starting_another_probe(tmp_path):
    """Relecture finale : relancer le raccourci (visible dans le dossier Démarrage) créait un second superviseur, qui
    pouvait rejouer une mise à jour en attente jusqu'au retour arrière. Le lanceur prend un verrou dans le dossier data ;
    s'il est déjà pris, il sort sans rien lancer."""
    import time
    prefix, data, logs = layout(tmp_path)
    (prefix / "app" / "syntraf.py").write_text(
        FAKE_APP + "\nimport time\nopen(os.environ['SYNTRAF_TEST_OUT'] + '.runs', 'a').write('x')\n"
                   "time.sleep(float(os.environ.get('SYNTRAF_TEST_SLEEP', '0')))\n", encoding="utf-8")
    out = tmp_path / "out.txt"
    env = dict(os.environ, SYNTRAF_TEST_OUT=str(out), SYNTRAF_TEST_SLEEP="20")
    cmd = [sys.executable, str(prefix / "syntraf-user.pyw"), str(data), "-c", str(data.parent / "c.toml"), "-l", str(logs)]
    first = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        runs = pathlib.Path(str(out) + ".runs")
        deadline = time.time() + 30
        while not runs.exists() and time.time() < deadline:
            time.sleep(0.2)
        assert runs.exists(), "le premier lanceur n'a pas démarré l'application"
        started = time.time()
        second = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        assert second.returncode == 0 and time.time() - started < 15
        assert runs.read_text() == "x"  # une seule exécution
    finally:
        first.kill()
        first.wait(30)
    third = subprocess.run(cmd, env=dict(env, SYNTRAF_TEST_SLEEP="0"), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60)
    assert third.returncode == 0 and runs.read_text() == "xx"  # verrou libéré avec le premier


def test_user_mode_is_refused_from_an_elevated_terminal():
    """Relecture finale : -User depuis un terminal administrateur démarrait la sonde avec un jeton élevé (fichiers
    secrets illisibles ensuite sans élévation) et, élevé avec un autre compte, l'installait dans le profil de ce compte."""
    s = ps1("install.ps1")
    guard = s.index('if ($User -and $admin) { throw "')
    assert guard < s.index("$userMode = ")
    assert "terminal ordinaire" in s[guard:guard + 300]


def test_admin_probe_config_has_no_blank_line_in_client():
    """Mineur reporté : $noInbound vide laissait une ligne blanche dans [CLIENT] de la config d'une sonde admin."""
    s = ps1("install.ps1")
    assert 'TOKEN = "$Token"$noInbound\n' in s.replace("\r\n", "\n")
    assert '$noInbound = if ($userMode) { "`n$noInboundLine" } else { "" }' in s
    assert "$lines.Insert($at + 1, $noInboundLine)" in s


def test_user_mode_default_uid_names_the_user_too():
    """Mineur reporté : en mode utilisateur, l'UID par défaut était COMPUTERNAME : deux utilisateurs du même poste
    entraient en collision. Il devient POSTE-utilisateur (caractères sûrs, 50 au plus)."""
    s = ps1("install.ps1")
    assert '"$($env:COMPUTERNAME)-$($env:USERNAME)"' in s
    assert '-creplace "[^A-Za-z0-9_-]", "_"' in s and "Substring(0, [Math]::Min(50" in s


def test_an_existing_admin_probe_message_offers_the_update_too():
    """Mineur reporté : « la désinstaller d'abord » poussait à retirer une sonde qui marche."""
    s = ps1("install.ps1")
    assert "ou relancer l'installation en administrateur (sans -User) pour la mettre à jour" in s


def test_purge_removes_the_empty_syntraf_parent_folders():
    """Mineur reporté : uninstall -Purge laissait les dossiers parents « SYNTRAF » vides (Program Files, ProgramData,
    %LOCALAPPDATA%\Programs, %LOCALAPPDATA%)."""
    s = ps1("uninstall.ps1")
    assert "function Remove-EmptySyntrafParent" in s
    assert "Remove-EmptySyntrafParent $Prefix" in s and "Remove-EmptySyntrafParent $DataDir" in s


def test_readme_says_the_user_mode_supervisor_is_updated_by_reinstalling():
    """Mineur reporté : en mode utilisateur, le superviseur n'est jamais remplacé à distance (pas de tâche planifiée) ;
    l'interface finit par dire « REINSTALLATION NEEDED »."""
    s = (TEMPLATES / "README.txt").read_text(encoding="utf-8")
    assert "REINSTALLATION NEEDED" in s and "install.cmd -User" in s


def test_the_default_uid_keeps_only_ascii_and_four_characters_at_least():
    """Relecture opus (P3) : -replace ignore la casse, donc [A-Za-z] laissait passer İ (U+0130) et K (U+212A) d'un
    nom d'utilisateur ; le serveur (SAFE_UID, ASCII, 4 à 50) refusait ensuite l'inscription."""
    s = ps1("install.ps1")
    assert '$Uid = $Uid -creplace "[^A-Za-z0-9_-]", "_"' in s
    assert '$Uid = $Uid.PadRight(4, "_")' in s
