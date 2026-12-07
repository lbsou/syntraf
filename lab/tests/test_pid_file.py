"""Fichier PID au démarrage de SYNTRAF (B229, relecture de B224).

Un enfant tué brutalement (taskkill /F, plantage natif, coupure) laisse syntraf.pid. Au redémarrage par le superviseur :
- un autre processus a repris ce PID (fréquent sous Windows) : « ALREADY RUNNING », sortie 0, le superviseur s'arrêtait
  comme pour un arrêt voulu et la sonde restait arrêtée ;
- fichier vide ou illisible (écrit sans remplacement atomique) : int('') échouait, sortie 0, même effet.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
try:
    from lib.st_clean_close import check_pid
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


@pytest.fixture
def sleeper():
    procs = []

    def start(*extra):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", *extra])
        procs.append(p)
        time.sleep(0.5)   # ligne de commande lisible
        return p.pid
    yield start
    for p in procs:
        p.kill()
        p.wait()


def start_syntraf(tmp_path, pid_text):
    (tmp_path / "syntraf.pid").write_text(pid_text)
    env = dict(os.environ, SYNTRAF_SUPERVISED="1", SYNTRAF_DATA_DIR=str(tmp_path))
    env.pop("SYNTRAF_BASE_DIR", None)
    return subprocess.run([sys.executable, str(REPO / "syntraf.py"), "-c", str(tmp_path / "absent.toml"),
                           "-l", str(tmp_path / "log")], env=env, capture_output=True, text=True, timeout=120)


def test_a_pid_taken_by_another_program_is_not_syntraf(sleeper):
    assert check_pid(sleeper()) is False
    assert check_pid(sleeper("syntraf.py", "-c", "x.toml")) is True


@pytest.mark.parametrize("content", ["", "pas un nombre\n"])
def test_an_unreadable_pid_file_is_stale(tmp_path, content):
    r = start_syntraf(tmp_path, content)
    out = r.stdout + r.stderr
    assert "UNABLE TO VALIDATE" not in out and "ALREADY RUNNING" not in out, out[-2000:]
    assert "UNABLE TO SHUTDOWN GRACEFULLY" in out, out[-2000:]


def test_already_running_is_not_a_deliberate_stop(tmp_path, sleeper):
    # vraie seconde instance : le superviseur réessaie plus tard (code ≠ 0) au lieu de s'arrêter pour de bon
    from lib import st_updater
    r = start_syntraf(tmp_path, str(sleeper("syntraf.py")))
    assert "ALREADY RUNNING" in r.stdout and r.returncode == st_updater.EXIT_RETRY_LATER, (r.returncode, r.stdout[-1000:])


def test_an_unreadable_configuration_is_retried_later(tmp_path):
    # B233 : read_conf en échec (fichier absent, verrouillé par l'antivirus) sortait avec 0 : jamais relancée
    from lib import st_updater
    r = start_syntraf(tmp_path, "")
    assert r.returncode == st_updater.EXIT_RETRY_LATER, (r.returncode, (r.stdout + r.stderr)[-1500:])


def test_a_missing_module_is_a_crash(tmp_path):
    # B233 : une release à qui il manque un paquet sortait avec 0 (arrêt voulu) : ni relancée ni rendue
    block = ("import sys, importlib.abc\nclass B(importlib.abc.MetaPathFinder):\n"
             "    def find_spec(self, name, path=None, target=None):\n"
             "        if name.split('.')[0] == 'psutil':\n            raise ImportError('blocked')\n"
             "sys.meta_path.insert(0, B())\nimport runpy\n"
             f"sys.argv = ['syntraf.py', '-c', {str(tmp_path / 'absent.toml')!r}, '-l', {str(tmp_path)!r}]\n"
             f"runpy.run_path({str(REPO / 'syntraf.py')!r}, run_name='__main__')\n")
    env = dict(os.environ, SYNTRAF_SUPERVISED="1", SYNTRAF_DATA_DIR=str(tmp_path))
    r = subprocess.run([sys.executable, "-c", block], env=env, capture_output=True, text=True, timeout=120)
    assert "MISSING MODULE" in r.stdout and r.returncode == 1, (r.returncode, r.stdout[-800:], r.stderr[-800:])
