"""Relève du superviseur de bout en bout, dans un conteneur JETABLE (image du lab, docker run --rm : ni le lab en service
ni la production). Installation = arbre de e465aa7 (superviseur 0.45.46) ; release courante confirmée = le code de ce
dépôt ; « service » = boucle shell qui relance toujours base/syntraf.py. Le script est lab/e2e/supervisor_handover.sh.

Attendu : la relève a lieu une seule fois (le superviseur 0.45.46 sort avec 76, le service le relance), le superviseur
relancé est v2 (fichiers de la base remplacés, .bak présents), la release courante redémarre, aucune boucle."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

V = re.search(r"^SUPERVISOR_VERSION\s*=\s*(\d+)", (Path(__file__).resolve().parents[2] / "lib" / "st_updater.py")
              .read_text(encoding="utf-8"), re.M).group(1)   # version du superviseur du dépôt

pytestmark = [pytest.mark.docker, pytest.mark.slow]

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "lab" / "e2e" / "supervisor_handover.sh"
OLD_COMMIT = "e465aa7"
IMAGE = "syntraf-lab:latest"
OBSERVE_S = int(os.environ.get("SYNTRAF_E2E_OBSERVE_S", "60"))
CONFIG = """[CLIENT]
CLIENT_UID = "e2e-handover"
SERVER = "127.0.0.1"
SERVER_PORT = "6531"
TOKEN = "e2e-token"

[GLOBAL]
IPERF3_BINARY_PATH = "/usr/local/bin/iperf3"
LOG_TO = "all"
LOG_LEVEL = "INFO"
WATCHDOG_CHECK_RATE = "2"
"""


def run(cmd, timeout, **kw):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)


def docker_ready():
    if not shutil.which("docker") or not shutil.which("git"):
        return "docker ou git absent"
    try:
        if run(["docker", "image", "inspect", IMAGE], 30).returncode:
            return f"image {IMAGE} absente"
        if run(["git", "-C", str(REPO), "cat-file", "-e", f"{OLD_COMMIT}:lib/st_updater.py"], 30).returncode:
            return f"commit {OLD_COMMIT} absent"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"docker indisponible : {exc}"
    return None


def stage(folder):
    """/stage : base = git archive du commit de l'ancien superviseur ; releases/rel1 = le code de ce dépôt."""
    base = folder / "base"
    archive = run(["git", "-C", str(REPO), "archive", OLD_COMMIT, "syntraf.py", "lib"], 120).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(base, filter="data")
    rel = base / "releases" / "rel1"
    shutil.copytree(REPO / "lib", rel / "lib", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copyfile(REPO / "syntraf.py", rel / "syntraf.py")
    (base / "releases" / "state.json").write_text(
        json.dumps({"current": "rel1", "previous": None, "pending": None, "failed": []}), encoding="utf-8")
    (folder / "config.toml").write_text(CONFIG, encoding="utf-8")
    (folder / "run.sh").write_bytes(SCRIPT.read_bytes().replace(b"\r\n", b"\n"))   # autocrlf : sh refuse les CR


def test_supervisor_handover_end_to_end(tmp_path):
    reason = docker_ready()
    if reason:
        pytest.skip(reason)
    stage(tmp_path)
    name = f"syntraf-e2e-handover-{os.getpid()}"
    cmd = ["docker", "run", "--rm", "--name", name, "-e", f"OBSERVE_S={OBSERVE_S}", "-v", f"{tmp_path}:/stage:ro",
           "--entrypoint", "sh", IMAGE, "/stage/run.sh"]
    try:
        out = run(cmd, OBSERVE_S + 150).stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        run(["docker", "rm", "-f", name], 60)
        pytest.fail("le conteneur de validation ne s'est pas terminé dans le délai")
    sys.stdout.write(out)
    result = dict(line[len("RESULT "):].split("=", 1) for line in out.splitlines() if line.startswith("RESULT "))
    assert result, out
    # le superviseur 0.45.46 est lancé deux fois : avant la relève (il sort avec 76), puis le nouveau qui reste en marche
    assert result["starts"] == "2" and result["exits_76"] == "1" and result["exits_other"] == "0", out
    assert result["attempts"] == "1", out                                   # une seule relève
    assert result["base_version"] == f"SUPERVISOR_VERSION={V}", out            # fichiers de la base remplacés
    assert result["backups"] == "2" and result["backup_is_old"] == "0", out  # .bak : l'ancien code, sans version
    assert result["supervisors_running"] == "1" and result["children_running"] == "1", out   # la release a redémarré
    assert result["child_env"] == f"SYNTRAF_SUPERVISOR_VERSION={V}", out    # lancée par le nouveau superviseur
    assert result["state_current"].startswith(f"rel1 None {{'to': {V}, 'attempts': 1"), out    # state.json cohérent
