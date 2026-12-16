"""W3 — mise à jour d'une sonde Windows par le serveur du lab, et retour arrière automatique d'une release cassée.

1. La sonde part du paquet de la dernière release publiée (GitHub) ; le serveur du lab lui pousse sa propre release
   (son code, profil client) par POST /api/v1/updates : téléchargement par le canal de contrôle, mise en place par le
   superviseur à côté de la version en place, bascule, confirmation.
2. Une release dont syntraf.py sort aussitôt est confiée directement au superviseur dans la VM (st_updater.stage
   puis request_restart, comme le fait la sonde) : elle ne se confirme jamais, le superviseur revient seul à la
   précédente après MAX_ATTEMPTS démarrages et la note en échec.
"""
import json
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from lablib import topology, winpkg, winvm

pytestmark = pytest.mark.win

UID = topology.WIN_VM_UID
UPDATE_TIMEOUT_S = 600
ROLLBACK_TIMEOUT_S = 900


def updates_row(api):
    return next(c for c in api.get("/api/v1/updates")["clients"] if c["uid"] == UID)


def vm_state():
    base = winvm.install_state()["base"]
    raw = winvm.ps(f"Get-Content -Raw '{base}\\releases\\state.json'").strip()
    return json.loads(raw)


def test_update_from_previous_release(win_ready, lab_up, api, reference_restored):
    # désinstallée d'abord par le script de l'arbre (sans -Purge : identité gardée) : l'ancien install.ps1, posé par-dessus
    # une sonde en service, n'attend pas la fin de ses processus (B405 : échec 1 fois sur 3)
    winvm.uninstall()
    winvm.deploy_package(winpkg.previous_release_zip())
    start = winvm.wait_connected(api)["release"]
    target = api.get("/api/v1/updates")["release"]["id"]
    assert start != target, "la release du serveur du lab doit différer de la dernière publiée"
    api.post("/api/v1/updates", {"CLIENTS": [UID]})
    deadline = time.time() + UPDATE_TIMEOUT_S
    while (row := updates_row(api))["stage"] != "UP_TO_DATE" or not row["connected"]:
        assert row["stage"] not in ("FAILED", "ROLLED_BACK", "NOT_SUPPORTED"), row
        assert time.time() < deadline, f"mise à jour non terminée après {UPDATE_TIMEOUT_S} s : {row}"
        time.sleep(10)
    assert row["release"] == target
    state = vm_state()
    assert state["current"] == target and state["pending"] is None and not state["failed"]


def broken_release(version: str) -> dict:
    """Release client du code de l'arbre dont syntraf.py sort aussitôt (code 3)."""
    st_release = winpkg._st_release(winpkg.ROOT)
    work = Path(tempfile.mkdtemp(prefix="w3-broken-"))
    for rel in st_release._included(str(winpkg.ROOT), "client"):
        dst = work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(winpkg.ROOT / rel, dst)
    (work / "syntraf.py").write_text("import sys\nsys.exit(3)  # release volontairement cassée (scénario w3)\n")
    return st_release.build(str(work), str(work / "out"), version, profile="client")


def test_broken_release_rolls_back(win_ready, lab_up, api, reference_restored):
    winvm.ensure_reference(api)
    state = winvm.install_state()
    before = winvm.wait_connected(api)["release"]
    info = broken_release(state["version"])
    remote = f"{winvm.REMOTE_DIR}\\{Path(info['path']).name}"
    winvm.put(Path(info["path"]), remote)
    base = state["base"]
    python = str(Path(base).parent / "python" / "python.exe")
    winvm.ps(f"""
& '{python}' -c "import sys; sys.path.insert(0, r'{base}'); from lib import st_updater as u; u.stage(r'{base}', r'{remote}', '{info['sha256']}', '{info['id']}', python=r'{python}'); u.request_restart(r'{base}')"
if ($LASTEXITCODE) {{ throw "stage : code $LASTEXITCODE" }}
""")
    deadline = time.time() + ROLLBACK_TIMEOUT_S
    while not any(f["id"] == info["id"] for f in vm_state()["failed"]):
        assert time.time() < deadline, f"pas de retour arrière après {ROLLBACK_TIMEOUT_S} s : {vm_state()}"
        time.sleep(10)
    assert vm_state()["current"] != info["id"]
    assert winvm.wait_connected(api, timeout=300)["release"] == before
