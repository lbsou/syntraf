"""W1 — installation propre de la sonde Windows en service (tâche planifiée SYSTEM), par le paquet de l'arbre."""
from datetime import datetime, timezone

import pytest

from lablib import winpkg, winvm

pytestmark = pytest.mark.win


def test_service_install_measures(win_ready, lab_up, api, reference_restored):
    winvm.uninstall(purge=True)
    assert winvm.install_state()["mode"] is None
    since = datetime.now(timezone.utc)
    winvm.deploy_package(winpkg.probe_zip())
    row = winvm.wait_connected(api)  # nouvelle clé après -Purge : la demande de changement de clé est approuvée
    state = winvm.install_state()
    assert state["mode"] == "admin" and state["task"] == "Running"
    assert row["release"] == winpkg.tree_release_id()  # le code de l'arbre, rien d'autre
    winvm.wait_win_flows(since)
