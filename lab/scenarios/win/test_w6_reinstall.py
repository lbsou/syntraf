"""W6 — désinstallation et réinstallation : l'identité survit sans -Purge ; -Purge ne laisse rien."""
from datetime import datetime, timezone

import pytest

from lablib import topology, winpkg, winvm

pytestmark = pytest.mark.win

LEFTOVERS_PS = r"""
$left = @()
foreach ($p in (Join-Path $env:ProgramData 'SYNTRAF\probe'), (Join-Path $env:ProgramFiles 'SYNTRAF\probe')) {
    if (Test-Path $p) { $left += $p }
}
if (Get-ScheduledTask -TaskName 'SYNTRAF probe' -ErrorAction SilentlyContinue) { $left += 'tâche SYNTRAF probe' }
$left -join '|'
"""


def pending_uids(api):
    return {p.get("UID") for p in api.get("/api/v1/clients/pending").get("pending", [])}


def test_reinstall_keeps_identity(win_ready, lab_up, api, reference_restored):
    winvm.ensure_reference(api)
    winvm.uninstall(purge=False)
    since = datetime.now(timezone.utc)
    winvm.deploy_package(winpkg.probe_zip())
    winvm.wait_connected(api, approve=False)  # même clé : connexion sans approbation
    assert topology.WIN_VM_UID not in pending_uids(api)
    winvm.wait_win_flows(since)


def test_purge_leaves_nothing(win_ready, lab_up, api, reference_restored):
    winvm.ensure_reference(api)
    winvm.uninstall(purge=True)
    assert winvm.ps(LEFTOVERS_PS).strip() == ""
    assert winvm.install_state()["mode"] is None
