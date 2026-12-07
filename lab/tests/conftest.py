import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scenarios"))
if str(Path(__file__).resolve().parents[2]) not in sys.path:   # lib/ : carnet des releases (B227)
    sys.path.append(str(Path(__file__).resolve().parents[2]))

pytest_plugins = ["pytester"]


@pytest.fixture(autouse=True)
def _isolated_release_memory(tmp_path, monkeypatch):
    """Carnet des releases des sondes (B227) : un par test, jamais <données>/client_releases.json du dépôt."""
    try:
        from lib import st_release_memory as rm
    except ImportError:
        yield
        return
    monkeypatch.setattr(rm, "_STORE", [rm.ReleaseMemory(str(tmp_path / "client_releases.json"))])
    yield


@pytest.fixture(autouse=True)
def _fresh_raw_probe_clock():
    """st_mesh ne lance la sonde TCP brute qu'une fois par minute et par processus : chaque test repart sans sonde récente."""
    module = sys.modules.get("lib.st_mesh")
    if module is not None:
        module._last_raw_probe = None
    yield
