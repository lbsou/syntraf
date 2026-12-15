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
def _isolated_host_selftests(tmp_path, monkeypatch):
    """Carnet des auto-tests du poste : un par test, jamais <données>/host_selftests.json du dépôt."""
    try:
        from lib import st_host_selftest as hst
    except ImportError:
        yield
        return
    monkeypatch.setattr(hst, "_STORE", [hst.SelfTestStore(tmp_path / "host_selftests.json")])
    yield


@pytest.fixture(autouse=True)
def _isolated_address_history(tmp_path, monkeypatch):
    """Adresses vues des sondes : un carnet par test, jamais <données>/client_addresses.json du dépôt (l'écriture à
    l'arrêt le créait à la racine après les tests qui authentifient une sonde)."""
    try:
        from lib import st_address_history as ah
    except ImportError:
        yield
        return
    monkeypatch.setattr(ah, "_STORE", [ah.AddressHistory(tmp_path / "client_addresses.json")])
    yield


@pytest.fixture(autouse=True)
def _fresh_raw_probe_clock():
    """st_mesh ne lance la sonde TCP brute qu'une fois par minute et par processus : chaque test repart sans sonde récente."""
    module = sys.modules.get("lib.st_mesh")
    if module is not None:
        module._last_raw_probe = None
    yield
