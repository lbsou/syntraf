import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scenarios"))

pytest_plugins = ["pytester"]


@pytest.fixture(autouse=True)
def _fresh_raw_probe_clock():
    """st_mesh ne lance la sonde TCP brute qu'une fois par minute et par processus : chaque test repart sans sonde récente."""
    module = sys.modules.get("lib.st_mesh")
    if module is not None:
        module._last_raw_probe = None
    yield
