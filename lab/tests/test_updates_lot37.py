"""Lot 37 : P4 de l'audit n° 11 (contrôle des paquets sans packaging, lib/st_updater.py).

- marqueurs valides mais non gérés (platform_python_implementation, extra, ~=…) : exigence appliquée à tort, donc
  mise à jour refusée alors que packaging dirait « ne s'applique pas » ;
- fichier inclus (-r) illisible ou en UTF-16 : UnicodeDecodeError au lieu d'un refus propre (release) ou d'une
  ligne ignorée (installation) ;
- BOM UTF-8 : le premier nom de paquet garde le caractère \\ufeff.
"""
import platform
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import st_updater as up  # noqa: E402
from test_updates_lot35 import no_packaging  # noqa: E402


@pytest.mark.parametrize("marker,expected", [
    ("sys_platform == 'zz' and platform_python_implementation == 'CPython'", False),
    ("platform_python_implementation == '" + platform.python_implementation() + "'", True),
    ("platform_python_implementation == 'NoSuchPython'", False),
    ("extra == 'dev'", False),
    ("platform_release == 'no-such-release'", False),
    ("platform_version == 'no-such-version'", False),
    ("implementation_version >= '0'", True),
    ("python_version ~= '3.99'", False),
    ("python_full_version ~= '3.0'", True),
])
def test_valid_markers_are_evaluated_like_packaging_without_it(monkeypatch, marker, expected):
    no_packaging(monkeypatch)
    assert up._marker_applies(marker) is expected


def test_an_unreadable_included_file_is_a_clean_refusal_for_a_release_and_ignored_for_the_installation(tmp_path):
    (tmp_path / "requirements_client.txt").write_text("toml==0.10.2\n-r extra.txt\n", encoding="utf-8")
    (tmp_path / "extra.txt").write_text("psutil==7.2.2\n", encoding="utf-16")     # sortie > de PowerShell 5
    with pytest.raises(up.UpdateError):
        up._requirements(str(tmp_path), strict=True)
    assert "toml" in up._requirements(str(tmp_path), strict=False)


def test_a_bom_does_not_stick_to_the_first_package_name(tmp_path):
    (tmp_path / "requirements_client.txt").write_bytes(b"\xef\xbb\xbftoml==0.10.2\n-r extra.txt\n")
    (tmp_path / "extra.txt").write_bytes(b"\xef\xbb\xbfpsutil==7.2.2\n")
    found = up._requirements(str(tmp_path), strict=True)
    assert set(found) == {"toml", "psutil"}
