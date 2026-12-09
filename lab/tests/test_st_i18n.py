"""Traduction côté serveur (lib/st_i18n.py) : même dictionnaire et même algorithme que le navigateur (st_i18n.js),
pour les courriels d'alerte (HERALD)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib.st_i18n import translate  # noqa: E402


def test_exact_key():
    assert translate("Alerts", "fr") == "Alertes"


def test_pattern_with_values_translated_recursively():
    out = translate("Loss 3.05 % instead of 0.48 % usually at this hour (alert above 1.48 %)", "fr")
    assert out == "Pertes 3.05 % au lieu de 0.48 % d'habitude à cette heure (alerte au-delà de 1.48 %)"


def test_english_and_unknown_language_leave_the_text():
    assert translate("Alerts", "en") == "Alerts"
    assert translate("Alerts", "de") == "Alerts"


def test_text_without_translation_is_unchanged():
    assert translate("Zorglub 42 qwerty", "fr") == "Zorglub 42 qwerty"


def test_surrounding_spaces_are_kept():
    assert translate("  Alerts ", "fr") == "  Alertes "
