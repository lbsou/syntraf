"""B265 : graphique de l'historique d'une cible (targets.html, panneau de détail). Avec une seule mesure en 24 h
(cible nouvelle, sonde revenue), l'en-tête s'affichait (« RESOLVE_MS (ms) · dernières 24 heures · max 11,4 ») mais
le graphique restait vide : une polyline d'un seul point ne trace rien. Les points isolés sont maintenant dessinés,
et la ligne s'interrompt aux trous au lieu de relier deux mesures séparées par des heures."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "targets.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")


def shapes(values):
    page = PAGE.read_text(encoding="utf-8")
    m = re.search(r"^function historyShapes\(.*?^}\n", page, re.S | re.M)
    assert m, "historyShapes absent de targets.html"
    script = m.group(0) + f"""
const X = x => x / 10, Y = y => 100 - y;
process.stdout.write(historyShapes({json.dumps(values)}, X, Y));
"""
    return subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=60).stdout


@needs_node
def test_a_single_measurement_is_drawn():
    svg = shapes([[1000, 11.4]])
    assert "<polyline" not in svg
    assert re.search(r'<path d="M100\.0,88\.6 h0"', svg) and 'stroke-linecap="round"' in svg


@needs_node
def test_regular_measurements_draw_one_line():
    svg = shapes([[0, 1], [60, 2], [120, 3], [180, 4]])
    assert svg.count("<polyline") == 1 and "<path" not in svg
    assert 'points="0.0,99.0 6.0,98.0 12.0,97.0 18.0,96.0"' in svg


@needs_node
def test_the_line_stops_at_a_hole_and_an_isolated_measurement_stays_visible():
    # mesures chaque minute, trou de 2 h, puis une mesure seule
    svg = shapes([[0, 1], [60, 1], [120, 1], [180, 1], [7380, 5]])
    assert svg.count("<polyline") == 1 and svg.count("<path") == 1
    assert '<path d="M738.0,95.0 h0"' in svg


@needs_node
def test_a_target_measured_every_five_minutes_is_one_line():
    svg = shapes([[i * 300, 2] for i in range(10)])
    assert svg.count("<polyline") == 1 and "<path" not in svg


def test_the_panel_uses_history_shapes():
    page = PAGE.read_text(encoding="utf-8")
    assert "${historyShapes(main.values, X, Y)}" in page
