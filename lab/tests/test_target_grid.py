"""Grille des cibles (targets.html, onglet Results) : une ligne par cible, de largeur fixe quel que soit le nombre
de sondes (docs/superpowers/specs/2026-12-08-grille-cibles-design.md). Une colonne par sonde devenait illisible
au-delà de quelques sondes ; la synthèse compte les sondes par état et montre le pire résultat, le détail les liste
verticalement."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "targets.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")

TYPES = {"PING": {"thresholds": {"RTT_MS": [">", 100]}},
         "IPERF3": {"thresholds": {"UP_BITRATE_MBPS": ["<", None], "UP_LOSS_PCT": [">", 1]}}}


def summary(target, probes, cells):
    page = PAGE.read_text(encoding="utf-8")
    m = re.search(r"^function targetSummary\(.*?^}\n", page, re.S | re.M)
    assert m, "targetSummary absent de targets.html"
    script = m.group(0) + f"""
process.stdout.write(JSON.stringify(targetSummary({json.dumps(target)}, {json.dumps(probes)},
                                                  {json.dumps(cells)}, {json.dumps(TYPES)})));
"""
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=60).stdout
    return json.loads(out)


PING = {"uid": "GW", "type": "PING", "main_metric": "RTT_MS"}


@needs_node
def test_counts_each_state_and_the_failure_is_the_worst():
    cells = {"GW|A": {"state": "ok", "value": 10, "unit": "ms"}, "GW|B": {"state": "warn", "value": 150, "unit": "ms"},
             "GW|C": {"state": "failed"}, "GW|D": {"state": "pending"}, "GW|E": {"state": "skipped"},
             "GW|F": {"state": "unassigned"}}
    s = summary(PING, ["A", "B", "C", "D", "E", "F"], cells)
    assert s["counts"] == {"ok": 1, "warn": 1, "failed": 1, "pending": 1, "skipped": 1, "unassigned": 1}
    assert s["worst"]["probe"] == "C" and s["worst"]["state"] == "failed"


@needs_node
def test_the_worst_value_follows_the_threshold_direction():
    ping = {"GW|A": {"state": "ok", "value": 10}, "GW|B": {"state": "ok", "value": 30}, "GW|C": {"state": "ok", "value": 20}}
    assert summary(PING, ["A", "B", "C"], ping)["worst"]["probe"] == "B"        # RTT : la plus grande
    iperf = {"uid": "SPEED", "type": "IPERF3", "main_metric": "UP_BITRATE_MBPS"}
    cells = {"SPEED|A": {"state": "ok", "value": 90}, "SPEED|B": {"state": "ok", "value": 40},
             "SPEED|C": {"state": "ok", "value": 70}}
    assert summary(iperf, ["A", "B", "C"], cells)["worst"]["probe"] == "B"     # débit : la plus petite


@needs_node
def test_a_warning_beats_a_worse_value_within_thresholds():
    cells = {"GW|A": {"state": "ok", "value": 99}, "GW|B": {"state": "warn", "value": 50}}
    assert summary(PING, ["A", "B"], cells)["worst"]["probe"] == "B"


@needs_node
def test_no_result_yet_means_no_worst():
    cells = {"GW|A": {"state": "pending"}, "GW|B": {"state": "disabled"}}
    s = summary(PING, ["A", "B", "C"], cells)
    assert s["worst"] is None and s["counts"] == {"pending": 1, "disabled": 1, "unassigned": 1}


def test_the_grid_has_three_columns_whatever_the_number_of_probes():
    page = PAGE.read_text(encoding="utf-8")
    assert '<th class="st-target">Target</th><th>Probes</th><th>Worst result</th>' in page
    assert "<th title=" not in page          # plus d'en-tête de colonne par sonde


def test_a_probe_filter_sits_next_to_the_mesh_group():
    page = PAGE.read_text(encoding="utf-8")
    assert 'id="f_probe"' in page and page.index('id="f_group"') < page.index('id="f_probe"') < page.index('id="f_type"')
    assert '["f_group", "f_probe", "f_type", "f_problems"]' in page


def test_the_detail_lists_the_probes_vertically_from_one_history_request():
    page = PAGE.read_text(encoding="utf-8")
    assert "function openTarget(" in page
    # un seul appel sans « client » : une série par sonde (lib/st_mesh_group_ops.target_history)
    assert "/history`)" in page


def test_the_refresh_reopens_the_same_kind_of_panel():
    """Avant : la comparaison « même instant » se rafraîchissait en détail de la sonde « null » (non affectée)."""
    page = PAGE.read_text(encoding="utf-8")
    assert 'panel.mode === "compare"' in page and 'panel.mode === "list"' in page


def test_the_failure_mark_is_drawn_as_text_in_the_state_colour():
    """Sans le sélecteur de variante texte (U+FE0E), Chrome dessine ✖ en émoji violet, pas dans le rouge de l'état."""
    page = PAGE.read_text(encoding="utf-8")
    assert 'failed: ["✖\uFE0E"' in page and "✖</span> failed" not in page


def test_a_late_history_answer_does_not_draw_over_another_panel():
    """Relecture opus (P3) : la courbe d'une sonde arrivée après un retour à la liste (ou après l'ouverture d'une autre
    sonde) s'affichait sous la liste, ou remplaçait celle de la sonde ouverte."""
    page = PAGE.read_text(encoding="utf-8")
    draw = page.split("async function drawHistory(")[1].split("\n}\n")[0]
    guard = 'if (!panel || panel.mode !== "probe" || panel.target !== target || panel.client !== client) return;'
    assert guard in draw and draw.index("await st.api") < draw.index(guard)


def _body(page, head):
    return page.split(head)[1].split("\n}\n")[0]


def test_a_deleted_target_closes_its_panel():
    """Mineur reporté (audit 4) : la cible supprimée pendant que son détail est ouvert laissait le panneau périmé, et
    « Run now » visait une cible qui n'existe plus."""
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert "function closePanel()" in page
    assert "if (!grid.targets.some(t => t.uid === panel.target)) { closePanel(); return; }" in _body(page, "async function refreshGrid(")
    for head in ("async function openTarget(", "function openCompare(", "async function openPanel("):
        assert "closePanel(); return;" in _body(page, head), head


def test_the_focused_row_keeps_the_focus_after_the_refresh():
    """Mineur reporté (audit 4) : le rafraîchissement de 30 s réécrit la grille et la liste des sondes ; la ligne
    choisie au clavier perdait le focus."""
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    refresh = _body(page, "async function refreshGrid(")
    assert "const focus = focusedRow();" in refresh and refresh.index("focusedRow()") < refresh.index("drawGrid()")
    assert "restoreFocus(focus);" in refresh


def test_the_probe_filter_follows_the_probes_of_each_refresh():
    """Mineur reporté (audit 4) : les options du filtre Probe n'étaient remplies qu'au chargement ; une sonde choisie
    puis supprimée laissait toutes les cibles à « No probe » sans explication."""
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert 'el("f_probe").append(...CLIENTS' not in page
    assert "fillProbeFilter();" in _body(page, "async function refreshGrid(")
    fill = _body(page, "function fillProbeFilter(")
    assert 'box.value = uids.includes(chosen) ? chosen : "";' in fill
