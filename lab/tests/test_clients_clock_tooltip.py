"""Page Clients (stats.html), colonne CLOCK SKEW : la bulle clignotait au survol. La page se rafraîchit chaque seconde
et recréait l'icône de l'horloge (innerHTML) sous la souris, ce qui fait disparaître puis revenir la bulle du
navigateur ; la bulle Bootstrap de l'état était réinitialisée de même. Les fonctions sont exécutées par node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "stats.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")

HARNESS = r"""
function fake(hovered) {
    const e = {writes: {html: 0, title: 0, cls: 0}, _html: "", _title: "", _cls: "", dataset: {}, hovered,
               matches: s => s === ":hover" && e.hovered, querySelector: s => e._html.includes("fa-clock") ? {} : null};
    Object.defineProperty(e, "innerHTML", {get: () => e._html, set: v => { e._html = v; e.writes.html++; }});
    Object.defineProperty(e, "title", {get: () => e._title, set: v => { e._title = v; e.writes.title++; }});
    Object.defineProperty(e, "className", {get: () => e._cls, set: v => { e._cls = v; e.writes.cls++; }});
    return e;
}
const created = [], contents = [];
const bootstrap = {Tooltip: class {
    constructor(el, opts) { this.el = el; el._tip = this; created.push(opts.title); }
    static getInstance(el) { return el._tip || null; }
    setContent(c) { contents.push(c[".tooltip-inner"]); }
}};
"""


def run(scenario):
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    code = []
    for name in ("setClock", "statusTip"):
        m = re.search(rf"^function {name}\(.*?^}}\n", page, re.S | re.M)
        assert m, f"{name} absent de stats.html"
        code.append(m.group(0))
    out = subprocess.run(["node", "-"], input=HARNESS + "\n".join(code) + scenario, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_the_clock_icon_is_written_once_and_not_rewritten_each_second():
    r = run("""const c = fake(false);
for (let i = 0; i < 5; i++) setClock(c, "Behind the server by 30 ms", "text-success");
process.stdout.write(JSON.stringify(c.writes));""")
    assert r == {"html": 1, "title": 1, "cls": 1}


@needs_node
def test_the_tooltip_text_does_not_change_under_the_mouse():
    r = run("""const c = fake(false);
setClock(c, "Behind the server by 30 ms", "text-success");
c.hovered = true;
setClock(c, "Behind the server by 31 ms", "text-danger");
const under = c.title;
c.hovered = false;
setClock(c, "Behind the server by 32 ms", "text-danger");
process.stdout.write(JSON.stringify({under, after: c.title, cls: c.className}));""")
    assert r == {"under": "Behind the server by 30 ms", "after": "Behind the server by 32 ms", "cls": "text-danger"}


@needs_node
def test_the_status_tooltip_is_created_once_and_only_its_text_changes():
    r = run("""const s = fake(false);
for (let i = 0; i < 4; i++) statusTip(s, "AUTHENTICATION SUCCESSFUL");
statusTip(s, "SOCKET TIMEOUT");
process.stdout.write(JSON.stringify({created, contents}));""")
    assert r == {"created": ["AUTHENTICATION SUCCESSFUL"], "contents": ["SOCKET TIMEOUT"]}


def test_the_refresh_goes_through_the_helpers():
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    refresh = page.split("async function fetch_system_stats(")[1].split("\n}\n")[0]  # corps du rafraîchissement
    assert ".tooltip()" not in refresh and "clock.innerHTML" not in refresh
    assert "setClock(clock, title, cls);" in refresh and "statusTip(" in refresh


def test_each_part_of_the_clock_tooltip_is_translated():
    """« En retard sur le serveur de 0 ms, SYNTRAF clock ±0.487 ms » : la bulle, construite d'un bloc, n'était
    traduite que par son début. Chaque morceau passe maintenant par st.t, et chacun a sa clé dans fr.json."""
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert "const title = clockTitle(view.parts)" in page
    fr = json.loads((PAGE.parents[1] / "static" / "i18n" / "fr.json").read_text(encoding="utf-8"))
    for key in ("{0} seconds", "Behind the server by {0}", "Ahead of the server by {0}", "drift {0} ppm",
                "SYNTRAF clock ±{0} ms", "SYNTRAF clock not synchronized"):
        assert key in fr, key


LIMITS = '{offset_ms: 1000, drift_ppm: 15}'


def view(data, limits=LIMITS):
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"^function clockView\(.*?^}\n", page, re.S | re.M)
    assert m, "clockView absente de stats.html"
    out = subprocess.run(["node", "-"], input=m.group(0) + f"process.stdout.write(JSON.stringify(clockView({json.dumps(data)}, {limits})));",
                         capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_a_red_clock_says_which_limit_it_passes():
    """Production, 2026-12-08 : trois horloges rouges, et la bulle ne disait pas pourquoi."""
    assert view({"clock_offset_ms": 1137.9, "clock_drift_ppm": -7.09, "syntraf_clock_synced": True,
                 "syntraf_clock_bound_ms": 2.937}) == {
        "parts": ["Behind the server by 1.1 s", "over the 1000 ms tolerated", "drift -7.09 ppm", "SYNTRAF clock ±2.937 ms"],
        "cls": "text-danger"}
    assert view({"clock_offset_ms": 728.2, "clock_drift_ppm": 51.08, "syntraf_clock_synced": True,
                 "syntraf_clock_bound_ms": 4.43}) == {
        "parts": ["Behind the server by 728 ms", "drift 51.08 ppm", "SYNTRAF clock ±4.43 ms",
                  "over the 15 ppm tolerated: is time synchronization (NTP) running on the probe?"],
        "cls": "text-danger"}


@needs_node
def test_a_drift_turns_red_only_once_the_offset_passes_half_the_limit():
    """Comme l'alerte (lib/st_baseline.py) : un poste synchronisé qui se recale par à-coups (écart 128 ms, dérive
    mesurée 51 ppm) reste vert."""
    assert view({"clock_offset_ms": 128.2, "clock_drift_ppm": 51.08}) == {
        "parts": ["Behind the server by 128 ms", "drift 51.08 ppm"], "cls": "text-success"}
    assert view({"clock_offset_ms": -500, "clock_drift_ppm": 51})["cls"] == "text-success"
    assert view({"clock_offset_ms": -500.1, "clock_drift_ppm": 51})["cls"] == "text-danger"


@needs_node
def test_the_page_uses_the_limits_of_the_alerts():
    """Les alertes suivent CLOCK_OFFSET_MAX_MS et CLOCK_DRIFT_MAX_PPM (strictement au-delà) ; la page avait 1000 et 15
    en dur, et passait au rouge dès 1000 ms."""
    assert view({"clock_offset_ms": 1500, "clock_drift_ppm": 20}, "{offset_ms: 2000, drift_ppm: 30}")["cls"] == "text-success"
    assert view({"clock_offset_ms": -1000, "clock_drift_ppm": 15})["cls"] == "text-success"
    assert view({"clock_offset_ms": -1000.1})["parts"] == ["Ahead of the server by 1.0 s", "over the 1000 ms tolerated"]


@needs_node
def test_an_old_probe_shows_the_skew_seen_at_connection():
    assert view({"clock_skew_in_seconds": 3}) == {"parts": ["3 seconds"], "cls": "text-success"}
    assert view({"clock_skew_in_seconds": -1})["cls"] == "text-muted"


def test_the_limits_come_from_the_server_settings():
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert "const CLOCK_LIMITS = {{ clock_limits|tojson }};" in page
    assert "clockView(data, CLOCK_LIMITS)" in page
    route = (PAGE.parents[1] / "st_home_bp.py").read_text(encoding="utf-8")
    assert "clock_limits=" in route and "Settings.from_config(" in route


@needs_node
def test_the_tooltip_is_built_without_the_french_dictionary():
    """La traduction est st_i18n.t (static/js/st_i18n.js) ; st (st_app.js) n'a pas de t : la page levait « st.t is
    not a function » chaque seconde et la colonne restait vide (vu dans le lab)."""
    page = PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"^function clockTitle\(.*?^}\n", page, re.S | re.M)
    assert m, "clockTitle absente de stats.html"
    script = m.group(0) + """
globalThis.window = {};
const st = {};
const english = clockTitle(["Behind the server by 3 ms", "drift 1 ppm"]);
globalThis.st_i18n = window.st_i18n = {t: p => "fr:" + p};
process.stdout.write(JSON.stringify([english, clockTitle(["a", "b"])]));"""
    out = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == ["Behind the server by 3 ms, drift 1 ppm", "fr:a, fr:b"]


def test_no_page_translates_through_st_t():
    """st (st_app.js) n'a pas de fonction t : « st.t ? st.t(x) : x » ne traduisait jamais (Configuration › Clients,
    « the server » parmi les testeurs de l'accessibilité)."""
    templates = PAGE.parent
    assert "st.t =" not in (templates.parent / "static" / "js" / "st_app.js").read_text(encoding="utf-8")
    offenders = [f.name for f in templates.glob("*.html") if re.search(r"\bst\.t\b", f.read_text(encoding="utf-8"))]
    assert offenders == []
