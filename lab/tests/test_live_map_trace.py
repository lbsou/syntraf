"""Carte en direct (live_map.html) : clic droit sur une ligne → trace du chemin (traceroute) d'un sens, de l'autre ou
des deux, par POST /api/v1/paths ; puis lien vers la page Paths de cette paire.

Les fonctions du menu sont exécutées par node avec un `st` et un `document` factices (relecture opus : des tests qui
ne lisaient que le texte du gabarit restaient verts quand le comportement cassait)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "lib" / "webui" / "templates" / "live_map.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")

HARNESS = r"""
const toasts = [], posts = [];
let readOnly = false, answers = [], release = null;
const document = {body: {classList: {contains: c => c === "st-read-only" && readOnly}}};
const location = {href: ""};
const st = {
    esc: v => String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"),
    api: async (m, u, b) => { posts.push([m, u, b]); if (release) await release; return answers.shift(); },
    toast: (msg, kind, action) => toasts.push({msg, kind, action: action ? action.label : null}),
};
"""


def page():
    return PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")


def run(scenario):
    p = page()
    code = []
    for pattern in (r"^function tracePairs\(.*?^}\n", r"^function traceItems\(.*?^}\n", r"^const pathsUrl = [^\n]*\n",
                    r"^let tracing = [^\n]*\n", r"^async function requestTraces\(.*?^}\n"):
        m = re.search(pattern, p, re.S | re.M)
        assert m, f"absent de live_map.html : {pattern}"
        code.append(m.group(0))
    script = HARNESS + "\n".join(code) + "\n(async () => {\n" + scenario + "\n})();"
    out = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def say(expr):
    return f"process.stdout.write(JSON.stringify({expr}));"


@needs_node
def test_a_pair_line_traces_from_its_first_probe_then_back():
    assert run(say('tracePairs({a: "A", b: "B"}, null)')) == [["A", "B"], ["B", "A"]]


@needs_node
def test_an_arrow_traces_its_own_direction_first():
    assert run(say('tracePairs({a: "A", b: "B"}, {from: "B", to: "A"})')) == [["B", "A"], ["A", "B"]]


@needs_node
def test_administrators_get_the_three_traces_and_read_only_users_only_the_list():
    admin = run(say('traceItems([["A", "B"], ["B", "A"]], true)'))
    assert all(f'data-trace="{a}"' in admin for a in ("forward", "back", "both", "show"))
    viewer = run('readOnly = true;' + say('traceItems([["A", "B"], ["B", "A"]], true)'))
    assert 'data-trace="show"' in viewer and not any(f'data-trace="{a}"' in viewer for a in ("forward", "back", "both"))


@needs_node
def test_probe_names_in_the_menu_are_escaped_and_not_translated():
    """« Trace the path Line → Escape » devenait « Tracer le chemin Ligne → Échap » : les noms ne passent pas par
    la traduction."""
    html = run(say('traceItems([["<b>Line</b>", "Escape"], ["Escape", "<b>Line</b>"]], true)'))
    assert "<b>" not in html and "&lt;b&gt;Line&lt;/b&gt;" in html
    assert '<span data-no-i18n>&lt;b&gt;Line&lt;/b&gt; → Escape</span>' in html


@needs_node
def test_the_replay_menu_says_that_the_trace_is_made_now():
    html = run(say('traceItems([["A", "B"], ["B", "A"]], false)'))
    assert "Path traces are made now, not at the replayed time" in html


@needs_node
def test_both_directions_are_requested_and_the_toast_links_to_the_paths_page():
    r = run('answers = [{ok: true}, {ok: true}]; await requestTraces([["A", "B"], ["B", "A"]]);' + say("{posts, toasts}"))
    assert r["posts"] == [["POST", "/api/v1/paths", {"SOURCE": "A", "DESTINATION": "B"}],
                          ["POST", "/api/v1/paths", {"SOURCE": "B", "DESTINATION": "A"}]]
    assert r["toasts"] == [{"msg": "Path trace requested: A → B, B → A. The probe runs it within a few seconds.",
                            "kind": "success", "action": "Show the traces"}]


@needs_node
def test_a_partial_success_says_what_was_requested_and_what_was_refused():
    """Relecture opus (P3) : le premier sens accepté puis le second refusé ne montrait que « Invalid path trace »."""
    r = run('answers = [{ok: true}, {ok: false, error: {message: "Invalid path trace", fields: {DESTINATION: "Unknown probe"}}}];'
            'await requestTraces([["A", "B"], ["B", "A"]]);' + say("toasts"))
    assert r == [{"msg": "Path trace requested: A → B; refused for B → A: Unknown probe", "kind": "warning", "action": None}]
    r = run('answers = [{ok: false, error: {message: "Invalid path trace", fields: {SOURCE: "Unknown probe"}}}];'
            'await requestTraces([["A", "B"]]);' + say("toasts"))
    assert r == [{"msg": "Path trace refused for A → B: Unknown probe", "kind": "danger", "action": None}]


@needs_node
def test_a_second_request_while_one_runs_is_ignored():
    r = run('let go; release = new Promise(r => { go = r; }); answers = [{ok: true}, {ok: true}];'
            'const first = requestTraces([["A", "B"]]); await requestTraces([["B", "A"]]); go(); await first;'
            + say("{posts: posts.length, toasts: toasts.length}"))
    assert r == {"posts": 1, "toasts": 1}


@needs_node
def test_the_paths_link_carries_the_replayed_instant():
    assert run(say('[pathsUrl(["A", "B"], null), pathsUrl(["A&B", "C"], 1700000000.4)]')) == [
        "/paths.html?source=A&destination=B", "/paths.html?source=A%26B&destination=C&at=1700000000"]


def test_the_replay_hides_the_flow_changes_and_the_menu_stays_inside_the_map():
    body = page().split("function openMenu(")[1].split("\n}\n")[0]
    assert "const live = replay.at === null;" in body
    assert 'el("lm_menu_disable").hidden = !live;' in body
    assert 'el("lm_menu_enable").hidden = !live || !menuFor.link.directions.some(d => d.disabled);' in body
    assert "if (r.right > box.right)" in body and "if (r.bottom > box.bottom)" in body
