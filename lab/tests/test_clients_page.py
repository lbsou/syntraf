"""Page Supervision › Clients (stats.html) : lente, et l'adresse IP difficile à copier.

Mesuré dans le lab (5 sondes, 0.45.387) : 895 ms de script par seconde et 153 000 éléments dans la page après 23 s.
Chaque seconde, la page recréait les quatre courbes de chaque sonde (crossfilter + dc.js, une nouvelle courbe à
chaque fois) et écrivait chaque série dans la console. Elle réécrivait aussi l'adresse IP chaque seconde : une
sélection à la souris disparaissait avant qu'on ait pu la copier. Les fonctions sont exécutées par node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "stats.html"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")

HARNESS = r"""
function fake(text) {
    const e = {writes: 0, _text: text || "", _html: "", dataset: {}};
    Object.defineProperty(e, "textContent", {get: () => e._text, set: v => { e._text = String(v); e.writes++; }});
    Object.defineProperty(e, "innerHTML", {get: () => e._html, set: v => { e._html = v; e.writes++; }});
    return e;
}
"""


def page():
    return PAGE.read_text(encoding="utf-8").replace("\r\n", "\n")


def run(names, scenario):
    text, code = page(), []
    for name in names:
        m = re.search(rf"^(?:async )?function {name}\(.*?^}}\n", text, re.S | re.M)
        assert m, f"{name} absent de stats.html"
        code.append(m.group(0))
    out = subprocess.run(["node", "-"], input=HARNESS + "\n".join(code) + scenario, capture_output=True, text=True,
                         encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@needs_node
def test_a_value_is_written_only_when_it_changes():
    # l'adresse IP réécrite chaque seconde effaçait la sélection à la souris : impossible de la copier
    r = run(["setText"], """const e = fake();
for (let i = 0; i < 5; i++) setText(e, "10.0.0.7");
const same = e.writes;
setText(e, "10.0.0.8");
process.stdout.write(JSON.stringify({same, after: e.writes, text: e.textContent}));""")
    assert r == {"same": 1, "after": 2, "text": "10.0.0.8"}


@needs_node
def test_a_sparkline_is_drawn_once_per_new_point_and_never_piles_up():
    r = run(["sparkPoints", "drawSpark"], """const e = fake();
const s = [["2026-12-10 10:00:00.000000", 10], ["2026-12-10 10:00:02.000000", 30]];
for (let i = 0; i < 10; i++) drawSpark(e, s);
const once = e.writes;
s.push(["2026-12-10 10:00:04.000000", 50]);
drawSpark(e, s); drawSpark(e, s);
process.stdout.write(JSON.stringify({once, after: e.writes, svgs: e.innerHTML.split("<svg").length - 1}));""")
    assert r == {"once": 1, "after": 2, "svgs": 1}


@needs_node
def test_the_sparkline_follows_time_and_stays_in_its_box():
    r = run(["sparkPoints"], """process.stdout.write(JSON.stringify([
    sparkPoints([["2026-12-10 10:00:00.000000", 0], ["2026-12-10 10:00:01.000000", 50], ["2026-12-10 10:00:04.000000", 100]], 100, 20),
    sparkPoints([["2026-12-10 10:00:00.000000", 150], ["2026-12-10 10:00:04.000000", -5]], 100, 20),
    sparkPoints([["2026-12-10 10:00:00.000000", 40]], 100, 20)]));""")
    # un point toutes les secondes puis un trou de 3 s : x suit l'heure ; valeurs hors de 0-100 bornées
    assert r == ["0.0,20.0 25.0,10.0 100.0,0.0", "0.0,0.0 100.0,20.0", "0.0,12.0 100.0,12.0"]


def test_the_page_writes_nothing_to_the_console_each_second():
    assert "console.log(" not in page()


def test_the_page_no_longer_loads_the_chart_libraries():
    # d3 + crossfilter + dc.js (près de 400 Ko) servaient seulement à ces courbes de 100 × 20 pixels
    text = page()
    assert "dc_4_2_7" not in text and "crossfilter_1_5_4" not in text and "d3_6_7_0" not in text


def test_each_ip_address_has_a_copy_button():
    text = page()
    assert 'id="{{ key }}_ip_copy"' in text and "copyIp(" in text


def test_the_copy_texts_are_translated():
    fr = json.loads((PAGE.parents[1] / "static" / "i18n" / "fr.json").read_text(encoding="utf-8"))
    for key in ("Copy the IP address", "IP address {0} copied.", "No IP address known for this client yet.",
                "Copy refused by the browser: select the address with a click, then Ctrl+C."):
        assert key in fr and key.replace("{0}", "${ip}") in page()
    # en-têtes restés en anglais sur la page française
    for key in ("SINCE", "CLOCK SKEW", "IP ADDRESS"):
        assert key in fr and f">{key}</th>" in page()


def test_an_element_hidden_by_attribute_stays_hidden_despite_a_bootstrap_display_class():
    # Bandeau des demandes en attente (class « d-flex », attribut hidden) : vide, mais toujours affiché. [hidden] et
    # .d-flex ont la même spécificité dans Bootstrap ; .d-flex, venu après, l'emportait.
    css = (PAGE.parents[1] / "static" / "css" / "st_app.css").read_text(encoding="utf-8")
    base = (PAGE.parent / "base.html").read_text(encoding="utf-8")
    assert re.search(r"^\[hidden\]\s*\{\s*display:\s*none\s*!important;?\s*\}", css, re.M)
    assert base.index("bootswatch_darkly_5.min.css") < base.index("css/st_app.css")  # chargé après Bootstrap


# --- Seulement les nouveaux points : la page recevait chaque seconde les 100 derniers points des 4 courbes de chaque
# sonde (89 Ko par seconde et par onglet avec 5 sondes, proportionnel au nombre de sondes) ---

def probe(points=0):
    from lib.st_obj_cc_client import cc_client
    c = cc_client("CONNECTED", "x", "", False, "NODE_A")
    for i in range(points):
        c.add_system_stats(f"2026-12-10 10:00:{i:02d}.000000", {"cpu_pct_usage": i, "mem_pct_free": 50,
                                                                 "if_pct_usage_rx": 1, "if_pct_usage_tx": 2})
    return c


def test_a_page_without_cursor_gets_the_whole_history():
    stats, cursor, full = probe(3).system_stats_since(None)
    assert full and [v for _, v in stats["cpu_pct_usage"]] == [0, 1, 2] and set(stats) == {
        "cpu_pct_usage", "mem_pct_free", "if_pct_usage_rx", "if_pct_usage_tx"}
    assert cursor.endswith(":3")


def test_then_only_the_points_it_does_not_have():
    c = probe(3)
    _, cursor, _ = c.system_stats_since(None)
    stats, again, full = c.system_stats_since(cursor)
    assert not full and stats["cpu_pct_usage"] == [] and again == cursor
    c.add_system_stats("2026-12-10 10:00:03.000000", {"cpu_pct_usage": 3, "mem_pct_free": 50, "if_pct_usage_rx": 1,
                                                      "if_pct_usage_tx": 2})
    stats, cursor2, full = c.system_stats_since(cursor)
    assert not full and [v for _, v in stats["cpu_pct_usage"]] == [3] and cursor2.endswith(":4")


def test_the_history_stays_bounded_and_a_late_page_gets_it_whole():
    c = probe(150)
    stats, cursor, full = c.system_stats_since(None)
    assert full and len(stats["cpu_pct_usage"]) == 100 and stats["cpu_pct_usage"][0][1] == 50
    epoch = cursor.split(":")[0]
    stats, _, full = c.system_stats_since(f"{epoch}:10")  # 140 points de retard, 100 gardés : tout l'historique
    assert full and len(stats["cpu_pct_usage"]) == 100


def test_a_cursor_from_another_server_or_object_gives_the_whole_history():
    c = probe(5)
    _, cursor, _ = c.system_stats_since(None)
    other = probe(5)  # serveur redémarré : nouveaux objets, même numérotation
    assert other.system_stats_since(cursor)[2] is True
    epoch = cursor.split(":")[0]
    for bad in (f"{epoch}:9", f"{epoch}:-1", f"{epoch}:x", "nonsense", 12, ""):  # numéro inconnu ou illisible
        assert c.system_stats_since(bad)[2] is True, bad


def test_the_curves_emptied_at_disconnection_are_emptied_on_the_page():
    c = probe(5)
    _, cursor, _ = c.system_stats_since(None)
    c.clear_system_stats()  # st_mesh, à la déconnexion
    stats, cursor, full = c.system_stats_since(cursor)
    assert full and stats["cpu_pct_usage"] == []
    c.add_system_stats("2026-12-10 11:00:00.000000", {"cpu_pct_usage": 7, "mem_pct_free": 50, "if_pct_usage_rx": 1,
                                                      "if_pct_usage_tx": 2})
    stats, _, full = c.system_stats_since(cursor)
    assert full and [v for _, v in stats["cpu_pct_usage"]] == [7]


@needs_node
def test_the_page_appends_the_new_points_and_replaces_the_history_when_told():
    r = run(["mergeStats"], """const SPARK_MAX = 3, store = {};
const p = (t, v) => [t, v];
const a = JSON.stringify(mergeStats(store, "A", {system_stats_cursor: "e:2", system_stats_full: true,
                                                  system_stats: {cpu_pct_usage: [p(1, 10), p(2, 20)]}}));
mergeStats(store, "A", {system_stats_cursor: "e:4", system_stats_full: false,
                        system_stats: {cpu_pct_usage: [p(3, 30), p(4, 40)]}}, "e:2");
// réponse croisée, partie du même curseur "e:2" : ses points sont déjà là, ignorée
mergeStats(store, "A", {system_stats_cursor: "e:4", system_stats_full: false,
                        system_stats: {cpu_pct_usage: [p(3, 30), p(4, 40)]}}, "e:2");
const b = JSON.stringify(store.A.data), cur = store.A.cursor;
const c = JSON.stringify(mergeStats(store, "A", {system_stats_cursor: "f:1", system_stats_full: true,
                                                  system_stats: {cpu_pct_usage: []}}));
// réponse d'un serveur qui ne connaît pas le curseur : tout l'historique, remplacé à chaque fois
mergeStats(store, "B", {system_stats: {cpu_pct_usage: [p(1, 1)]}});
const d = JSON.stringify(mergeStats(store, "B", {system_stats: {cpu_pct_usage: [p(1, 1)]}}));
process.stdout.write(JSON.stringify({a, b, cur, c, d}));""")
    assert r == {"a": '{"cpu_pct_usage":[[1,10],[2,20]]}', "b": '{"cpu_pct_usage":[[2,20],[3,30],[4,40]]}',
                 "cur": "e:4", "c": '{"cpu_pct_usage":[]}', "d": '{"cpu_pct_usage":[[1,1]]}'}


@needs_node
def test_an_emptied_curve_is_erased():
    r = run(["sparkPoints", "drawSpark"], """const e = fake();
drawSpark(e, [["2026-12-10 10:00:00.000000", 10], ["2026-12-10 10:00:02.000000", 30]]);
const drawn = e.innerHTML.includes("<svg");
drawSpark(e, []);
process.stdout.write(JSON.stringify({drawn, after: e.innerHTML}));""")
    assert r == {"drawn": True, "after": ""}


def test_the_page_sends_its_cursors():
    text = page()
    assert "fd.append('SINCE', JSON.stringify(" in text and "mergeStats(SERIES, client_uid, data, cursors[client_uid])" in text
    assert "if (statsPending) return;" in text  # une requête à la fois


def test_a_page_rebuilds_the_exact_history_while_points_arrive_from_another_thread():
    # Le serveur web et les sessions des sondes sont de vrais fils (gevent sans monkey.patch_all) : une copie prise
    # au milieu d'un ajout mélangeait des courbes à jour et d'autres non (points dupliqués ou perdus sur la page)
    import sys
    import threading
    c, stop = probe(0), threading.Event()
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # changements de fil très fréquents : l'entrelacement devient la règle
    try:
        def feed():
            for i in range(20000):
                c.add_system_stats(str(i), {"cpu_pct_usage": i, "mem_pct_free": i, "if_pct_usage_rx": i,
                                            "if_pct_usage_tx": i})
            stop.set()
        threading.Thread(target=feed, daemon=True).start()
        mine, cursor = {}, None
        while True:
            done = stop.is_set()
            stats, cursor, full = c.system_stats_since(cursor)
            for metric, points in stats.items():
                mine[metric] = (points if full else mine.get(metric, []) + points)[-100:]
            if done:
                break
    finally:
        sys.setswitchinterval(old)
    for metric, points in c.system_stats.items():
        assert mine[metric] == points, metric


# --- Relecture opus de c1a71df ---

def test_an_unreadable_cursor_gives_the_whole_history_instead_of_an_error():
    # « ² ».isdigit() est vrai mais int() refuse ; au-delà de 4300 chiffres, int() refuse aussi : erreur 500
    c = probe(3)
    epoch = c.system_stats_since(None)[1].split(":")[0]
    for bad in (f"{epoch}:²", f"{epoch}:٣", f"{epoch}:" + "9" * 5000):
        assert c.system_stats_since(bad)[2] is True


@needs_node
def test_a_probe_clock_stepping_back_keeps_the_curve_in_its_box():
    r = run(["sparkPoints"], """process.stdout.write(JSON.stringify(sparkPoints([["2026-12-10 10:00:00.000000", 10],
    ["2026-12-10 09:00:00.000000", 20], ["2026-12-10 10:00:10.000000", 30]], 100, 20)));""")
    # recul de l'horloge de la sonde : le point reculé est tracé à l'heure du précédent, jamais hors du cadre
    assert r == "0.0,18.0 0.0,16.0 100.0,14.0"


@needs_node
def test_a_request_that_never_answers_does_not_freeze_the_page():
    # une requête pendante (connexion morte) gardait statsPending : plus aucun rafraîchissement
    r = run(["fetchWithTimeout", "update_system_stats"], """
let sent = 0, statsPending = false;
const fetch = (url, opts) => { sent++; return new Promise((res, rej) =>
    opts.signal.addEventListener("abort", () => rej(new Error("aborted")))); };
async function fetch_system_stats() { await fetchWithTimeout("/api", {}, 50); }
(async () => {
    const first = update_system_stats().catch(() => "rejected");
    await update_system_stats();             // pendant la requête : rien ne part
    const during = sent;
    const outcome = await first;             // abandonnée au bout du délai
    await update_system_stats().catch(() => null);
    process.stdout.write(JSON.stringify({during, outcome, after: sent}));
})();""")
    assert r == {"during": 1, "outcome": "rejected", "after": 2}
    assert "await fetchWithTimeout('/api', {headers: {'X-Requested-With': 'syntraf'}, method: 'POST', body: fd}" in page()


# --- Seconde relecture opus (cd60f0f) ---

BODY = """
function abortable(signal, value) {  // promesse qui ne se résout qu'après `value` ms, rejetée si la requête est abandonnée
    return new Promise((res, rej) => {
        const t = value === null ? null : setTimeout(res, value);
        signal.addEventListener("abort", () => { clearTimeout(t); rej(new Error("aborted")); });
    });
}
function response(signal, chunks, gap) {  // en-têtes reçus, puis le corps morceau par morceau, `gap` ms entre deux
    let i = 0;
    const enc = new TextEncoder();
    return {text: () => abortable(signal, null), body: {getReader: () => ({read: async () => {
        if (i >= chunks.length) return {done: true};
        await abortable(signal, gap);
        const c = chunks[i++];
        return {done: false, value: typeof c === "string" ? enc.encode(c) : Uint8Array.from(c)};  // ou octets bruts
    }})}};
}
"""


@needs_node
def test_a_body_that_stops_coming_is_abandoned():
    # en-têtes reçus puis plus rien : un délai qui ne couvrait que l'attente des en-têtes laissait la page figée
    r = run(["fetchWithTimeout"], BODY + """
const fetch = async (url, opts) => response(opts.signal, ["a", "b"], null);
fetchWithTimeout("/api", {}, 50).then(t => process.stdout.write(JSON.stringify("resolved " + t)),
                                      e => process.stdout.write(JSON.stringify("rejected")));""")
    assert r == "rejected"


@needs_node
def test_a_slow_but_steady_answer_is_not_abandoned():
    # historique complet de nombreuses sondes sur un lien lent : plus long que le délai, mais les octets arrivent ;
    # un délai sur la durée totale l'abandonnait à chaque fois et la page restait vide
    r = run(["fetchWithTimeout"], BODY + """
const fetch = async (url, opts) => response(opts.signal, ["a", "b", "c", "d", "e", "f", "g", "h"], 30);
fetchWithTimeout("/api", {}, 80).then(t => process.stdout.write(JSON.stringify(t)),
                                      e => process.stdout.write(JSON.stringify("rejected")));""")
    assert r == "abcdefgh"


@needs_node
def test_a_small_clock_step_back_keeps_the_points_at_their_time():
    # pas NTP de 100 ms en arrière : le point reste dans le cadre ; tracer toute la courbe à intervalles réguliers
    # effaçait un trou de 29 s
    r = run(["sparkPoints"], """process.stdout.write(JSON.stringify(sparkPoints([["2026-12-10 10:00:00.000000", 0],
    ["2026-12-10 10:00:01.000000", 0], ["2026-12-10 10:00:00.900000", 0], ["2026-12-10 10:00:30.000000", 0]], 100, 20)));""")
    assert r == "0.0,20.0 3.3,20.0 3.3,20.0 100.0,20.0"  # trou de 29 s gardé, pas de retour en arrière


# --- Troisième relecture opus (7504d64) ---

@needs_node
def test_a_clock_jump_back_never_draws_the_curve_backwards():
    # 100 points à 1 s, l'horloge recule de 30 s au 50e (reprise d'une VM) : la courbe revenait en arrière en x,
    # et passait d'un mode de tracé à l'autre au fil des points
    r = run(["sparkPoints"], """const pts = [];
for (let i = 0; i < 100; i++) {
    const s = i < 50 ? i : i - 30, d = new Date(Date.UTC(2026, 11, 10, 10, 0, 0) + s * 1000);
    pts.push([d.toISOString().replace("T", " ").replace("Z", "000"), 50]);
}
const xs = sparkPoints(pts, 100, 20).split(" ").map(p => +p.split(",")[0]);
process.stdout.write(JSON.stringify({back: xs.some((x, i) => i > 0 && x < xs[i - 1]), first: xs[0], last: xs[99]}));""")
    assert r == {"back": False, "first": 0, "last": 100}


@needs_node
def test_a_trickling_answer_is_abandoned_after_a_total_ceiling():
    # un octet juste avant chaque délai d'inactivité : sans plafond, la requête durait sans fin et bloquait la page
    r = run(["fetchWithTimeout"], BODY + """
const fetch = async (url, opts) => response(opts.signal, Array(40).fill("a"), 30);
fetchWithTimeout("/api", {}, 80, 300).then(t => process.stdout.write(JSON.stringify("resolved")),
                                           e => process.stdout.write(JSON.stringify("rejected")));""")
    assert r == "rejected"


@needs_node
def test_a_character_cut_between_two_chunks_is_decoded():
    # « é » et « € » coupés entre deux morceaux du corps
    r = run(["fetchWithTimeout"], BODY + """
const b = [...new TextEncoder().encode("xé€y")];
const fetch = async (url, opts) => response(opts.signal, [b.slice(0, 2), b.slice(2, 4), b.slice(4)], 1);
fetchWithTimeout("/api", {}, 200).then(t => process.stdout.write(JSON.stringify(t)),
                                       e => process.stdout.write(JSON.stringify("rejected")));""")
    assert r == "xé€y"
