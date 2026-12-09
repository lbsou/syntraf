"""Page Serveur › Global regroupée par thème (demande de l'utilisateur, 2026-12-08 : « c'est le fouillis »).

Chaque réglage est dans le groupe de son thème, l'interrupteur principal d'un thème précède les champs qui en
dépendent, et aucun réglage n'est perdu en route (le JavaScript les retrouve par leur id)."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "lib" / "webui" / "templates" / "server.html").read_text(encoding="utf-8")
FR = json.loads((ROOT / "lib" / "webui" / "static" / "i18n" / "fr.json").read_text(encoding="utf-8"))

GROUPS = {
    "g_grp_measure": ["g_latency", "g_latency_port", "g_connect", "g_reach"],
    "g_grp_alerts": ["g_baseline", "g_bl_k", "g_bl_open", "g_bl_close", "g_pathtrace", "g_bl_loss", "g_bl_jitter",
                     "g_bl_rtt", "g_bl_mos", "g_bl_tcp", "g_clock_off", "g_clock_drift"],
    "g_grp_networks": ["g_internal", "g_vpn", "g_vpn_mode"],
    "g_grp_updates": ["g_upd_check", "g_upd_proxy"],
    "g_grp_iperf3": ["g_auth", "g_skew", "g_iperf3", "g_rsadir"],
    "g_grp_server": ["g_watchdog", "g_logto", "g_purge", "g_logdir"],
}


def section():
    start = PAGE.index('<section class="st-card" data-sub="global">')
    return PAGE[start:PAGE.index("</section>", start)]


def where(s, ident):
    m = re.search(r'<(?:input|select|code)[^>]*\bid="%s"' % ident, s)
    assert m, ident
    return m.start()


def test_groups_follow_each_other_in_order():
    s = section()
    starts = [s.index(f'id="{g}"') for g in GROUPS]
    assert starts == sorted(starts)


def test_every_setting_is_in_the_group_of_its_theme():
    s = section()
    bounds = [s.index(f'id="{g}"') for g in GROUPS] + [len(s)]
    for i, (group, fields) in enumerate(GROUPS.items()):
        for f in fields:
            assert bounds[i] < where(s, f) < bounds[i + 1], (group, f)


def test_no_setting_is_left_outside_a_group():
    s = section()
    present = set(re.findall(r'<(?:input|select|code)[^>]*\bid="(g_[a-z0-9_]+)"', s))
    assert present == {f for fields in GROUPS.values() for f in fields}


def test_main_switch_comes_before_what_it_controls():
    s = section()
    assert where(s, "g_baseline") < where(s, "g_bl_k")
    assert where(s, "g_latency") < where(s, "g_latency_port")
    assert where(s, "g_auth") < where(s, "g_skew")
    assert where(s, "g_upd_check") < where(s, "g_upd_proxy")


def test_each_group_has_a_translated_title():
    s = section()
    for group in GROUPS:
        m = re.search(r'id="%s"[^>]*>\s*<h3[^>]*>([^<]+)</h3>' % group, s)
        assert m, group
        assert m.group(1).strip() in FR, m.group(1)


def test_intro_points_to_the_logs_section_in_good_french():
    """Avant : « … sont dans la Journaux section » (phrase coupée autour du lien, traduite par morceaux)."""
    s = section()
    m = re.search(r'<p class="small text-white-50">([^<]+)<a href="#logs">Logs</a>([^<]*)</p>', s)
    assert m and m.group(2) == "."
    assert FR[" ".join(m.group(1).split())].endswith("dans la section")
