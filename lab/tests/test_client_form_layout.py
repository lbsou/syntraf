"""Fiche d'un client (Clients › Modifier) en sections repliables : l'essentiel en haut, trois sections qui s'ouvrent
d'elles-mêmes quand elles demandent attention, aides en infobulles ⓘ.
Conception : docs/superpowers/specs/2026-12-08-fiche-client-repliable-design.md"""
import re
from pathlib import Path

WEBUI = Path(__file__).resolve().parents[2] / "lib" / "webui"
PAGE = (WEBUI / "templates" / "client_config.html").read_text(encoding="utf-8")
APP = (WEBUI / "static" / "js" / "st_app.js").read_text(encoding="utf-8")
MACROS = (WEBUI / "templates" / "_macros.html").read_text(encoding="utf-8")
FORM = PAGE[PAGE.index("{% call crud_modal() %}"):PAGE.index("{% endcall %}")]


def fold(fold_id):
    start = FORM.index(f'<details class="st-fold" id="{fold_id}"')
    return FORM[start:FORM.index("</details>", start)]


def test_the_essentials_come_first():
    first_fold = FORM.index("<details")
    for field in ('"c_uid"', '"c_ip"', '"c_groups"', '"c_targets"'):  # id="…" ou field("…", …)
        assert FORM.index(field) < first_fold, field
    assert FORM.index('"c_uid"') < FORM.index('"c_ip"') < FORM.index('"c_groups"')


def test_three_folds_in_order_each_with_a_summary_line():
    ids = re.findall(r'<details class="st-fold" id="(c_fold_\w+)"', FORM)
    assert ids == ["c_fold_reach", "c_fold_addr", "c_fold_adv"]
    for fold_id in ids:
        summary = fold(fold_id)[:fold(fold_id).index("</summary>")]
        assert f'id="{fold_id}_sum"' in summary


def test_each_setting_lives_in_its_fold():
    for fold_id, ids in {"c_fold_reach": ["c_nat", "c_nat_hint", "c_reach"],
                         "c_fold_addr": ["c_addr_known", "c_addr_pref", "c_addr_peers", "c_addr_save"],
                         "c_fold_adv": ["c_desc", "c_max_bw", "c_ports", "c_deploy", "c_advanced"]}.items():
        for i in ids:
            assert f'"{i}"' in fold(fold_id), (fold_id, i)


def test_long_help_paragraphs_became_info_buttons():
    assert "form-text" not in FORM.replace('class="invalid-feedback', "")
    assert FORM.count("tip=\"") + FORM.count("tip(\"") >= 9
    assert 'tip=""' in MACROS and "data-st-tip" in MACROS


def test_info_buttons_are_reachable_by_keyboard_and_screen_readers():
    for m in re.finditer(r"<button[^>]*data-st-tip[^>]*>", FORM + MACROS):
        tag = m.group(0)
        assert 'type="button"' in tag and "aria-label=" in tag and "title=" in tag, tag


def test_tooltips_are_created_lazily_after_translation():
    assert "[data-st-tip]" in APP and "bootstrap.Tooltip.getOrCreateInstance" in APP


def test_folds_close_on_each_opening_then_open_when_they_need_attention():
    fill = PAGE[PAGE.index("async fill(row)"):PAGE.index("read: () =>")]
    assert "foldAttention(row)" in fill
    body = PAGE[PAGE.index("function foldAttention("):]
    body = body[:body.index("\n}\n") if "\n}\n" in body else body.index("\r\n}\r\n")]
    assert ".open = false" in body or "open = false" in body
    assert "NAT_DETECTED" in body and "blocked" in body and "partial" in body


def test_a_refused_field_inside_a_closed_fold_is_shown():
    show = APP[APP.index("function showFieldErrors("):APP.index("function setBusy(")]
    assert 'closest("details")' in show
    assert show.index('closest("details")') < show.index("first.focus()")


def test_summaries_follow_what_is_typed():
    for trigger in ('el("c_nat").addEventListener("change"', "summarizeAdvanced", "summarizeAddresses",
                    "summarizeReach"):
        assert trigger in PAGE, trigger
