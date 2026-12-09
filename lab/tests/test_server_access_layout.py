"""Page Serveur › Accès : disposition des tableaux Utilisateurs et Jetons d'API (capture de l'utilisateur, 2026-12-08 :
côte à côte, « Mot de passe changé » coupé mot par mot, date sur trois lignes, « Supprimer » par-dessus les jetons)."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "lib" / "webui" / "templates" / "server.html").read_text(encoding="utf-8")
FR = json.loads((ROOT / "lib" / "webui" / "static" / "i18n" / "fr.json").read_text(encoding="utf-8"))


def access_section():
    start = PAGE.index('<section class="st-card st-admin-only" id="access"')
    return PAGE[start:PAGE.index("</section>", start)]


def test_users_and_tokens_are_stacked_full_width():
    s = access_section()
    assert "col-lg-6" not in s                       # plus de partage de la largeur
    assert s.count('<div class="col-12">') == 2


def test_both_tables_scroll_rather_than_overflow():
    s = access_section()
    assert s.count('<div class="table-responsive">') == 2


def test_dates_and_headers_do_not_wrap_word_by_word():
    s = access_section()
    assert '<th class="text-nowrap">Password changed</th>' in s
    assert '<th class="text-nowrap">Last used</th>' in s
    rows = PAGE[PAGE.index("async function loadAccess()"):PAGE.index('el("ac_user_form")')]
    assert '<td class="small text-nowrap">${st.esc(x.PASSWORD_CHANGED' in rows
    assert '<td class="small text-nowrap">${st.esc(x.CREATED' in rows
    assert '<td class="small text-nowrap">${st.esc(x.LAST_USED' in rows


def test_user_actions_wrap_instead_of_overflowing():
    """À 1000 px de large, « Supprimer » était coupé : les boutons passent à la ligne."""
    rows = PAGE[PAGE.index("async function loadAccess()"):PAGE.index('el("ac_user_form")')]
    assert '<td class="text-end"><div class="d-flex flex-wrap gap-1 justify-content-end">' in rows
    assert '<td class="text-end text-nowrap">' not in rows


def test_tokens_sentence_has_no_space_before_the_period():
    """« Les jetons se gèrent sur la page Jetons . » : la clé « page. » rend « . » et garde l'espace qui précède."""
    m = re.search(r'<p class="small text-white-50">Probe enrollment tokens are managed on the '
                  r'<a href="/token_config.html">([^<]+)</a>([^<]*)</p>', PAGE)
    assert m and m.group(1) == "Tokens page" and m.group(2) == "."
    # jetons d'enrôlement des sondes : à ne pas confondre avec les jetons d'API juste au-dessus
    assert FR["Probe enrollment tokens are managed on the"] == "Les jetons d'enrôlement des sondes se gèrent sur la"
    assert FR["Tokens page"] == "page Jetons"
