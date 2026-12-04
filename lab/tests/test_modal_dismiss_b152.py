"""B152 : un bouton « Annuler » (data-bs-dismiss) d'une fenêtre ouverte armait une fermeture différée qui refermait
la fenêtre à sa réouverture suivante.

Bootstrap 5.3 enregistre ses écouteurs délégués en phase de capture sur document, avant celui de st_app.js : le clic
ferme d'abord la fenêtre (hide.bs.modal : stShown = "0"), puis la garde de st_app.js, qui intercepte un clic pendant
l'OUVERTURE, croyait la fenêtre en cours d'ouverture. Reproduit dans Chrome (carte en direct : Annuler, puis
réouverture de la fenêtre des flux désactivés). La garde ne doit agir que pendant l'ouverture, état distinct de la
fermeture.
"""
import re
from pathlib import Path

APP = (Path(__file__).resolve().parents[2] / "lib" / "webui" / "static" / "js" / "st_app.js").read_text(encoding="utf-8")


def test_opening_is_a_state_of_its_own():
    show = re.search(r'addEventListener\("show\.bs\.modal", e => \{ e\.target\.dataset\.stShown = "(\w+)"; \}', APP)
    hide = re.search(r'addEventListener\("hide\.bs\.modal", e => \{ e\.target\.dataset\.stShown = "(\w+)"; \}', APP)
    assert show and hide and show.group(1) != hide.group(1)


def test_the_dismiss_guard_and_the_deferred_hide_act_only_while_opening():
    guard = APP[APP.index('const button = e.target.closest(\'[data-bs-dismiss="modal"]\')'):][:300]
    assert 'stShown === "opening"' in guard
    hide = APP[APP.index("function hideModal(el)"):][:400]
    assert 'stShown === "opening"' in hide
