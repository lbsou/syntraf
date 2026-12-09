"""Page Serveur › Journaux, renvoi syslog : le rafraîchissement périodique (15 s) ne met à jour que l'état, jamais
les champs (B290 : une saisie en cours était effacée au bout de 15 s)."""
import re
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "server.html").read_text(encoding="utf-8")


def script():
    start = PAGE.index("async function loadSyslog(")
    return PAGE[start:PAGE.index("// ---- Courriels d'alerte")]


def test_periodic_refresh_keeps_what_is_being_typed():
    m = re.search(r"setInterval\(\(\) => \{[^}]*loadSyslog\(([^)]*)\)[^}]*\}, 15000\)", script())
    assert m and m.group(1) == "false"


def test_fields_are_filled_only_when_asked():
    body = script()[:script().index("el(\"syslog_form\")")]
    assert body.startswith("async function loadSyslog(fields = true)")
    assert "if (fields) {" in body
