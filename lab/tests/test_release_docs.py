"""B264 : un serveur mis à jour depuis la page Mises à jour tourne sur le code de la release (syntraf-server-code,
profil « full » de lib/st_release.py) ; sans docs/html dans cette release, la page Documentation répondait
« Documentation not installed (docs/html is missing from this installation). »"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_release  # noqa: E402


def tree(tmp_path):
    for rel in ("syntraf.py", "lib/st_x.py", "docs/html/index.html", "docs/html/img/carte.png",
                "docs/superpowers/plans/plan.md", "docs/notes.md"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x", encoding="utf-8")
    return str(tmp_path)


def test_server_release_ships_the_web_documentation(tmp_path):
    files = st_release._included(tree(tmp_path), "full")
    assert {"docs/html/index.html", "docs/html/img/carte.png"} <= set(files)
    assert not [f for f in files if f.startswith("docs/") and not f.startswith("docs/html/")]


def test_probe_release_has_no_documentation(tmp_path):
    assert not [f for f in st_release._included(tree(tmp_path), "client") if f.startswith("docs/")]


def test_server_package_adds_the_documentation_once():
    """Le paquet serveur prend la release (st_release._included) : plus de boucle à part sur docs/html (doublons)."""
    src = (ROOT / "packaging" / "build_packages.py").read_text(encoding="utf-8")
    assert '(ROOT / "docs" / "html").rglob' not in src
