"""Exigences Python d'une release face aux installations en service.

Une mise à jour (depuis GitHub pour le serveur, poussée par le serveur pour les sondes) n'apporte que le code, sans
wheelhouse : la release tourne avec les paquets de l'installation, et st_updater la refuse si elle exige une autre
version. 0.45.387 avait monté cryptography 50.0.2 → 51.0.1 : « Pas de mise à jour : the release needs Python
packages that the installation lacks or has in another version (cryptography==51.0.1 (installed: 50.0.2)) and ships
no wheelhouse » sur le serveur de production ; aucun serveur ni aucune sonde installés avant ne pouvait se mettre à
jour. Le lab ne le voyait pas : ses images sont construites avec les exigences du dépôt.

Changer une exigence épinglée demande d'abord des releases qui portent leurs paquets (wheelhouse, toutes
plateformes) ; d'ici là, ces exigences restent celles des installations en service (FIELD).
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_release as rel  # noqa: E402
from lib import st_updater as up  # noqa: E402

# Exigences installées par les paquets jusqu'à 0.45.375 compris (serveurs et sondes en service)
FIELD = {
    "requirements_client.txt": "psutil==7.2.2\ntoml==0.10.2\ncryptography==50.0.2\n",
    "requirements_server.txt": "-r requirements_client.txt\ngevent==26.9.0\ninfluxdb-client==1.50.0\nFlask==3.1.3\n"
                               "Werkzeug==3.1.9\npython-dotenv==1.2.4\n",
}


def pins(text):
    return sorted(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))


@pytest.mark.parametrize("name", sorted(FIELD))
def test_the_pinned_requirements_are_those_of_the_installations_in_service(name):
    assert pins((ROOT / name).read_text(encoding="utf-8")) == pins(FIELD[name]), (
        f"{name} : une release sans wheelhouse qui change une exigence épinglée est refusée par toutes les "
        f"installations en service (serveur et sondes) ; publier d'abord des releases avec leurs paquets")


@pytest.mark.parametrize("profile", ["full", "client"])
def test_a_release_of_this_tree_installs_on_an_installation_in_service(tmp_path, monkeypatch, profile):
    # installation faite avec un paquet jusqu'à 0.45.375 : ses fichiers d'exigences, et les paquets qu'ils ont installés
    base = tmp_path / "base"
    base.mkdir()
    (base / "syntraf.py").write_text("print('en service')\n")
    for name, text in FIELD.items():
        (base / name).write_text(text)
    installed = {name: version for name, version in up._requirements(str(base)).items()}
    monkeypatch.setattr(up, "_installed_distributions", lambda python: dict(installed))
    info = rel.build(str(ROOT), str(tmp_path / "dist"), "9.9.9", profile)
    assert not info["has_wheelhouse"]  # comme les releases publiées : le code seul
    path = up.stage(str(base), info["path"], info["sha256"], info["id"], python=sys.executable)
    assert Path(path, "syntraf.py").is_file()
