"""Déploiement des tableaux de bord et de la source VictoriaMetrics dans un Grafana (lib/st_grafana_deploy.py)."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_grafana_deploy as gd  # noqa: E402


class FakeGrafana:
    """API HTTP de Grafana réduite : sources de données, dossiers, tableaux de bord."""

    def __init__(self, token="tok", existing_ds=False, existing_folder=False):
        self.token, self.calls = token, []
        self.ds = {"syntraf-vm": {"uid": "syntraf-vm"}} if existing_ds else {}
        self.folders = {"syntraf": {"uid": "syntraf"}} if existing_folder else {}
        self.dashboards = {}

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        if headers.get("Authorization") != f"Bearer {self.token}":
            return 401, {"message": "Unauthorized"}
        path = url.split("://", 1)[1].split("/", 1)[1]
        data = json.loads(body) if body else None
        if path == "api/health":
            return 200, {"version": "13.0.2", "database": "ok"}
        if path == "api/search?limit=1":
            return 200, []
        if path.startswith("api/datasources/uid/"):
            uid = path.rsplit("/", 1)[1]
            if method == "GET":
                return (200, self.ds[uid]) if uid in self.ds else (404, {"message": "not found"})
            self.ds[uid] = data
            return 200, {"message": "updated"}
        if path == "api/datasources" and method == "POST":
            self.ds[data["uid"]] = data
            return 200, {"message": "added"}
        if path.startswith("api/folders/"):
            uid = path.rsplit("/", 1)[1]
            return (200, self.folders[uid]) if uid in self.folders else (404, {"message": "not found"})
        if path == "api/folders" and method == "POST":
            self.folders[data["uid"]] = data
            return 200, data
        if path == "api/dashboards/db" and method == "POST":
            d = data["dashboard"]
            status = "updated" if d["uid"] in self.dashboards else "created"
            self.dashboards[d["uid"]] = data
            return 200, {"status": "success", "uid": d["uid"], "url": f"/d/{d['uid']}", "_s": status}
        return 404, {"message": f"unknown {method} {path}"}


SETTINGS = {"URL": "https://grafana.example.com", "TOKEN": "tok", "FOLDER": "SYNTRAF",
            "DATASOURCE_URL": "http://vm.example.com:8428", "VERIFY_TLS": True}


def test_a_first_deployment_creates_the_datasource_the_folder_and_every_dashboard():
    g = FakeGrafana()
    r = gd.deploy(SETTINGS, http=g)
    assert r["datasource"] == "created" and r["folder"] == "created"
    assert g.ds["syntraf-vm"]["url"] == "http://vm.example.com:8428" and g.ds["syntraf-vm"]["type"] == "prometheus"
    assert len(r["dashboards"]) == 8 and all(d["status"] == "deployed" for d in r["dashboards"])
    sample = next(iter(g.dashboards.values()))
    assert sample["folderUid"] == "syntraf" and sample["overwrite"] is True and sample["dashboard"].get("id") is None


def test_a_second_deployment_updates_in_place():
    g = FakeGrafana(existing_ds=True, existing_folder=True)
    r = gd.deploy(SETTINGS, http=g)
    assert r["datasource"] == "updated" and r["folder"] == "exists"
    assert ("PUT", "https://grafana.example.com/api/datasources/uid/syntraf-vm") in g.calls


def test_a_dry_run_only_reads():
    g = FakeGrafana()
    r = gd.deploy(SETTINGS, http=g, dry_run=True)
    assert r["datasource"] == "would be created" and all(d["status"] == "would be deployed" for d in r["dashboards"])
    assert all(m == "GET" for m, _ in g.calls)


def test_a_wrong_token_is_reported_without_deploying_anything():
    with pytest.raises(gd.GrafanaError) as err:
        gd.deploy(dict(SETTINGS, TOKEN="bad"), http=FakeGrafana())
    assert "token" in str(err.value).lower()


def test_the_connection_test_gives_the_grafana_version():
    assert gd.test(SETTINGS, http=FakeGrafana())["version"] == "13.0.2"


def test_the_datasource_url_defaults_to_the_first_victoriametrics_database():
    config = {"DATABASE": [{"DB_UID": "INFLUX", "DB_ENGINE": "InfluxDB"},
                           {"DB_UID": "VM", "DB_ENGINE": "VictoriaMetrics", "DB_SERVER": "10.1.2.3", "DB_PORT": "8428",
                            "DB_SERVER_USE_SSL": False}]}
    assert gd.default_datasource_url(config) == "http://10.1.2.3:8428"
    assert gd.default_datasource_url({}) == ""


# --- refus de Grafana : la vraie raison, pas toujours « jeton ou rôle »

def test_a_rejected_token_is_not_blamed_on_the_role():
    with pytest.raises(gd.GrafanaError) as err:
        gd.deploy(dict(SETTINGS, TOKEN="bad"), http=FakeGrafana())
    assert str(err.value) == "Grafana refused the token (unknown, expired or revoked)"


class RoleTooLow(FakeGrafana):
    """Jeton accepté, rôle Editor : Grafana refuse l'écriture de la source de données (403) et dit pourquoi."""

    def __call__(self, method, url, headers, body):
        if method != "GET" and "api/datasources" in url:
            self.calls.append((method, url))
            return 403, {"message": "You'll need additional permissions to perform this action. "
                                    "Permissions needed: datasources:create"}
        return super().__call__(method, url, headers, body)


def test_a_refused_request_gives_the_reason_grafana_gave():
    with pytest.raises(gd.GrafanaError) as err:
        gd.deploy(SETTINGS, http=RoleTooLow())
    assert str(err.value) == ("Grafana refused the request: You'll need additional permissions to perform this action. "
                              "Permissions needed: datasources:create")


# --- Grafana installé avec SYNTRAF (paquet hors ligne) : source et tableaux provisionnés par fichiers

class InstalledWithSyntraf(FakeGrafana):
    def __init__(self):
        super().__init__(existing_ds=True, existing_folder=True)
        self.ds["syntraf-vm"]["readOnly"] = True


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_grafana_installed_with_syntraf_is_not_written_to_and_says_why(dry_run):
    g = InstalledWithSyntraf()
    with pytest.raises(gd.GrafanaError) as err:
        gd.deploy(SETTINGS, http=g, dry_run=dry_run)
    assert str(err.value) == gd.INSTALLED_WITH_SYNTRAF
    assert all(m == "GET" for m, _ in g.calls)


def installed(tmp_path, dashboards_dir=True):
    """Disposition du paquet hors ligne : config.toml et grafana-provisioning/ dans le même dossier."""
    conf = tmp_path / "etc"
    (conf / "grafana-provisioning" / "dashboards").mkdir(parents=True)
    target = tmp_path / "opt" / "grafana-dashboards"
    if dashboards_dir:
        target.mkdir(parents=True)
    (conf / "grafana-provisioning" / "dashboards" / "syntraf.yml").write_text(
        "apiVersion: 1\nproviders:\n  - name: syntraf\n    folder: SYNTRAF\n    type: file\n"
        f'    options: {{path: "{target.as_posix()}"}}\n', encoding="utf-8")
    (conf / "config.toml").write_text("", encoding="utf-8")
    return conf / "config.toml", target


def test_the_server_rewrites_the_dashboards_of_the_grafana_installed_with_it(tmp_path):
    from lib import st_grafana_dashboards as sd
    config_file, target = installed(tmp_path)
    (target / "syntraf.json").write_text('{"title": "ancienne version"}', encoding="utf-8")
    written = gd.refresh_provisioned(str(config_file))
    names = [n for n, _ in sd.all_dashboards()]
    assert sorted(written) == sorted(names)
    for name, dash in sd.all_dashboards():
        assert (target / name).read_bytes() == sd.file_bytes(dash), name
    assert not [p for p in target.iterdir() if not p.name.endswith(".json")]   # pas de fichier temporaire laissé
    assert gd.refresh_provisioned(str(config_file)) == []                      # déjà à jour : rien réécrit


def test_without_a_grafana_installed_with_syntraf_nothing_is_written(tmp_path):
    (tmp_path / "config.toml").write_text("", encoding="utf-8")
    assert gd.refresh_provisioned(str(tmp_path / "config.toml")) == []          # lab, Grafana externe
    config_file, target = installed(tmp_path / "b", dashboards_dir=False)
    assert gd.refresh_provisioned(str(config_file)) == [] and not target.exists()   # Grafana non installé (--no-stack)


def test_the_packages_and_the_server_write_the_same_bytes():
    src = (Path(__file__).resolve().parents[2] / "packaging" / "build_packages.py").read_text(encoding="utf-8")
    assert "st_grafana_dashboards.file_bytes(" in src
