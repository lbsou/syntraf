"""Déploie dans un Grafana (API HTTP, jeton d'un compte de service avec le rôle Admin : créer une source de données
l'exige ; Editor ne suffit pas) la source de données
VictoriaMetrics de SYNTRAF (uid « syntraf-vm », celle qu'utilisent les tableaux de bord) et les tableaux de bord
(lib/st_grafana_dashboards.py), dans un dossier. Idempotent : un nouveau déploiement met à jour en place.

Réglages (section [GRAFANA] de la configuration, page Grafana de l'interface) : URL, TOKEN (secret), FOLDER,
DATASOURCE_URL (adresse de VictoriaMetrics vue par Grafana ; par défaut celle de la première base VictoriaMetrics),
VERIFY_TLS. Bibliothèque standard uniquement.

Grafana installé avec SYNTRAF (paquet hors ligne) : sa source de données et ses tableaux sont provisionnés par des
fichiers, que l'API ne peut pas modifier. Le déploiement le dit au lieu d'échouer ; le serveur réécrit lui-même ces
fichiers à son démarrage (refresh_provisioned), et Grafana les relit seul : les tableaux suivent la version de SYNTRAF,
mise à jour par l'interface comprise.
"""
import http.client
import json
import os
import re
import ssl
import urllib.error
import urllib.request

DATASOURCE_UID = "syntraf-vm"
DATASOURCE_NAME = "SYNTRAF VictoriaMetrics"
DEFAULT_FOLDER = "SYNTRAF"
INSTALLED_WITH_SYNTRAF = ("This Grafana was installed with SYNTRAF: its data source and dashboards come from files, "
                          "and the SYNTRAF server updates the dashboards itself when it starts. Nothing to deploy.")


class GrafanaError(Exception):
    pass


def _urllib(verify):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    def call(method, url, headers, body):
        req = urllib.request.Request(url, data=body.encode() if body else None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                raw = r.read()
                try:
                    return r.status, json.loads(raw or b"null")
                except ValueError:  # page HTML d'un mandataire ou d'une connexion SSO, réponse tronquée
                    raise GrafanaError(f"Grafana answered HTTP {r.status} with something that is not JSON "
                                       f"(a login page or a proxy in the way?): {raw[:80]!r}")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read() or b"null")
            except (ValueError, http.client.HTTPException, OSError):
                return exc.code, {"message": exc.reason}
    return call


def default_datasource_url(config):
    for db in (config or {}).get("DATABASE", []) or []:
        if str(db.get("DB_ENGINE", "")).lower() == "victoriametrics":
            scheme = "https" if db.get("DB_SERVER_USE_SSL") else "http"
            return f"{scheme}://{db.get('DB_SERVER')}:{db.get('DB_PORT')}"
    return ""


def folder_uid(name):
    return re.sub(r"[^a-z0-9_-]", "-", (name or DEFAULT_FOLDER).lower())[:40] or "syntraf"


class Client:
    def __init__(self, settings, http=None):
        self.base = str(settings.get("URL") or "").rstrip("/")
        if not re.match(r"^https?://", self.base):
            raise GrafanaError("Grafana URL missing or not http(s)")
        self.headers = {"Authorization": f"Bearer {settings.get('TOKEN') or ''}", "Content-Type": "application/json",
                        "Accept": "application/json"}
        self.http = http or _urllib(settings.get("VERIFY_TLS", True) is not False)

    def call(self, method, path, body=None):
        try:
            status, data = self.http(method, f"{self.base}/{path}", self.headers,
                                     json.dumps(body) if body is not None else None)
        except OSError as exc:
            raise GrafanaError(f"Grafana unreachable: {exc}")
        except http.client.HTTPException as exc:  # réponse coupée (IncompleteRead), adresse invalide (InvalidURL)
            raise GrafanaError(f"Grafana answered something unusable: {type(exc).__name__}: {exc}")
        except ValueError as exc:  # adresse que urllib refuse
            raise GrafanaError(f"Grafana address not usable: {exc}")
        if status == 401:
            raise GrafanaError("Grafana refused the token (unknown, expired or revoked)")
        if status == 403:  # jeton accepté : rôle insuffisant, objet en lecture seule… Grafana en donne la raison
            reason = (data or {}).get("message") if isinstance(data, dict) else None
            raise GrafanaError(f"Grafana refused the request: {reason}" if reason else
                               "Grafana refused the request (a service account with the Admin role is needed to manage "
                               "the data source)")
        return status, data


def test(settings, http=None):
    c = Client(settings, http)
    status, health = c.call("GET", "api/health")
    if status != 200:
        raise GrafanaError(f"Grafana answered HTTP {status}")
    status, _ = c.call("GET", "api/search?limit=1")  # le jeton est-il accepté ?
    if status != 200:
        raise GrafanaError(f"Grafana answered HTTP {status} to an authenticated request")
    return {"version": (health or {}).get("version", "?")}


def deploy(settings, http=None, dry_run=False, dashboards=None):
    """{datasource, folder, dashboards: [{uid, title, status}]} ; dry_run : rien n'est écrit."""
    c = Client(settings, http)
    test(settings, http=c.http)
    result = {}
    ds_url = str(settings.get("DATASOURCE_URL") or "").strip()
    if not ds_url:
        raise GrafanaError("Address of VictoriaMetrics as seen by Grafana missing")
    datasource = {"uid": DATASOURCE_UID, "name": DATASOURCE_NAME, "type": "prometheus", "access": "proxy",
                  "url": ds_url, "isDefault": False, "jsonData": {"timeInterval": "1s", "httpMethod": "POST"}}
    status, current = c.call("GET", f"api/datasources/uid/{DATASOURCE_UID}")
    exists = status == 200
    if exists and isinstance(current, dict) and current.get("readOnly"):   # provisionnée par fichier
        raise GrafanaError(INSTALLED_WITH_SYNTRAF)
    if dry_run:
        result["datasource"] = "would be updated" if exists else "would be created"
    else:
        status, data = (c.call("PUT", f"api/datasources/uid/{DATASOURCE_UID}", datasource) if exists
                        else c.call("POST", "api/datasources", datasource))
        if status != 200:
            raise GrafanaError(f"Data source not saved: {(data or {}).get('message', status)}")
        result["datasource"] = "updated" if exists else "created"
    fname = str(settings.get("FOLDER") or DEFAULT_FOLDER)
    fuid = folder_uid(fname)
    status, _ = c.call("GET", f"api/folders/{fuid}")
    if status == 200:
        result["folder"] = "exists"
    elif dry_run:
        result["folder"] = "would be created"
    else:
        status, data = c.call("POST", "api/folders", {"uid": fuid, "title": fname})
        if status != 200:
            raise GrafanaError(f"Folder not created: {(data or {}).get('message', status)}")
        result["folder"] = "created"
    if dashboards is None:
        from lib import st_grafana_dashboards
        dashboards = [d for _, d in st_grafana_dashboards.all_dashboards()]
    out = []
    for d in dashboards:
        d = dict(d, id=None, tags=[t for t in d.get("tags", []) if t != "lab"])
        if dry_run:
            out.append({"uid": d["uid"], "title": d["title"], "status": "would be deployed"})
            continue
        status, data = c.call("POST", "api/dashboards/db", {"dashboard": d, "folderUid": fuid, "overwrite": True,
                                                            "message": "Deployed by SYNTRAF"})
        out.append({"uid": d["uid"], "title": d["title"],
                    "status": "deployed" if status == 200 else f"failed: {(data or {}).get('message', status)}",
                    "url": f"{c.base}{(data or {}).get('url', '')}" if status == 200 else ""})
    result["dashboards"] = out
    return result


# ------------------------------------------------------------------ Grafana installé avec SYNTRAF (paquet hors ligne)

def provisioned_dir(config_file):
    """Dossier des tableaux du Grafana installé avec SYNTRAF, lu dans son fichier de provisionnement : l'installateur
    le met dans le dossier de la configuration (grafana-provisioning/dashboards/syntraf.yml). None sans ce fichier
    (lab, Grafana externe)."""
    prov = os.path.join(os.path.dirname(os.path.abspath(config_file)), "grafana-provisioning", "dashboards",
                        "syntraf.yml")
    try:
        with open(prov, encoding="utf-8") as f:
            match = re.search(r'path:\s*"([^"]+)"', f.read())
    except OSError:
        return None
    return match.group(1) if match else None


def refresh_provisioned(config_file, dashboards=None):
    """Réécrit les fichiers de tableaux du Grafana installé avec SYNTRAF qui diffèrent de ceux de cette version (Grafana
    relit le dossier seul, toutes les 10 s). Renvoie les noms réécrits ; [] sans Grafana installé ou déjà à jour."""
    target = provisioned_dir(config_file)
    if not target or not os.path.isdir(target):   # installé sans Grafana (--no-stack) : rien à créer
        return []
    if dashboards is None:
        from lib import st_grafana_dashboards
        dashboards = st_grafana_dashboards.all_dashboards()
    from lib.st_grafana_dashboards import file_bytes
    written = []
    for name, dash in dashboards:
        path, data = os.path.join(target, name), file_bytes(dash)
        try:
            with open(path, "rb") as f:
                if f.read() == data:
                    continue
        except OSError:
            pass
        tmp = path + ".tmp"   # Grafana ne lit que les *.json : jamais un fichier à moitié écrit
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        written.append(name)
    return written
