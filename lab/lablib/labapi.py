"""API REST du serveur du lab (127.0.0.1:18080) avec un jeton temporaire.

Le jeton est créé dans le conteneur du serveur (AccessStore, comme le test visuel du lab) et révoqué à la sortie du
gestionnaire de contexte, même sur une exception. Un jeton du même nom resté d'une exécution interrompue est révoqué
puis recréé. La valeur du jeton n'est jamais écrite dans un fichier ni dans un journal.
"""
import contextlib
import json
import ssl
import sys
import urllib.error
import urllib.request

from lablib import docker, health

ACCESS_FILE = "/etc/syntraf/config.toml.access.json"
EXISTS = 9
# argv : script, fichier, action (create|revoke), nom
SCRIPT = """
import sys
sys.path.insert(0, "/app")
from lib.webui.st_auth import AccessError, AccessStore
path, action, name = sys.argv[1:4]
store = AccessStore(path)
try:
    if action == "create":
        print(store.create_token(name, "admin"))
    else:
        store.revoke_token(name)
except AccessError as exc:
    sys.exit(9 if exc.status == 409 else (0 if action == "revoke" and exc.status == 404 else 1))
"""


def _store(action: str, name: str):
    return docker.exec_("server", ["python", "-c", SCRIPT, ACCESS_FILE, action, name], check=False, timeout=60)


@contextlib.contextmanager
def temporary_token(name: str = "lab-win-tests"):
    r = _store("create", name)
    if r.returncode == EXISTS:
        _store("revoke", name)
        r = _store("create", name)
    if r.returncode != 0:
        raise RuntimeError(f"jeton d'API du lab non créé (code {r.returncode}) : {r.stderr.strip()[-500:]}")
    try:
        yield r.stdout.strip()
    finally:
        done = _store("revoke", name)
        if done.returncode != 0:   # jamais en silence : un jeton admin resterait actif sur le serveur du lab
            print(f"ATTENTION : jeton d'API du lab « {name} » non révoqué (code {done.returncode}) : "
                  f"{done.stderr.strip()[-300:]}", file=sys.stderr)


def _context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # certificat auto-signé du lab
    return ctx


def base_url(port: int | None = None) -> str:
    """HTTPS puis HTTP sur l'interface du lab : celui qui répond (le lab change selon ses réglages)."""
    port = port or int(health.read_env().get("WEBUI_HOST_PORT") or 18080)
    for scheme in ("https", "http"):
        url = f"{scheme}://127.0.0.1:{port}"
        try:
            urllib.request.urlopen(url + "/api/v1/health", timeout=5, context=_context())
            return url
        except urllib.error.HTTPError:
            return url  # 401 : le protocole est le bon
        except (urllib.error.URLError, OSError):
            continue
    raise RuntimeError(f"interface du lab injoignable sur 127.0.0.1:{port}")


class Api:
    def __init__(self, token: str, base: str | None = None, timeout: float = 30):
        self.token, self.base, self.timeout = token, base or base_url(), timeout

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.token}"})
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=self.timeout, context=_context()) as r:
            raw = r.read()
        return json.loads(raw) if raw else {}

    def get(self, path: str) -> dict:
        return self._call("GET", path)

    def post(self, path: str, body: dict | None = None) -> dict:
        return self._call("POST", path, body if body is not None else {})

    def delete(self, path: str) -> dict:
        return self._call("DELETE", path)
