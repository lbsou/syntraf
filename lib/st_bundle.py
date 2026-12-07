"""Paquet de diagnostic : un seul fichier zip à remettre à quelqu'un d'autre (support, collègue) sans lui donner
d'accès au serveur.

Contenu : README.txt (version, date, ce que contient le paquet), config.toml (configuration sur disque, secrets
masqués), status.json (état du serveur, des sondes et des bases), alerts.json (alertes ouvertes et récentes), et par
sonde retenue (toutes, ou celle demandée) : diagnosis/<uid>.json (lib/st_diagnosis.py), addresses/<uid>.json (adresses
apprises et celle utilisée par chaque pair), reachability/<uid>.json (dernier test d'accessibilité), logs/<uid>.log
(dernières lignes de son journal) ; logs/server.log (dernières lignes du journal du serveur).

Secrets : clés de configuration dont le nom évoque un secret (lib/st_config_store.redact) et blocs PEM ; dans les
journaux, valeurs qui suivent token, password, secret, key, Bearer, et blocs PEM ; dans les fiches JSON, clés de même
nom et jetons des tests d'accessibilité (nonce). Bibliothèque standard.
"""
import datetime as dt
import io
import json
import os
import re
import zipfile

MASK = "«MASKED»"
LOG_LINES = 2000
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(-----END [A-Z0-9 ]+-----|\Z)", re.DOTALL)
PEM_LINE_RE = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*(PRIVATE|RSA|EC|OPENSSH|ENCRYPTED)[A-Z0-9 ]*-----")
SECRET_WORD = r"(?:token|password|passwd|secret|api[_-]?key|private[_-]?key|nonce|authorization)"
# « TOKEN=x », « password: x », « "IPERF3_PASSWORD": "x" », « 'TOKEN': 'x' »
LOG_SECRET_RE = re.compile(r"""(?i)([\w-]*""" + SECRET_WORD + r"""[\w-]*['"]?\s*[:=]\s*['"]?)([^\s'",}]+)""")
BEARER_RE = re.compile(r"(?i)(bearer\s+)(\S+)")
JSON_SECRET_RE = re.compile(r"(?i)token|password|secret|key|nonce")


def redact_config(text):
    """Configuration TOML sans secrets : valeurs des clés secrètes et blocs PEM masqués."""
    from lib import st_config_store
    text = PEM_RE.sub(MASK, text or "")
    return st_config_store.redact(text)


def redact_log(text):
    """Lignes de journal sans secrets (valeurs après token, password, secret, key, Bearer ; blocs PEM)."""
    text = PEM_RE.sub(MASK, text or "")
    text = PEM_LINE_RE.sub(MASK, text)
    text = BEARER_RE.sub(lambda m: m.group(1) + MASK, text)
    return LOG_SECRET_RE.sub(lambda m: m.group(1) + MASK, text)


def scrub(value):
    """Copie d'une fiche JSON sans les clés secrètes (token, password, secret, key, nonce)."""
    if isinstance(value, dict):
        return {k: (MASK if isinstance(k, str) and JSON_SECRET_RE.search(k) and not isinstance(v, (dict, list))
                    else scrub(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, str):
        return redact_log(value) if ("-----BEGIN" in value or "earer " in value) else value
    return value


def tail(path, lines=LOG_LINES, chunk=65536):
    """Les dernières lignes d'un fichier texte, sans le lire en entier."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        end = pos = f.tell()
        data = b""
        while pos > 0 and data.count(b"\n") <= lines:
            pos = max(0, pos - chunk)
            f.seek(pos)
            data = f.read(end - pos)
    text = data.decode("utf-8", "replace")
    return "\n".join(text.splitlines()[-lines:]) + "\n"


def _json(value):
    return json.dumps(scrub(value), indent=1, sort_keys=True, default=str, ensure_ascii=False)


def build(state, uids, logdir=None, now=None, version=""):
    """Paquet zip (bytes) pour les sondes uids."""
    from lib import st_baseline, st_diagnosis, st_log_search, st_mesh_group_ops, st_reach
    from lib.webui import st_status
    now = now or dt.datetime.now().astimezone()
    buf = io.BytesIO()
    contents = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name, text, what):
            z.writestr(name, text)
            contents.append(f"{name}: {what}")

        def safe(name, what, fn):
            try:
                put(name, fn(), what)
            except Exception as exc:  # noqa: BLE001 - une partie manquante n'empêche pas le reste
                put(name + ".error.txt", f"{type(exc).__name__}: {exc}\n", f"{what} (unavailable)")

        path = state.get("config_file_path")
        safe("config.toml", "configuration on disk, secrets masked",
             lambda: redact_config(open(path, encoding="utf-8").read()))
        safe("status.json", "state of the server, the probes and the databases",
             lambda: _json(st_status.snapshot(state)))
        safe("alerts.json", "open and recent alerts", lambda: _json(st_baseline.summary()))
        for uid in uids:
            safe(f"diagnosis/{uid}.json", f"diagnosis of {uid}",
                 lambda uid=uid: _json(st_diagnosis.diagnose(st_diagnosis.gather(state, uid, logdir=logdir))))
            safe(f"addresses/{uid}.json", f"addresses of {uid} and the one used by each peer",
                 lambda uid=uid: _json(st_mesh_group_ops.client_addresses(state, uid)))
            safe(f"reachability/{uid}.json", f"last reachability test of {uid}",
                 lambda uid=uid: _json(st_reach.store().latest(uid)))
        if logdir and os.path.isdir(logdir):
            known = st_log_search.nodes(logdir)
            for node in ["server"] + [u for u in uids if u in known]:
                files = st_log_search._files(logdir, node)
                if files:
                    safe(f"logs/{node}.log", f"last {LOG_LINES} lines of the log of {node}, secrets masked",
                         lambda f=files[-1]: redact_log(tail(f)))
        readme = (f"SYNTRAF diagnostic bundle\nServer version: {version}\nCreated: {now.isoformat(timespec='seconds')}\n"
                  f"Probes: {', '.join(uids) or '-'}\n\nSecrets (tokens, passwords, keys) are masked. Contents:\n"
                  + "".join(f"- {c}\n" for c in contents))
        z.writestr("README.txt", readme)
    return buf.getvalue()
