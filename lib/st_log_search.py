"""Recherche dans les journaux du serveur et des clients (LOGDIR/syntraf.log*, LOGDIR/clients/<UID>/syntraf.log*).

Chaque entrée : nœud, heure (ISO avec fuseau), niveau, module, type, message, et les lignes de suite (traceback).
Types : control (canal de contrôle), measurement (iperf3, pertes), database, config (configuration), webui, system.
"""
import datetime as dt
import os
import re
import shlex

from lib.st_log_store import CLIENTS_DIR, FILENAME

LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
TYPES = ("control", "measurement", "database", "config", "webui", "system")
LINE_RE = re.compile(r"^\s?(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[+-]\d{4})?) - (DEBUG|INFO|WARNING|ERROR|CRITICAL) - "
                     r"(\S+) \(([^)]*)\) - (.*)$")
MODULE_TYPES = (
    # en premier : st_mesh_group_ops commence comme st_mesh (canal de contrôle)
    (re.compile(r"^(st_conf_validation|st_mesh_group_ops|st_config_store|st_read_toml|st_capacity|st_topology)"),
     "config"),
    (re.compile(r"^(st_mesh|st_cc_|st_crypto|st_obj_cc)"), "control"),
    (re.compile(r"^(st_iperf|st_outage|st_obj_process|st_stats|st_system_stats)"), "measurement"),
    (re.compile(r"^(st_influx|st_victoria|st_db)"), "database"),
    (re.compile(r"^(pywsgi|st_home_bp|st_api|app|web_ui)"), "webui"),
)
MAX_LINES = 1_000_000  # lignes lues au plus par recherche (une recherche sans résultat ne lit pas tout l'historique)
SINCE_SLACK = dt.timedelta(minutes=5)
SINCE_STOP_AFTER = 1000  # entrées de suite plus anciennes que la période avant d'arrêter la lecture d'un nœud
REORDER_MARGIN = 1000  # entrées retenues lues en plus de limit par nœud, avant le tri sur l'heure
NODE_MIN_LINES = 50_000  # lignes lues au moins par nœud, quel que soit leur nombre
NL, CR, LINE_END = b"\n", "\r", "\n"
_ZONES = {}  # décalage en minutes -> fuseau
LOCAL_TZ = None  # fuseau des lignes sans décalage (ancien format) : celui du système qui les a écrites, par défaut


def parse_time(text):
    """Horodatage d'une ligne ; sans décalage (ancien format), c'est l'heure locale du serveur."""
    t = text.strip()
    if len(t) == 24 and t[19] in "+-":  # chemin rapide (chaque ligne lue passe ici) : « 2026-12-01 00:00:00+0000 »
        try:
            offset = (int(t[20:22]) * 60 + int(t[22:24])) * (1 if t[19] == "+" else -1)
            zone = _ZONES.get(offset)
            if zone is None:
                zone = _ZONES.setdefault(offset, dt.timezone(dt.timedelta(minutes=offset)))
            return dt.datetime(int(t[0:4]), int(t[5:7]), int(t[8:10]), int(t[11:13]), int(t[14:16]), int(t[17:19]),
                               tzinfo=zone)
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            t = dt.datetime.strptime(text.strip(), fmt)
            if t.tzinfo:
                return t
            return t.replace(tzinfo=LOCAL_TZ) if LOCAL_TZ else t.astimezone()
        except ValueError:
            continue
    return None


def log_type(module):
    for pattern, kind in MODULE_TYPES:
        if pattern.match(module):
            return kind
    return "system"


def nodes(logdir):
    """« server », puis chaque client qui a envoyé des journaux."""
    found = ["server"] if os.path.isfile(os.path.join(logdir, FILENAME)) else []
    clients = os.path.join(logdir, CLIENTS_DIR)
    if os.path.isdir(clients):
        found += sorted(d for d in os.listdir(clients) if os.path.isdir(os.path.join(clients, d)))
    return found


def _files(logdir, node):
    directory = logdir if node == "server" else os.path.join(logdir, CLIENTS_DIR, node)
    if not os.path.isdir(directory):
        return []
    names = [n for n in os.listdir(directory) if n == FILENAME or re.match(re.escape(FILENAME) + r"\.\d+$", n)]
    # du plus ancien au plus récent : syntraf.log.N ... syntraf.log.1, syntraf.log
    names.sort(key=lambda n: -int(n.rsplit(".", 1)[1]) if n != FILENAME else 0)
    return [os.path.join(directory, n) for n in names]


def _reverse_lines(path, budget, chunk=1 << 16):
    """Lignes du fichier, de la dernière à la première, sans le lire en entier (budget : lignes lues, partagé)."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos, rest = f.tell(), b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            lines = (f.read(step) + rest).split(NL)
            rest = lines.pop(0)
            for raw in reversed(lines):
                budget["lines"] += 1
                yield raw.decode("utf-8", "replace").rstrip(CR)
                if budget["lines"] >= budget["max"]:
                    budget["truncated"] = True
                    return
        if rest:
            budget["lines"] += 1
            yield rest.decode("utf-8", "replace").rstrip(CR)


def _entries_newest_first(path, budget):
    """(groupes de la ligne d'en-tête, lignes de suite) de chaque entrée d'un fichier, de la plus récente à la plus
    ancienne ; les lignes de suite (traceback) restent avec l'entrée qui les précède dans le fichier. L'entrée
    elle-même (heure comprise) n'est construite que si elle passe les filtres simples (_node_stream)."""
    pending = []
    for line in _reverse_lines(path, budget):
        m = LINE_RE.match(line)
        if m:
            yield m.groups(), "".join(x + LINE_END for x in reversed(pending)) if pending else ""
            pending = []
        elif line.strip():
            pending.append(line)


def _entry(node, groups, detail):
    when = parse_time(groups[0])
    return {"node": node, "time": when.isoformat() if when else groups[0], "_t": when, "level": groups[1],
            "module": groups[2], "where": groups[3], "type": log_type(groups[2]), "message": groups[4],
            "detail": detail}


def _matcher(query):
    """Mots (tous requis, sans casse), "expression exacte", -mot exclu."""
    try:
        terms = shlex.split(query or "")
    except ValueError:
        terms = (query or "").split()
    required = [t.lower() for t in terms if not t.startswith("-") or len(t) == 1]
    excluded = [t[1:].lower() for t in terms if t.startswith("-") and len(t) > 1]

    def match(entry):
        return match_text(entry["message"], entry["detail"], entry["module"])

    def match_text(message, detail, module):
        if not required and not excluded:
            return True
        text = f"{message}\n{detail}\n{module}".lower()
        return all(t in text for t in required) and not any(t in text for t in excluded)
    match.text = match_text
    return match


def _node_stream(logdir, node, prefilter, keep, since, budget):
    """Entrées retenues d'un nœud, de la plus récente à la plus ancienne dans l'ordre des fichiers. Les fichiers
    tournés sont chronologiques : un fichier modifié avant since - SINCE_SLACK (et tous les plus anciens) n'est pas
    ouvert, et la lecture s'arrête après SINCE_STOP_AFTER entrées de suite plus anciennes que since - SINCE_SLACK
    (B210 : une seule ne suffit pas, l'horloge a pu reculer)."""
    floor = since - SINCE_SLACK if since else None
    older = 0
    for path in reversed(_files(logdir, node)):
        if floor:
            try:
                if os.path.getmtime(path) < floor.timestamp():
                    return
            except OSError:
                continue
        for groups, detail in _entries_newest_first(path, budget):
            if floor:
                when = parse_time(groups[0])
                if when and when < floor:
                    older += 1
                    if older >= SINCE_STOP_AFTER:
                        return
                    continue
                older = 0
            if not prefilter(groups, detail):
                continue
            e = _entry(node, groups, detail)
            if keep(e):
                yield e
        if budget["truncated"]:
            return


def search(logdir, nodes=None, types=None, level="", query="", since=None, until=None, limit=1000, max_lines=None,
           stats=None):
    """Entrées correspondant à tous les filtres, les plus récentes d'abord (au plus `limit`).

    B201 : la recherche relisait tous les fichiers gardés de tous les nœuds avant de trier, dans la boucle du serveur
    web : avec la rétention, l'interface gelait (et le suivi relançait la lecture toutes les 5 s). Chaque fichier se
    lit maintenant à rebours, du plus récent au plus ancien ; chaque nœud s'arrête à limit entrées retenues, avant la
    période ou à sa part de max_lines (stats["truncated"]) ; le tout est trié sur l'heure."""
    known = globals()["nodes"](logdir)
    # seulement des nœuds connus, chacun une fois : un nom ne peut pas désigner un autre répertoire
    wanted_nodes = [n for n in dict.fromkeys(nodes) if n in known] if nodes else known
    min_level = LEVELS.index(level.upper()) if (level or "").upper() in LEVELS else 0
    match = _matcher(query)
    total = max_lines or MAX_LINES
    # B208 : un budget par nœud (un nœud sans résultat ne prive plus les autres), au moins min(total, NODE_MIN_LINES)
    per_node = max(total // max(len(wanted_nodes), 1), min(total, NODE_MIN_LINES))

    def prefilter(groups, detail):
        """Niveau, type et mots, sans construire l'entrée ni lire son heure (la plupart des lignes s'arrêtent ici)."""
        if LEVELS.index(groups[1]) < min_level:
            return False
        if types and log_type(groups[2]) not in types:
            return False
        return match.text(groups[4], detail, groups[2])

    def keep(e):
        if since and e["_t"] and e["_t"] < since:
            return False
        if until and e["_t"] and e["_t"] > until:
            return False
        return True
    epoch = dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    # Les limit entrées les plus récentes de chaque nœud (dans l'ordre de ses fichiers), puis un tri global sur l'heure
    # (B209 : l'ordre des fichiers n'est plus celui des heures quand une horloge a reculé)
    found, lines, truncated = [], 0, False
    for n in wanted_nodes:
        budget = {"lines": 0, "max": per_node, "truncated": False}
        for i, e in enumerate(_node_stream(logdir, n, prefilter, keep, since, budget)):
            found.append(e)
            if i + 1 >= limit + max(limit, REORDER_MARGIN):  # marge : entrées plus récentes écrites plus haut
                break
        lines += budget["lines"]
        truncated = truncated or budget["truncated"]
    found.sort(key=lambda e: e["_t"] or epoch, reverse=True)
    out = found[:limit]
    for e in out:
        t = e.pop("_t")
        if t:
            e["time"] = t.astimezone(dt.timezone.utc).isoformat()  # UTC : le navigateur affiche l'heure locale
    if stats is not None:
        stats.update(lines=lines, truncated=truncated)
    return out
