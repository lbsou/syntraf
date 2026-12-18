"""Cibles externes (Targets) : tests d'une sonde vers ce qui est hors du maillage.

Un TYPE (PING, TCP_CONNECT, DNS, HTTP, STUN, MNAT, IPERF3) est déclaré une fois dans TYPES : ses paramètres et leurs
défauts, ses plateformes, ce qu'il exige sur la sonde (MNAT installé, iperf3), son intervalle minimal, s'il est
exclusif (une passe lourde à la fois sur la sonde), ses métriques et ses seuils par défaut. Le formulaire, la
validation, la grille, l'API et le tableau Grafana sont tirés de ce registre.

Une INSTANCE ([[TARGET]] du TOML du serveur) : UID, TYPE, DESCRIPTION, ENABLED, EVERY, SYNCHRONIZED,
MESH_GROUP_UID_LIST et CLIENT_UID_LIST (union des deux), [TARGET.PARAMS], [TARGET.THRESHOLDS].

Le serveur envoie à chaque sonde la liste de ses instances (payload_for) ; la sonde les planifie sur l'horloge
SYNTRAF : synchronisée, toutes les sondes tirent au même créneau (multiple de EVERY) ; sinon chacune est décalée
d'un délai fixe tiré de son nom. IPERF3 : un serveur iperf3 ne sert qu'un test à la fois, les sondes d'une instance
sont donc réparties sur l'intervalle (iperf3_offsets) et la synchronisation est refusée.

Mesure : SYNTRAF_TARGET{TARGET, TYPE, SERVER (la sonde qui mesure)}, champs du type plus FAILED, SLOT, ALIGNED,
CLOCK_BOUND_MS, DURATION_MS et DETAIL (texte JSON, retiré par le serveur avant la base).

Bibliothèque standard uniquement (exécuté aussi par la sonde légère).
"""
import collections
import datetime as dt
import hashlib
import json
import logging
import math
import re
import urllib.parse

log = logging.getLogger("syntraf." + __name__)

Param = collections.namedtuple("Param", "name kind default low high choices required help")
TargetType = collections.namedtuple("TargetType", "name label description params platforms requires min_every_s "
                                                  "exclusive metrics main_metric thresholds host_param")

MAX_PER_PROBE = 50
UID_RE = re.compile(r"^[A-Za-z0-9_-]{1,50}$")
# Nom d'hôte ou IPv4 ; commence par une lettre ou un chiffre : jamais pris pour une option de ping ou d'iperf3
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
SIZE_RE = re.compile(r"^\d+(\.\d+)?[KMG]?$", re.I)
STATUS_RE = re.compile(r"^\s*(\d{3})\s*(?:-\s*(\d{3}))?\s*$")
TEAMS = {"RTT_MS": (">", 100), "LOSS_PCT": (">", 1), "JITTER_MS": (">", 30), "REORDER_PCT": (">", 0.05)}


def _p(name, kind, default=None, low=None, high=None, choices=None, required=False, help=""):
    return Param(name, kind, default, low, high, choices, required, help)


def _dscp():
    return _p("DSCP", "int", 0, 0, 63, help="DSCP marking of the test packets (46 = voice)")


_IPERF3_METRICS = tuple(f"{d}_{m}" for d in ("UP", "DOWN")
                        for m in ("BITRATE_MBPS", "RETRANSMITS", "RTT_MS", "LOSS_PCT", "JITTER_MS", "OUT_OF_ORDER"))

TYPES = {t.name: t for t in (
    TargetType("PING", "Ping", "ICMP echo: round trip, jitter and loss.", (
        _p("HOST", "host", required=True, help="Host name or IPv4 address"),
        _p("COUNT", "int", 10, 1, 100, help="Echoes per run"),
        _p("SPACING_MS", "int", 200, 200, 10000, help="Delay between echoes (Windows: always 1 s)"),
        _p("TIMEOUT_MS", "int", 1000, 100, 10000, help="Wait for each reply"),
        _p("SIZE", "int", 56, 8, 1472, help="Payload bytes"),
        _dscp()), None, None, 30, False,
        ("RTT_MS", "RTT_MIN_MS", "RTT_MAX_MS", "JITTER_MS", "LOSS_PCT"), "RTT_MS",
        {"LOSS_PCT": (">", 2), "RTT_MS": (">", 150)}, "HOST"),
    TargetType("TCP_CONNECT", "TCP connect", "Time to open a TCP connection to a port.", (
        _p("HOST", "host", required=True, help="Host name or IPv4 address"),
        _p("PORT", "int", None, 1, 65535, required=True, help="TCP port"),
        _p("COUNT", "int", 3, 1, 20, help="Connections per run"),
        _p("TIMEOUT_MS", "int", 3000, 100, 30000, help="Wait for each connection")), None, None, 30, False,
        ("CONNECT_MS", "FAILED_PCT"), "CONNECT_MS", {"FAILED_PCT": (">", 0), "CONNECT_MS": (">", 500)}, "HOST"),
    TargetType("DNS", "DNS resolution", "Time to resolve a name, with the system resolver or a given server.", (
        _p("NAME", "host", required=True, help="Name to resolve"),
        _p("RECORD", "choice", "A", choices=("A", "AAAA", "CNAME", "MX", "TXT", "NS"), help="Record type"),
        _p("SERVER", "host", "", help="DNS server (empty: the probe's resolver, A and AAAA only)"),
        _p("TIMEOUT_MS", "int", 2000, 100, 10000, help="Wait for the answer"),
        _p("EXPECT", "str", "", help="An answer must contain this text (optional)")), None, None, 30, False,
        ("RESOLVE_MS", "RCODE", "ANSWERS", "MATCH"), "RESOLVE_MS", {"RESOLVE_MS": (">", 200)}, "SERVER"),
    TargetType("HTTP", "HTTP(S)", "Web request: DNS, connection, TLS, time to first byte, certificate.", (
        _p("URL", "url", required=True, help="http:// or https:// address"),
        _p("METHOD", "choice", "GET", choices=("GET", "HEAD"), help="Request method"),
        _p("EXPECT_STATUS", "str", "200-399", help="Accepted status: 200 or a range such as 200-399"),
        _p("EXPECT_TEXT", "str", "", help="The body must contain this text (optional)"),
        _p("TIMEOUT_MS", "int", 10000, 500, 60000, help="Whole request"),
        _p("VERIFY_TLS", "bool", True, help="Check the certificate")), None, None, 60, False,
        ("DNS_MS", "CONNECT_MS", "TLS_MS", "TTFB_MS", "TOTAL_MS", "STATUS", "CERT_DAYS_LEFT"), "TTFB_MS",
        {"TTFB_MS": (">", 1000), "CERT_DAYS_LEFT": ("<", 14)}, "URL"),
    TargetType("STUN", "STUN (Teams relay)", "STUN binding requests in a voice-like train, as End2End-UDP3478.", (
        _p("HOST", "host", "worldaz.tr.teams.microsoft.com", help="STUN or TURN server"),
        _p("PORT", "int", 3478, 1, 65535, help="UDP port"),
        _p("COUNT", "int", 10, 1, 100, help="Requests per run"),
        _p("SPACING_MS", "int", 20, 10, 1000, help="Delay between requests (20 ms = a voice frame)"),
        _p("TIMEOUT_MS", "int", 1000, 100, 10000, help="Wait for each answer"),
        _p("SOURCE_PORT", "int", 0, 0, 65535, help="Local UDP port (0: any; Teams audio: 50000-50019)"),
        _dscp()), None, None, 30, False,
        ("RTT_MS", "RTT_MIN_MS", "RTT_MAX_MS", "JITTER_MS", "LOSS_PCT", "REORDER_PCT"), "RTT_MS", dict(TEAMS),
        "HOST"),
    TargetType("MNAT", "Microsoft Teams Network Assessment Tool",
               "Runs Microsoft's tool (installed apart) for a media quality check through a Teams relay.",
               (_p("DURATION_S", "int", None, 10, 600,
                   help="Media flow seconds, probes 0.45.479+ (empty: the tool's own, 300 s by Microsoft)"),),
               ("windows",), "MNAT", 900, True,  # relais : ceux de l'outil ; durée : copie privée sur la sonde
        ("LOSS_PCT", "RTT_MS", "JITTER_MS"), "LOSS_PCT",   # ce que mesure l'outil réel (essai du 2026-12-07)
        {k: v for k, v in TEAMS.items() if k != "REORDER_PCT"}, None),
    TargetType("IPERF3", "iperf3 server", "TCP or UDP test against an iperf3 server outside SYNTRAF.", (
        _p("HOST", "host", required=True, help="Host of the iperf3 server"),
        _p("PORT", "int", 5201, 1, 65535, help="Port of the iperf3 server"),
        _p("PROTOCOL", "choice", "TCP", choices=("TCP", "UDP"), help="Protocol"),
        _p("DIRECTION", "choice", "both", choices=("upload", "download", "both"),
           help="upload: the probe sends; download: it receives; both: one then the other"),
        _p("DURATION_S", "int", 10, 1, 60, help="Seconds per direction"),
        _p("BANDWIDTH", "str", "", help="Target bitrate, such as 10M (empty: 10M in UDP, unlimited in TCP)"),
        _p("PARALLEL", "int", 1, 1, 16, help="Parallel streams"),
        _dscp()), None, "IPERF3", 300, True, _IPERF3_METRICS, "UP_BITRATE_MBPS",
        {"UP_LOSS_PCT": (">", 1), "DOWN_LOSS_PCT": (">", 1), "UP_BITRATE_MBPS": ("<", None),
         "DOWN_BITRATE_MBPS": ("<", None)}, "HOST"),
)}

TEMPLATES = {
    "teams_stun": {"label": "Teams relay — STUN", "TYPE": "STUN", "EVERY": "1m", "SYNCHRONIZED": True,
                   "PARAMS": {"HOST": "worldaz.tr.teams.microsoft.com", "SOURCE_PORT": 50010, "DSCP": 46}},
    "teams_mnat": {"label": "Teams — MNAT", "TYPE": "MNAT", "EVERY": "30m", "PARAMS": {}},
    "teams_web": {"label": "Teams web — HTTPS", "TYPE": "HTTP", "EVERY": "5m",
                  "PARAMS": {"URL": "https://teams.microsoft.com"}},
    "public_dns": {"label": "Public DNS", "TYPE": "DNS", "EVERY": "1m",
                   "PARAMS": {"NAME": "microsoft.com", "SERVER": "1.1.1.1"}},
    "web_site": {"label": "Web site", "TYPE": "HTTP", "EVERY": "5m", "PARAMS": {}},
    "iperf3_server": {"label": "iperf3 server", "TYPE": "IPERF3", "EVERY": "1h",
                      "PARAMS": {"PROTOCOL": "TCP", "DIRECTION": "both", "DURATION_S": 10}},
}

_LOGGED = set()


# ------------------------------------------------------------------------------------------------ valeurs

def parse_every(text):
    """Durée en secondes : 30s, 5m, 1h, 1d ; sans unité, des minutes. None si illisible ou nulle."""
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text if text is not None else ""), re.I)
    if not m:
        return None
    seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 60}[m.group(2).lower()]
    return seconds if seconds > 0 else None


def _bool(value, default):
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _empty(value):
    return value is None or (isinstance(value, str) and not value.strip())


def _number(value):
    """Nombre fini, ou None."""
    if isinstance(value, bool):
        return None
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    return n if math.isfinite(n) else None


def _param_value(p, value):
    """(valeur convertie, erreur)."""
    if p.kind == "int":
        n = _number(value)
        if n is None or n != int(n):
            return None, "A whole number"
        n = int(n)
        if (p.low is not None and n < p.low) or (p.high is not None and n > p.high):
            return None, f"Between {p.low} and {p.high}"
        return n, None
    if p.kind == "bool":
        if isinstance(value, bool) or str(value).strip().lower() in ("true", "false", "1", "0", "yes", "no", "on",
                                                                     "off"):
            return _bool(value, p.default), None
        return None, "true or false"
    text = str(value).strip()
    if p.kind == "host":
        return (text, None) if HOST_RE.match(text) else (None, "A host name or an IPv4 address")
    if p.kind == "url":
        try:
            u = urllib.parse.urlsplit(text)
        except ValueError:
            u = None
        if u is None or u.scheme not in ("http", "https") or not u.hostname or not HOST_RE.match(u.hostname):
            return None, "An http:// or https:// address"
        return text, None
    if p.kind == "choice":
        for c in p.choices:
            if text.lower() == c.lower():
                return c, None
        return None, "One of " + ", ".join(p.choices)
    if len(text) > 200:
        return None, "At most 200 characters"
    return text, None


def _params(type_def, given):
    """(paramètres complets avec les défauts, erreurs {PARAMS.<nom>: texte})."""
    given = given if isinstance(given, dict) else {}
    out, errors = {}, {}
    for p in type_def.params:
        value = given.get(p.name)
        if _empty(value):
            if p.required:
                errors[f"PARAMS.{p.name}"] = "Required"
            elif p.default is not None:
                out[p.name] = p.default
            continue
        v, e = _param_value(p, value)
        if e:
            errors[f"PARAMS.{p.name}"] = e
        else:
            out[p.name] = v
    known = {p.name for p in type_def.params}
    for name in given:
        if name not in known:
            errors[f"PARAMS.{name}"] = "Unknown parameter"
    if type_def.name == "DNS" and out.get("RECORD", "A") not in ("A", "AAAA") and not out.get("SERVER"):
        errors.setdefault("PARAMS.SERVER", "Required for this record type")
    if type_def.name == "HTTP" and out.get("METHOD") == "HEAD" and out.get("EXPECT_TEXT"):
        errors["PARAMS.EXPECT_TEXT"] = "Not with HEAD: the answer has no body"
    if type_def.name == "HTTP" and out.get("EXPECT_STATUS") and not STATUS_RE.match(out["EXPECT_STATUS"]):
        errors["PARAMS.EXPECT_STATUS"] = "A status (200) or a range (200-399)"
    if type_def.name == "IPERF3" and out.get("BANDWIDTH") and not SIZE_RE.match(out["BANDWIDTH"]):
        errors["PARAMS.BANDWIDTH"] = "A bitrate such as 500K, 10M or 1G"
    return out, errors


def _list(value):
    if isinstance(value, str):
        value = [v for v in re.split(r"[,\s]+", value) if v]
    return [str(v).strip() for v in value if str(v).strip()] if isinstance(value, (list, tuple)) else []


def field_errors(values, mesh_groups, clients, with_uid=True, strict_refs=True):
    """Erreurs par champ d'une instance ({} si elle est valable). strict_refs=False (exécution, grille) : un groupe
    ou une sonde inconnus dans les attributions sont ignorés, l'instance reste valable pour les autres sondes ; à
    l'écriture par l'API, ils sont refusés."""
    values = values if isinstance(values, dict) else {}
    e = {}
    if with_uid and not UID_RE.match(str(values.get("UID", "")).strip()):
        e["UID"] = "1 to 50 letters, digits, - or _"
    type_def = TYPES.get(str(values.get("TYPE", "")).strip().upper())
    if type_def is None:
        e["TYPE"] = "One of " + ", ".join(TYPES)
        return e
    every = parse_every(values.get("EVERY"))
    if every is None:
        e["EVERY"] = "A duration: 30s, 5m, 1h, 1d"
    elif every < type_def.min_every_s:
        e["EVERY"] = f"At least {type_def.min_every_s} s for this type"
    if type_def.name == "IPERF3" and _bool(values.get("SYNCHRONIZED"), False):
        e["SYNCHRONIZED"] = "Not possible for iperf3: the server runs one test at a time"
    groups, probes = _list(values.get("MESH_GROUP_UID_LIST")), _list(values.get("CLIENT_UID_LIST"))
    if not groups and not probes:
        if strict_refs:  # à l'exécution, une cible dont la sonde ou le groupe a été supprimé reste valable (sans sonde)
            e["ASSIGN"] = "Assign at least one mesh group or probe"
    else:
        unknown = [g for g in groups if g not in mesh_groups] + [c for c in probes if c not in clients]
        if unknown and strict_refs:
            e["ASSIGN"] = "Unknown: " + ", ".join(unknown)
    e.update(_params(type_def, values.get("PARAMS"))[1])
    thresholds = values.get("THRESHOLDS")
    if thresholds is not None and not isinstance(thresholds, dict):
        e["THRESHOLDS"] = "A table of metric = value"
    for metric, value in (thresholds if isinstance(thresholds, dict) else {}).items():
        if metric not in type_def.thresholds and metric not in type_def.metrics:
            e[f"THRESHOLDS.{metric}"] = "Not a metric of this type"
        elif metric not in type_def.thresholds:
            e[f"THRESHOLDS.{metric}"] = "No alert on this metric"
        elif not _empty(value) and _number(value) is None:
            e[f"THRESHOLDS.{metric}"] = "A number, or empty for no alert"
    return e


def rename_client(cfg, old, new):
    """Une sonde renommée garde ses cibles."""
    for t in cfg.get("TARGET", []) or []:
        if isinstance(t, dict) and old in _list(t.get("CLIENT_UID_LIST")):
            renamed = [new if c == old else c for c in _list(t["CLIENT_UID_LIST"])]
            t["CLIENT_UID_LIST"] = list(dict.fromkeys(renamed))     # sans doublon si le nouveau nom y était


def forget_client(cfg, uid):
    """Une sonde supprimée sort des attributions (pas de référence fantôme)."""
    for t in cfg.get("TARGET", []) or []:
        if isinstance(t, dict) and uid in _list(t.get("CLIENT_UID_LIST")):
            t["CLIENT_UID_LIST"] = [c for c in _list(t["CLIENT_UID_LIST"]) if c != uid]


def forget_group(cfg, group):
    """Un mesh group supprimé sort des attributions (jamais de refus : la cible sans sonde est signalée dans la grille,
    décision de l'utilisateur)."""
    for t in cfg.get("TARGET", []) or []:
        if isinstance(t, dict) and group in _list(t.get("MESH_GROUP_UID_LIST")):
            t["MESH_GROUP_UID_LIST"] = [g for g in _list(t["MESH_GROUP_UID_LIST"]) if g != group]


def normalize(values):
    """Instance telle qu'écrite dans le TOML : paramètres convertis (sans ceux laissés vides) et seuils différents
    des défauts seulement. À appeler sur des valeurs déjà validées."""
    type_def = TYPES[str(values.get("TYPE", "")).strip().upper()]
    given = values.get("PARAMS") if isinstance(values.get("PARAMS"), dict) else {}
    params = {}
    for p in type_def.params:
        if not _empty(given.get(p.name)):
            params[p.name] = _param_value(p, given[p.name])[0]
    thresholds = {}
    for metric, value in (values.get("THRESHOLDS") or {}).items():
        default = type_def.thresholds[metric][1]
        if _empty(value):
            if default is not None:
                thresholds[metric] = ""          # alerte retirée sur cette métrique
        elif _number(value) != default:
            thresholds[metric] = _number(value)
    out = {"UID": str(values.get("UID", "")).strip(), "TYPE": type_def.name,
           "DESCRIPTION": str(values.get("DESCRIPTION") or "").strip(),
           "ENABLED": _bool(values.get("ENABLED"), True), "EVERY": str(values.get("EVERY")).strip(),
           "SYNCHRONIZED": _bool(values.get("SYNCHRONIZED"), False),
           "MESH_GROUP_UID_LIST": list(dict.fromkeys(_list(values.get("MESH_GROUP_UID_LIST")))),
           "CLIENT_UID_LIST": list(dict.fromkeys(_list(values.get("CLIENT_UID_LIST"))))}
    if params:                                   # table vide : ne se relirait pas à l'identique en TOML
        out["PARAMS"] = params
    if thresholds:
        out["THRESHOLDS"] = thresholds
    return out


# --------------------------------------------------------------------------------------- sondes concernées

def effective_probes(target, config):
    """Sondes d'une instance : membres de ses mesh groups ∪ sondes listées, parmi les sondes déclarées."""
    groups, listed = set(_list(target.get("MESH_GROUP_UID_LIST"))), set(_list(target.get("CLIENT_UID_LIST")))
    out = set()
    for c in config.get("SERVER_CLIENT", []) or []:
        if not isinstance(c, dict) or not c.get("UID"):
            continue
        if c["UID"] in listed or groups & set(_list(c.get("MESH_GROUP_UID_LIST"))):
            out.add(c["UID"])
    return sorted(out)


def skip_reason(type_name, probe_types, platform):
    """Raison pour laquelle la sonde n'exécute pas ce type, None si elle l'exécute."""
    type_def = TYPES.get(type_name)
    if probe_types is None:
        return "Probe too old"
    if type_def is not None and type_def.platforms and not any(
            str(platform or "").startswith(p) for p in type_def.platforms):
        return "Windows only" if type_def.platforms == ("windows",) else "Not for this platform"
    if type_def is not None and type_def.requires == "MNAT" and "MNAT" not in probe_types:
        return "MNAT not installed"
    if type_name not in probe_types:
        return "Not supported by this probe"
    return None


def pass_seconds(item):
    """Durée maximale d'une passe (sert à répartir les sondes d'un serveur iperf3)."""
    params = item.get("PARAMS") or {}
    if str(item.get("TYPE", "")).upper() == "IPERF3":
        duration = _number(params.get("DURATION_S")) or 10
        return duration * (2 if str(params.get("DIRECTION", "both")).lower() == "both" else 1) + 5
    return 0.0


def iperf3_offsets(target, config):
    """({sonde: décalage}, l'intervalle suffit-il) : la sonde n° i (ordre des noms) passe à i × EVERY / n."""
    probes = effective_probes(target, config)
    every = parse_every(target.get("EVERY")) or 0
    n = len(probes)
    offsets = {p: i * every / n for i, p in enumerate(probes)} if n else {}
    return offsets, n * pass_seconds(target) * 1.5 <= every


def fingerprint(item):
    return hashlib.sha1(json.dumps({k: v for k, v in item.items() if k != "FP"}, sort_keys=True,
                                   default=str).encode("utf-8")).hexdigest()


def _log_once(uid, errors):
    key = (str(uid), tuple(sorted(errors)))
    if key not in _LOGGED:
        _LOGGED.add(key)
        log.warning(f"TARGET {uid!r} IGNORED, INVALID: {errors}")


def assignments(config):
    """[(instance, type, sondes effectives, décalages iperf3)] des instances valables, en un passage sur les sondes
    (index des groupes) : à calculer une fois par tour, pas une fois par sonde (200 sondes × 50 cibles : 1,6 s)."""
    groups = {g.get("UID") for g in config.get("MESH_GROUP", []) or [] if isinstance(g, dict)}
    declared = [c for c in config.get("SERVER_CLIENT", []) or [] if isinstance(c, dict) and c.get("UID")]
    names = {c["UID"] for c in declared}
    members = {}
    for c in declared:
        for g in _list(c.get("MESH_GROUP_UID_LIST")):
            members.setdefault(g, set()).add(c["UID"])
    plan = []
    for t in config.get("TARGET", []) or []:
        if not isinstance(t, dict):
            continue
        errors = field_errors(t, groups, names, strict_refs=False)
        if errors:
            _log_once(t.get("UID"), errors)
            continue
        type_def = TYPES[str(t["TYPE"]).strip().upper()]
        probes = set(_list(t.get("CLIENT_UID_LIST"))) & names
        for g in _list(t.get("MESH_GROUP_UID_LIST")):
            probes |= members.get(g, set())
        offsets = {}
        if type_def.name == "IPERF3":   # même règle que iperf3_offsets : la sonde n° i passe à i × EVERY / n
            every, ordered = parse_every(t.get("EVERY")) or 0, sorted(probes)
            offsets = {p: i * every / len(ordered) for i, p in enumerate(ordered)}
        plan.append((t, type_def, probes, offsets))
    return plan


def payload_for(probe, config, probe_types, platform, plan=None):
    """Instances que cette sonde doit exécuter, telles qu'envoyées par l'action TARGETS. plan : assignments(config)
    déjà calculé pour ce tour."""
    items = []
    for t, type_def, probes, offsets in (plan if plan is not None else assignments(config)):
        if not _bool(t.get("ENABLED"), True) or probe not in probes:
            continue
        if skip_reason(type_def.name, probe_types, platform):
            continue
        item = {"UID": str(t["UID"]).strip(), "TYPE": type_def.name, "EVERY_S": parse_every(t["EVERY"]),
                "SYNCHRONIZED": _bool(t.get("SYNCHRONIZED"), False), "PARAMS": _params(type_def, t.get("PARAMS"))[0]}
        if type_def.name == "IPERF3":
            item["OFFSET_S"] = offsets.get(probe, 0.0)
        items.append(item)
    items.sort(key=lambda i: i["UID"])
    if len(items) > MAX_PER_PROBE:
        _log_once(f"{probe}:*", {"MAX_PER_PROBE": f"{len(items)} targets, the first {MAX_PER_PROBE} kept"})
        items = items[:MAX_PER_PROBE]
    for item in items:
        item["FP"] = fingerprint(item)
    return items


# ------------------------------------------------------------------------------------------------ créneaux

def offset_for(probe, uid, every_s, synchronized):
    """Décalage de la sonde dans l'intervalle : 0 si synchronisé, sinon fixe et propre à (sonde, instance)."""
    if synchronized:
        return 0.0
    h = int(hashlib.sha256(f"{probe}|{uid}".encode("utf-8")).hexdigest()[:12], 16)
    return h % (int(every_s) * 1000) / 1000


def next_slot(now, every_s, offset_s):
    """Premier créneau strictement après now : offset + k × every."""
    return math.floor((now - offset_s) / every_s) * every_s + offset_s + every_s


# ------------------------------------------------------------------------------------------------ mesures

def point(probe, item, fields, detail, start, slot, aligned, bound_ms, duration_ms):
    f = dict(fields)
    f["FAILED"] = int(f.get("FAILED", 0) or 0)
    f.update(SLOT=float(slot), ALIGNED=1 if aligned else 0, DURATION_MS=round(float(duration_ms), 1),
             DETAIL=json.dumps(detail or {}, separators=(",", ":"), default=str))
    if bound_ms is not None:
        f["CLOCK_BOUND_MS"] = float(bound_ms)
    return {"measurement": "SYNTRAF_TARGET",
            "tags": {"TARGET": item.get("UID"), "TYPE": item.get("TYPE"), "SERVER": probe},
            "time": dt.datetime.fromtimestamp(start, dt.timezone.utc), "fields": f}


def unit(metric):
    for suffix, u in (("_MS", "ms"), ("_PCT", "%"), ("_MBPS", "Mb/s"), ("_DAYS_LEFT", "days")):
        if metric.endswith(suffix):
            return u
    return ""


def judge(type_name, thresholds, fields):
    """{métrique: (hors seuil, explication)} ; FAILED toujours jugé, les métriques absentes ne le sont pas."""
    type_def = TYPES.get(type_name)
    failed = bool(_number(fields.get("FAILED")) or 0)
    out = {"FAILED": (failed, "The test failed" if failed else "The test succeeded")}
    if type_def is None:
        return out
    configured = thresholds if isinstance(thresholds, dict) else {}
    for metric, (op, default) in type_def.thresholds.items():
        limit = configured.get(metric, default)
        if _empty(limit):
            continue
        limit, value = _number(limit), _number(fields.get(metric))
        if limit is None or value is None:
            continue
        bad = value > limit if op == ">" else value < limit
        out[metric] = (bad, f"{metric} {value:g} {op if bad else ('≤' if op == '>' else '≥')} {limit:g}")
    return out
