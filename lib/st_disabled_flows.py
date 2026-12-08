"""Flux désactivés : mesures coupées sens par sens entre deux sondes d'un mesh group (cloisonnement, exclusion...).

Rangées dans chaque [[MESH_GROUP]] de la configuration, une entrée par sens :

    [[MESH_GROUP.DISABLED_FLOWS]]
    SRC = "A"                       # sens SRC → DST
    DST = "B"
    TESTS = ["echo", "iperf3-udp"]  # echo (latence TWAMP), iperf3-udp (flux continu), iperf3-tcp (tests planifiés)
    REASON = "FULL_SEGMENTATION"
    COMMENT = "pare-feu FW-12"      # obligatoire avec OTHER
    BY = "admin"
    AT = "2026-12-03T14:05:00Z"

Un sens coupé n'est plus mesuré ni attendu (pas de « pas de données », pas d'alerte). Paire avec une sonde derrière un
NAT : celle-ci ouvre toute mesure (un seul iperf3 --bidir, l'echo part d'elle) ; couper l'UDP de son sens coupe donc
aussi le retour, et l'echo vers elle n'existe pas.

Bibliothèque standard et st_topology (importé par la génération de la configuration des sondes).
"""
import datetime as dt

from lib import st_nat
from lib import st_topology

TESTS = ("echo", "iperf3-udp", "iperf3-tcp")
REASONS = ("FULL_SEGMENTATION", "PARTIAL_SEGMENTATION", "TOPOLOGY_EXCLUSION", "MAINTENANCE", "OTHER")
REASON_LABELS = {"FULL_SEGMENTATION": "Full segmentation", "PARTIAL_SEGMENTATION": "Partial segmentation",
                 "TOPOLOGY_EXCLUSION": "Topology exclusion", "MAINTENANCE": "Maintenance", "OTHER": "Other"}
ACTIONS = ("disable", "enable")
CAPABILITY = "FLOW_SWITCHES"  # annoncée par une sonde qui sait couper l'iperf3 ou l'echo d'un connecteur
COMMENT_MAX = 300
KEY = "DISABLED_FLOWS"


# Sondes qui ont annoncé CAPABILITY à leur connexion (tenu par le serveur, lib/st_mesh.note_capabilities). Une sonde
# absente reçoit l'ancienne forme d'un sens dont la règle exigerait IPERF3 = false ou ECHO = false : le sens reste
# mesuré et attendu plutôt que coupé à moitié.
CAPABLE = set()


class RuleError(Exception):
    def __init__(self, message, fields=None):
        super().__init__(message)
        self.message = message
        self.fields = fields or {}


def _entries(group):
    entries = (group or {}).get(KEY)
    return entries if isinstance(entries, list) else []


def rule(group, src, dst):
    """L'entrée du sens src → dst dans ce groupe, ou None."""
    return next((e for e in _entries(group) if isinstance(e, dict) and e.get("SRC") == src and e.get("DST") == dst),
                None)


def cut(group, src, dst):
    """Mesures coupées du sens src → dst dans ce groupe."""
    e = rule(group, src, dst)
    tests = e.get("TESTS") if e else None
    return frozenset(t for t in tests if t in TESTS) if isinstance(tests, list) else frozenset()


def _entry_problem(e, seen):
    if not isinstance(e, dict):
        return "not a table"
    src, dst = e.get("SRC"), e.get("DST")
    if not (isinstance(src, str) and src and isinstance(dst, str) and dst) or src == dst:
        return "SRC and DST must be two different probes"
    if (src, dst) in seen:
        return f"second entry for {src} -> {dst}"
    tests = e.get("TESTS")
    if not isinstance(tests, list) or not tests or any(t not in TESTS for t in tests):
        return f"TESTS must be a non-empty list of {', '.join(TESTS)}"
    if e.get("REASON") not in REASONS:
        return f"REASON must be one of {', '.join(REASONS)}"
    if e["REASON"] == "OTHER" and not str(e.get("COMMENT") or "").strip():
        return "REASON OTHER needs a COMMENT"
    return None


def clean(group, log):
    """Configuration chargée (écrite à la main peut-être) : les entrées invalides sont écartées, avec un avertissement."""
    if KEY not in group:
        return
    raw = group[KEY]
    if not isinstance(raw, list):
        log.warning(f"MESH GROUP '{group.get('UID')}': {KEY} IS NOT A LIST: IGNORED")
        del group[KEY]
        return
    kept, seen = [], set()
    for e in raw:
        problem = _entry_problem(e, seen)
        if problem:
            log.warning(f"MESH GROUP '{group.get('UID')}': {KEY} ENTRY IGNORED ({problem}): {e!r}")
            continue
        seen.add((e["SRC"], e["DST"]))
        kept.append(e)
    if kept:
        group[KEY] = kept
    else:
        del group[KEY]


def _nat(cfg, uid):
    return any(c.get("UID") == uid and st_nat.outbound_only(c) for c in cfg.get("SERVER_CLIENT", []))


def _ordered(tests):
    return [t for t in TESTS if t in tests]


def _validate(cfg, values):
    """(action, a, b, groupes, {(src, dst): set de mesures}, raison, commentaire) ; RuleError si la demande est invalide."""
    fields = {}
    action = values.get("ACTION")
    if action not in ACTIONS:
        fields["ACTION"] = "disable or enable"
    probes = {c.get("UID"): c for c in cfg.get("SERVER_CLIENT", [])}
    a, b = values.get("A"), values.get("B")
    # des chaînes seulement : une liste ou un objet (JSON hostile) n'est pas hachable, et n'est de toute façon pas un UID
    if not isinstance(a, str) or a not in probes:
        fields["A"] = "Unknown probe"
    if not isinstance(b, str) or b not in probes:
        fields["B"] = "Unknown probe"
    elif a == b:
        fields["B"] = "Choose two different probes"

    groups = values.get("MESH_GROUPS")
    known = {g.get("UID") for g in cfg.get("MESH_GROUP", [])}
    if not isinstance(groups, list) or not groups:
        fields["MESH_GROUPS"] = "Choose at least one mesh group"
        groups = []
    elif not all(isinstance(g, str) for g in groups):
        fields["MESH_GROUPS"] = "Mesh groups must be names"
        groups = []
    else:
        groups = list(dict.fromkeys(groups))
        by_uid = {g.get("UID"): g for g in cfg.get("MESH_GROUP", [])}
        unknown = [g for g in groups if g not in known]
        pair_ok = "A" not in fields and "B" not in fields      # deux sondes déclarées, distinctes
        outside = [g for g in groups if g in known and pair_ok and not all(
            g in (probes.get(u, {}).get("MESH_GROUP_UID_LIST") or []) for u in (a, b))]
        # Un sens que le groupe ne mesure pas (topologie, exclusions) : une règle n'aurait aucun effet. Une sonde en
        # pause ne compte pas ici (temporaire), et réactiver reste permis (nettoyage d'une règle devenue sans objet).
        idle = [g for g in groups if g in known and g not in outside and pair_ok
                and not st_topology.selects(by_uid[g], probes[a], probes[b])] if action == "disable" else []
        if unknown:
            fields["MESH_GROUPS"] = f"Unknown mesh group: {', '.join(map(str, unknown))}"
        elif outside:
            fields["MESH_GROUPS"] = f"Both probes must be members of: {', '.join(outside)}"
        elif idle:
            fields["MESH_GROUPS"] = f"This pair is not measured in mesh group: {', '.join(idle)}"

    wanted = {}
    directions = values.get("DIRECTIONS")
    allowed = {f"{a}>{b}": (a, b), f"{b}>{a}": (b, a)} if a != b else {}
    if not isinstance(directions, dict) or not directions:
        fields["DIRECTIONS"] = "Choose a direction and the measurements"
    else:
        for key, tests in directions.items():
            if key not in allowed:
                fields["DIRECTIONS"] = f"Unknown direction: {key}"
                break
            if not isinstance(tests, list) or any(t not in TESTS for t in tests):
                fields["DIRECTIONS"] = f"Measurements must be among {', '.join(TESTS)}"
                break
            if tests:
                wanted[allowed[key]] = set(tests)
        else:
            if not wanted:
                fields["DIRECTIONS"] = "Choose a direction and the measurements"

    reason, comment = values.get("REASON"), str(values.get("COMMENT") or "").strip()
    if action == "disable":
        if reason not in REASONS:
            fields["REASON"] = "Choose a reason"
        elif reason == "OTHER" and not comment:
            fields["COMMENT"] = "Describe the reason"
    if len(comment) > COMMENT_MAX:
        fields["COMMENT"] = f"{COMMENT_MAX} characters at most"

    # Paire avec une seule sonde derrière un NAT : elle ouvre toute mesure
    if not fields and _nat(cfg, a) != _nat(cfg, b):
        nat, pub = (a, b) if _nat(cfg, a) else (b, a)
        if action == "disable" and "echo" in wanted.get((pub, nat), ()):
            fields["DIRECTIONS"] = f"No echo from {pub} to {nat}: the probe behind a NAT sends the echoes"
        elif "iperf3-udp" in wanted.get((nat, pub), ()):
            wanted.setdefault((pub, nat), set()).add("iperf3-udp")   # le retour de son iperf3 --bidir
        elif action == "enable" and "iperf3-udp" in wanted.get((pub, nat), ()):
            if any("iperf3-udp" in cut(g, nat, pub) for g in cfg.get("MESH_GROUP", []) if g.get("UID") in groups):
                fields["DIRECTIONS"] = (f"{pub} -> {nat} needs {nat} -> {pub}: the probe behind a NAT opens "
                                        f"the UDP measurement")
    if fields:
        raise RuleError("Invalid request", fields)
    return action, groups, wanted, reason, comment


def apply_change(cfg, values, actor, now=None):
    """Désactive (ajoute) ou réactive (retire) des mesures, sens par sens, dans chaque groupe nommé : différence, jamais
    remplacement. Modifie cfg en place et renvoie les groupes touchés ; RuleError (champs) sans rien écrire."""
    action, groups, wanted, reason, comment = _validate(cfg, values)
    at = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    a, b = values["A"], values["B"]
    order = [(a, b), (b, a)]
    for g in cfg.get("MESH_GROUP", []):
        if g.get("UID") not in groups:
            continue
        entries = _entries(g)
        for src, dst in (d for d in order if d in wanted):
            e = rule(g, src, dst)
            if action == "disable":
                if e is None:
                    e = {"SRC": src, "DST": dst}
                    entries.append(e)
                # cut() et non TESTS brut : une entrée écrite à la main (TESTS = 5, "echo") ne casse rien
                e.update(TESTS=_ordered(cut(g, src, dst) | wanted[(src, dst)]), REASON=reason,
                         COMMENT=comment, BY=str(actor or ""), AT=at)
            elif e is not None:
                e["TESTS"] = _ordered(cut(g, src, dst) - wanted[(src, dst)])
                if not e["TESTS"]:
                    entries.remove(e)
        if entries:
            g[KEY] = entries
        else:
            g.pop(KEY, None)
    return groups


def _valid_tests(e):
    tests = e.get("TESTS")
    return {t for t in tests if t in TESTS} if isinstance(tests, list) else set()


def rename(cfg, old, new):
    """Une sonde renommée garde ses règles (SRC / DST de chaque groupe). Seules ses règles changent : si l'une tombe sur
    une règle déjà là pour le même sens (règle d'une sonde supprimée, devenue fantôme), elles fusionnent (union des
    TESTS) en gardant la règle renommée (sa raison, son auteur) — clean() n'en écarterait sinon qu'une au rechargement.
    Une règle devenue SRC = DST tombe. Les entrées écrites à la main sans SRC / DST sont laissées telles quelles."""
    for g in cfg.get("MESH_GROUP", []):
        entries = _entries(g)
        moved = [e for e in entries if isinstance(e, dict) and isinstance(e.get("SRC"), str)
                 and isinstance(e.get("DST"), str) and old in (e["SRC"], e["DST"])]
        if not moved:
            continue
        moved_ids = {id(e) for e in moved}
        out = list(entries)
        for e in moved:
            if e.get("SRC") == old:
                e["SRC"] = new
            if e.get("DST") == old:
                e["DST"] = new
            if e["SRC"] == e["DST"]:
                out = [k for k in out if k is not e]
                continue
            twins = [k for k in out if isinstance(k, dict) and id(k) not in moved_ids
                     and k.get("SRC") == e["SRC"] and k.get("DST") == e["DST"]]
            for twin in twins:
                e["TESTS"] = _ordered(_valid_tests(e) | _valid_tests(twin))
                out = [k for k in out if k is not twin]
        if out:
            g[KEY] = out
        else:
            g.pop(KEY, None)


def purge(cfg, uid):
    """Une sonde supprimée emporte ses règles : celles dont elle est SRC ou DST, dans tous les groupes."""
    for g in cfg.get("MESH_GROUP", []):
        entries = _entries(g)
        if not entries:
            continue
        kept = [e for e in entries if not (isinstance(e, dict) and uid in (e.get("SRC"), e.get("DST")))]
        if kept:
            g[KEY] = kept
        else:
            g.pop(KEY, None)


def capability_matters(cfg, uid):
    """Vrai si FLOW_SWITCHES de cette sonde peut changer la génération : elle est SRC (dans une paire normale, ou en
    sonde NAT d'une paire) d'une règle qui coupe echo ou iperf3-udp, mais pas les deux à la fois (plan_pair)."""
    for g in cfg.get("MESH_GROUP", []):
        for e in _entries(g):
            if isinstance(e, dict) and e.get("SRC") == uid:
                c = cut(g, uid, e.get("DST"))
                if ("echo" in c) != ("iperf3-udp" in c):
                    return True
    return False


def _connector(iperf3=True, echo=True, bidir=False):
    return {"IPERF3": iperf3, "ECHO": echo, "BIDIR": bidir}


def plan_pair(group, a, b, capable=None):
    """Ce que la génération crée pour la paire a, b (déclarations SERVER_CLIENT) dans ce groupe :
    {"listeners": {(src, dst): bool}, "connectors": {(src, dst): None | {"IPERF3", "ECHO", "BIDIR"}}}, pour les deux
    sens ; listeners[(src, dst)] : écouteur de dst qui reçoit src → dst ; connectors[(src, dst)] : connecteur de src
    vers dst. Une règle qui exigerait IPERF3 = false ou ECHO = false d'une sonde hors `capable` laisse l'ancienne forme."""
    capable = CAPABLE if capable is None else capable
    ua, ub = a["UID"], b["UID"]
    nat_a, nat_b = st_nat.outbound_only(a), st_nat.outbound_only(b)
    pairs = ((ua, ub), (ub, ua))
    listeners = {d: False for d in pairs}
    connectors = {d: None for d in pairs}
    if nat_a and nat_b:
        return {"listeners": listeners, "connectors": connectors}

    if not nat_a and not nat_b:
        for src, dst in pairs:
            c = cut(group, src, dst)
            udp, echo, able = "iperf3-udp" in c, "echo" in c, src in capable
            if udp and echo:
                continue                                    # objets absents : toutes versions
            if udp and able:
                connectors[(src, dst)] = _connector(iperf3=False)
            else:
                listeners[(src, dst)] = True
                connectors[(src, dst)] = _connector(echo=not (echo and able))
        return {"listeners": listeners, "connectors": connectors}

    # Une seule sonde derrière un NAT : elle porte le seul connecteur (iperf3 --bidir) et envoie l'echo
    nat, pub = (ua, ub) if nat_a else (ub, ua)
    able = nat in capable
    udp_out = "iperf3-udp" in cut(group, nat, pub)          # coupe aussi le retour
    udp_back = "iperf3-udp" in cut(group, pub, nat)
    echo = "echo" in cut(group, nat, pub)
    if udp_out and echo:
        return {"listeners": listeners, "connectors": connectors}
    if udp_out and able:
        connectors[(nat, pub)] = _connector(iperf3=False)
        return {"listeners": listeners, "connectors": connectors}
    listeners[(nat, pub)] = True
    connectors[(nat, pub)] = _connector(echo=not (echo and able), bidir=not (udp_back and not udp_out))
    return {"listeners": listeners, "connectors": connectors}


def map_state(config, generated, flows):
    """{(groupe, src, dst): {"tests", "reason", "comment", "by", "at", "pending"}} pour les paires retenues (carte en
    direct). pending : mesures coupées par la règle qui tournent encore (sonde sans FLOW_SWITCHES) — UDP : sens encore
    attendu ; echo : connecteur src → dst encore interrogé ; iperf3-tcp, appliqué par le serveur, jamais en attente."""
    from lib import st_topology
    udp = {(f.get("MESH_GROUP"), f.get("CLIENT"), f.get("SERVER")) for f in flows or []}
    echo = {(e.get("MESH_GROUP"), e.get("UID_CLIENT"), e.get("UID_SERVER"))
            for node in (generated or {}).values() for e in ((node or {}).get("CONNECTORS") or {}).values()
            if e.get("ECHO") is not False}
    groups = {g.get("UID"): g for g in config.get("MESH_GROUP", [])}
    out = {}
    for g, a, b in st_topology.selected_pairs(config):
        for src, dst in ((a, b), (b, a)):
            e = rule(groups.get(g), src, dst)
            tests = _ordered(cut(groups.get(g), src, dst))
            if not e or not tests:
                continue
            running = {"iperf3-udp": (g, src, dst) in udp, "echo": (g, src, dst) in echo, "iperf3-tcp": False}
            out[(g, src, dst)] = {"tests": tests, "reason": e.get("REASON"), "comment": str(e.get("COMMENT") or ""),
                                  "by": str(e.get("BY") or ""), "at": str(e.get("AT") or ""),
                                  "pending": [t for t in tests if running[t]]}
    return out
