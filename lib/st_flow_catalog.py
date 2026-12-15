"""Flux attendus et événements de configuration, écrits dans les bases à côté des mesures.

SYNTRAF_FLOW_EXPECTED{MESH_GROUP, CLIENT (émetteur), SERVER (récepteur), UID, TOPOLOGY, CLIENT_ROLE, SERVER_ROLE} = 1
    publié par le serveur toutes les 30 s et après chaque changement : les tableaux de bord savent quels flux
    doivent être mesurés (un flux retiré par un changement de topologie n'est pas une panne, un flux attendu
    sans mesure en est une) et quel rôle (hub, spoke, member) a chaque extrémité.
SYNTRAF_FLOW_NAT_PAIR{MESH_GROUP, CLIENT, SERVER} = 1
    publié avec eux : les paires de sondes toutes deux derrière un NAT, jamais mesurées (aucune ne joint l'autre).
SYNTRAF_CONFIG_CHANGE{ACTION, ACTOR, SUMMARY} = 1
    un point par entrée du journal d'audit : repères des changements sur les courbes.

Module sans dépendance externe.
"""
import datetime as dt
import logging
import threading

from lib import st_nat
from lib import st_topology

log = logging.getLogger("syntraf." + __name__)
PUBLISH_PERIOD_S = 30


def _uid(sender, receiver, dscp):
    return f"{sender}__TO__{receiver}__ON__DSCP{dscp}"  # comme st_outage.flow_uid


def _role(group, uid):
    if group is None or st_topology.topology(group) == "MESH":
        return "member"
    return "hub" if uid in st_topology.hubs(group) else "spoke"


def _echo_pairs(generated):
    """{(mesh group, frozenset(paire)): connecteur qui garde l'echo, ou None si la paire a des connecteurs mais aucun
    avec echo (désactivé, lib/st_disabled_flows.py)}."""
    out = {}
    for node in (generated or {}).values():
        for e in ((node or {}).get("CONNECTORS") or {}).values():
            key = (e.get("MESH_GROUP"), frozenset((e.get("UID_CLIENT"), e.get("UID_SERVER"))))
            if e.get("ECHO") is not False:
                out[key] = e
            else:
                out.setdefault(key, None)
    return out


def _flow(groups, group_uid, sender, receiver, dscp):
    group = groups.get(group_uid)
    return {"MESH_GROUP": group_uid, "CLIENT": sender, "SERVER": receiver, "UID": _uid(sender, receiver, dscp),
            "TOPOLOGY": st_topology.topology(group or {}), "CLIENT_ROLE": _role(group, sender),
            "SERVER_ROLE": _role(group, receiver)}


def echo_only_flows(config, generated, flows):
    """Sens d'un connecteur d'echo seul (UDP désactivé, IPERF3 = false) : publiés avec UDP = "0", pour que la matrice
    RTT les attende et que les vues UDP les ignorent ; le retour aussi si l'émetteur est derrière un NAT (son
    connecteur porte les deux sens)."""
    groups = {g.get("UID"): g for g in config.get("MESH_GROUP", [])}
    nat = {c.get("UID") for c in config.get("SERVER_CLIENT", []) if st_nat.outbound_only(c)}
    known = {(f["MESH_GROUP"], f["CLIENT"], f["SERVER"]) for f in flows}
    out = {}
    for node in (generated or {}).values():
        for e in ((node or {}).get("CONNECTORS") or {}).values():
            if e.get("IPERF3") is not False or e.get("ECHO") is False:
                continue
            s, d, g = e.get("UID_CLIENT"), e.get("UID_SERVER"), e.get("MESH_GROUP")
            for src, dst in ((s, d), (d, s)) if s in nat else ((s, d),):
                if (g, src, dst) not in known:
                    out[(str(g), src, dst)] = dict(_flow(groups, g, src, dst, e.get("DSCP")), UDP="0")
    return [out[k] for k in sorted(out)]


def expected_flows(config, generated):
    """Flux que les clients doivent mesurer : un par listener (et le retour d'un connecteur bidirectionnel). ECHO = "0"
    sur les flux d'une paire qui n'a plus d'echo dans ce groupe (désactivé)."""
    groups = {g.get("UID"): g for g in config.get("MESH_GROUP", [])}
    flows = {}
    for node in (generated or {}).values():
        node = node or {}
        edges = [(e["UID_CLIENT"], e["UID_SERVER"], e) for e in (node.get("LISTENERS") or {}).values()]
        edges += [(e["UID_SERVER"], e["UID_CLIENT"], e) for e in (node.get("CONNECTORS") or {}).values()
                  if e.get("BIDIR")]
        for sender, receiver, e in edges:
            f = _flow(groups, e.get("MESH_GROUP"), sender, receiver, e.get("DSCP"))
            flows[(e.get("MESH_GROUP"), f["UID"])] = f
    echo = _echo_pairs(generated)
    for f in flows.values():
        key = (f["MESH_GROUP"], frozenset((f["CLIENT"], f["SERVER"])))
        if key in echo and echo[key] is None:
            f["ECHO"] = "0"
    return [flows[k] for k in sorted(flows)]


def expected_points(flows, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    return [{"measurement": "SYNTRAF_FLOW", "tags": dict(f), "time": now, "fields": {"EXPECTED": 1}} for f in flows]


def nat_pairs(config):
    """Paires de sondes d'un même mesh group toutes deux derrière un NAT : aucune ne peut joindre l'autre, le serveur
    ne leur fait rien mesurer. Publiées pour que les tableaux de bord disent pourquoi leur case est vide (seulement
    celles que le groupe mesurerait sans le NAT : ni sonde en pause, ni paire hors topologie ou exclue)."""
    out = []
    for g in config.get("MESH_GROUP", []):
        if g.get("DISABLED"):
            continue
        nat = sorted((c for c in config.get("SERVER_CLIENT", [])
                      if st_nat.outbound_only(c) and c.get("PAUSED") is not True
                      and g.get("UID") in (c.get("MESH_GROUP_UID_LIST") or [])), key=lambda c: c["UID"])
        # seulement les paires que le groupe mesurerait sans le NAT (topologie, INCLUDE_ONLY, EXCLUDED, pause) : pas de
        # case « NAT » là où aucun flux n'est attendu
        out += [{"MESH_GROUP": g.get("UID"), "CLIENT": a["UID"], "SERVER": b["UID"]}
                for a in nat for b in nat if a is not b and st_topology.selects(g, a, b)]
    return out


def nat_pair_points(pairs, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    return [{"measurement": "SYNTRAF_FLOW", "tags": dict(p), "time": now, "fields": {"NAT_PAIR": 1}} for p in pairs]


def bandwidth_bps(text):
    """« 100K », « 2M », « 1G » ou un nombre de bit/s ; 0 si illisible."""
    t = str(text or "").strip().upper()
    factor = {"K": 1e3, "M": 1e6, "G": 1e9}.get(t[-1:], 1)
    try:
        return float(t[:-1] if factor != 1 else t) * factor if t else 0
    except ValueError:
        return 0


def _human_bps(bps):
    for unit, size in (("Gbps", 1e9), ("Mbps", 1e6), ("Kbps", 1e3)):
        if bps >= size:
            return f"{bps / size:g} {unit}"
    return f"{bps:g} bps"


def _number(text):
    try:
        value = float(str(text).strip())
        return int(value) if value.is_integer() else value
    except ValueError:
        return None


def group_points(config, flows, now=None):
    """Un point par mesh group actif : ses paramètres en vigueur (profil appliqué), pour les tableaux de bord.
    Étiquettes lisibles (bandeau) et champs numériques (ligne « débit prévu » sur les graphiques)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    points = []
    for g in config.get("MESH_GROUP", []):
        if g.get("DISABLED"):
            continue
        uid = g.get("UID")
        mine = [f for f in flows if f["MESH_GROUP"] == uid]
        members = {n for f in mine for n in (f["CLIENT"], f["SERVER"])}
        bps = bandwidth_bps(g.get("BANDWIDTH"))
        size = _number(g.get("PACKET_SIZE", "")) or 0
        pps = bps / (size * 8) if bps and size else 0
        tags = {"MESH_GROUP": uid, "TOPOLOGY": st_topology.topology(g), "HUBS": ", ".join(st_topology.hubs(g)) or "-",
                "PROFILE": g.get("IPERF3_PROFILE") or "-", "BANDWIDTH": _human_bps(bps) if bps else "-",
                "DSCP": str(g.get("DSCP", "-")), "PACKET_SIZE": f"{size} B" if size else "-",
                "INTERVAL": f"{g.get('INTERVAL')} s" if g.get("INTERVAL") not in (None, "") else "-",
                "PPS": f"{pps:.0f}" if pps else "-", "MEMBERS": str(len(members)), "FLOWS": str(len(mine))}
        fields = {"INFO": 1, "BANDWIDTH_KBPS": bps / 1000, "PPS": pps, "PACKET_SIZE": size,
                  "DSCP": _number(g.get("DSCP", "")) or 0, "INTERVAL": _number(g.get("INTERVAL", "")) or 0,
                  "FLOWS": len(mine), "MEMBERS": len(members)}
        points.append({"measurement": "SYNTRAF_GROUP", "tags": tags, "time": now, "fields": fields})
    return points


def event_point(entry):
    summary = " ".join(str(entry.get("summary", "")).split())[:200]
    try:
        when = dt.datetime.fromisoformat(entry["time"])
    except (KeyError, ValueError):
        when = dt.datetime.now(dt.timezone.utc)
    return {"measurement": "SYNTRAF_CONFIG", "time": when, "fields": {"CHANGE": 1},
            "tags": {"ACTION": entry.get("action", ""), "ACTOR": entry.get("actor", ""), "SUMMARY": summary}}


def _write(points, conn_db, what):
    written = False
    if not conn_db:
        log.warning(f"{what}: NO DATABASE CONNECTION TO WRITE {len(points)} POINT(S) TO")
    for conn in list(conn_db or []):
        try:
            answer = conn.save_metrics_to_database_with_buffer(points, "server", what)
            if answer == "OK":
                written = True
            else:
                log.warning(f"{what}: {getattr(conn, 'DB_UID', '?')} ANSWERED {answer}")
        except Exception as exc:  # noqa: BLE001 - une base indisponible n'empêche pas les autres
            log.warning(f"{what}: {getattr(conn, 'DB_UID', '?')}: {type(exc).__name__}:{exc}")
    return written


def publish_expected(config, generated, conn_db):
    """Écrit les flux attendus dans chaque base ; renvoie leur nombre."""
    now = dt.datetime.now(dt.timezone.utc)
    flows = expected_flows(config, generated)
    points = expected_points(flows + echo_only_flows(config, generated, flows), now)
    groups = group_points(config, flows, now)  # même horodatage : les tableaux de bord prennent la dernière publication
    nat = nat_pair_points(nat_pairs(config), now)
    if points or groups or nat:
        _write(points + groups + nat, conn_db, "EXPECTED_FLOWS")
    return len(points)


def publish_event(entry, conn_db):
    _write([event_point(entry)], conn_db, "CONFIG_CHANGE")


class EventPublisher:
    """Écriture des repères de changement dans les bases, dans un fil à part : l'enregistrement d'une configuration
    (appel synchrone des abonnés du journal d'audit) ne dépend pas de la base. Avant, une base muette (VictoriaMetrics
    suspendu) retenait la réponse de l'API pendant tout le délai de l'écriture (10 s). Un seul fil écrit, dans l'ordre
    des événements ; la file est bornée (les plus anciens sont abandonnés si la base reste muette)."""

    MAX_PENDING = 200

    def __init__(self):
        self.lock, self.pending, self.running = threading.Lock(), [], False
        self.idle = threading.Event()
        self.idle.set()

    def submit(self, entry, conn_db):
        with self.lock:
            self.pending.append((entry, conn_db))
            del self.pending[:-self.MAX_PENDING]
            self.idle.clear()
            if self.running:
                return
            self.running = True
        threading.Thread(target=self._run, name="CONFIG_CHANGE", daemon=True).start()

    def _run(self):
        while True:
            with self.lock:
                if not self.pending:
                    self.running = False
                    self.idle.set()
                    return
                entry, conn_db = self.pending.pop(0)
            try:
                publish_event(entry, conn_db)
            except Exception as exc:  # noqa: BLE001 - jamais bloquant
                log.error(f"CONFIG CHANGE NOT PUBLISHED: {type(exc).__name__}:{exc}")

    def wait_idle(self, timeout=None):
        return self.idle.wait(timeout)


EVENTS = EventPublisher()


# Entrées du journal d'audit qui ne changent rien au réseau mesuré : pas de repère « changement de configuration »
# sur les tableaux de bord (un acquittement en plein incident y passerait pour la cause)
NOT_CHANGES = frozenset({"ALERT_ACK", "ALERT_UNACK"})


def audit_listener(conn_db):
    """Abonné du journal d'audit (lib/st_config_store.set_listener) : écrit chaque entrée dans les bases."""
    return lambda entry: None if entry.get("action") in NOT_CHANGES else EVENTS.submit(entry, conn_db)


class Publisher:
    """Publication périodique des flux attendus (au plus une fois par période, sauf si forcée), dans un fil à part :
    une base lente ou arrêtée (délai de 10 s par écriture) ne retient ni le chien de garde ni la requête de l'interface.
    Une publication demandée pendant qu'une autre s'écrit est refaite aussitôt après avec la configuration la plus
    récente (jamais empilée)."""

    def __init__(self, period_s=PUBLISH_PERIOD_S):
        self.period_s, self.last, self.lock = period_s, None, threading.Lock()
        self.running, self.again = False, None

    def maybe(self, config, generated, conn_db, now=None, force=False):
        now = now if now is not None else dt.datetime.now().timestamp()
        with self.lock:
            if not force and self.last is not None and now - self.last < self.period_s:
                return False
            self.last = now
            if self.running:
                self.again = (config, generated, conn_db)
                return True
            self.running = True
        threading.Thread(target=self._run, args=(config, generated, conn_db), name="EXPECTED_FLOWS",
                         daemon=True).start()
        return True

    def _run(self, config, generated, conn_db):
        while True:
            try:
                publish_expected(config, generated, conn_db)
            except Exception as exc:  # noqa: BLE001 - jamais bloquant
                log.error(f"EXPECTED FLOWS NOT PUBLISHED: {type(exc).__name__}:{exc}")
            with self.lock:
                if self.again is None:
                    self.running = False
                    return
                (config, generated, conn_db), self.again = self.again, None


PUBLISHER = Publisher()
