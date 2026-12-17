"""Diagnostic d'une sonde : « pourquoi ne reçoit-elle rien ? », en une page.

Les contrôles que SYNTRAF sait déjà faire, enchaînés dans l'ordre où une cause en masque une autre (ORDER) : déclarée,
en pause, en maintenance, session, version, horloge, groupes, flux attendus vers elle, écouteurs iperf3, ports
occupés (journal de la sonde), adresse utilisée par chaque pair, accessibilité (dernier test), données reçues, lien
(interface, Wi-Fi), pertes dans la pile locale du poste (lib/st_local_loss.py). Chaque contrôle : ok, info, warn, fail ou skip (sans objet, par exemple sonde déconnectée).
Conclusion : le premier contrôle en échec (sinon le premier en alerte), sa cause et l'action qui la lève.

W34650 (production, 2026-12-06) : une heure de lecture d'API pour trouver qu'elle répondait par sa deuxième interface ;
ce diagnostic l'aurait dit (accessibilité : réponses perdues, action : adresse préférée).

gather() rassemble les faits du serveur en service ; diagnose() les juge (fonction pure, testée seule). Les phrases
sortent entières, valeurs comprises, chacune sur une ligne : l'interface les traduit d'un bloc.
"""
import time

from lib import st_nat

# Un iperf3 dont le port est tenu meurt en quelques ms et est relancé aussitôt : il doit durer au moins ceci
LISTENER_STABLE_S = 30
# Un écouteur one-off sort quand son pair est éteint (délai d'inactivité) et la surveillance de la sonde le relance au
# passage suivant (10 s) : une sortie de moins que ceci, d'un écouteur qui avait tourné, n'est pas une panne
LISTENER_RESTART_GRACE_S = 30
ORDER = ("declared", "paused", "maintenance", "session", "version", "clock", "groups", "flows", "listeners", "ports",
         "addresses", "reach", "data", "link", "local")
TITLES = {"declared": "Declared", "paused": "Pause", "maintenance": "Maintenance", "session": "Control channel",
          "version": "Version", "clock": "Clock", "groups": "Mesh groups", "flows": "Flows towards the probe",
          "listeners": "iperf3 listeners", "ports": "Ports", "addresses": "Address used by each peer",
          "reach": "Reachability", "data": "Measurements received", "link": "Network interface",
          "local": "Local drops"}
from lib.st_link import WEAK_SIGNAL_DBM  # noqa: E402 - un seul seuil (diagnostic, icône Wi-Fi)
NEEDS_SESSION = ("version", "clock", "listeners", "data", "link", "local")


def _ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} d"


def diagnose(f):
    """Rapport : {uid, status (ok, warn, fail), failed (contrôle de la conclusion), cause, action, checks}."""
    uid, now = f["uid"], f.get("now") or time.time()
    checks = {}

    def put(cid, status, detail, action=None):
        checks[cid] = {"id": cid, "title": TITLES[cid], "status": status, "detail": detail, "action": action}

    connected = f.get("status") == "CONNECTED"
    # déclarée
    if f.get("declared"):
        put("declared", "ok", f"Probe {uid} is declared on this server")
    else:
        put("declared", "fail", f"Probe {uid} is not declared on this server", "Approve it on the Clients page (pending requests) or declare it")
    # pause
    if f.get("paused"):
        put("paused", "fail", f"Probe {uid} is paused: it measures nothing and nothing is expected from it", "Resume it on the Clients page")
    else:
        put("paused", "ok", "Not paused")
    # maintenance
    m = f.get("maintenance")
    if m:
        put("maintenance", "warn", f"In maintenance (window {m.get('uid')}): its alerts are silent and its flows may be stopped on purpose", "Wait for the end of the window, or end it on the Maintenance page")
    else:
        put("maintenance", "ok", "No maintenance window")
    # session
    if connected:
        put("session", "ok", f"Connected for {_ago(now - (f.get('status_since') or now))}")
    else:
        why = f.get("status_explanation") or "no reason recorded"
        since = f.get("status_since")
        when = f" for {_ago(now - since)}" if since else ""
        put("session", "fail", f"Not connected ({f.get('status') or 'NEVER_SEEN'}){when}: {why}", "Check that the SYNTRAF service runs on the host and reaches the server on its control port")
    # version
    v, sv = f.get("version"), f.get("server_version")
    if not v:
        put("version", "info", "Version unknown")
    elif sv and v != sv:
        put("version", "info", f"Probe version {v}, server version {sv}", "Update the probe on the Updates page")
    else:
        put("version", "ok", f"Version {v}")
    # horloge
    off, limit = f.get("clock_offset_ms"), f.get("clock_limit_ms") or 1000
    if off is None:
        put("clock", "info", "Clock offset not measured yet")
    elif abs(off) > limit:
        gap, lim = f"{abs(off) / 1000:.1f}", f"{limit / 1000:.1f}"
        if off > 0:
            text = f"Clock {gap} s behind the server (limit {lim} s): its measurements are misdated, and beyond a few seconds iperf3 refuses the connections"
        else:
            text = f"Clock {gap} s ahead of the server (limit {lim} s): its measurements are misdated, and beyond a few seconds iperf3 refuses the connections"
        put("clock", "fail", text, "Start time synchronization (NTP) on the host")
    else:
        put("clock", "ok", f"Clock within {abs(off):.0f} ms of the server")
    # groupes
    groups = f.get("groups") or []
    active = [g["uid"] for g in groups if not g.get("disabled")]
    if not groups:
        put("groups", "fail", "Member of no mesh group", "Add it to a mesh group")
    elif not active:
        put("groups", "fail", f"All its mesh groups are disabled: {', '.join(g['uid'] for g in groups)}", "Enable one of its mesh groups")
    else:
        put("groups", "ok", f"Member of {', '.join(active)}")
    # flux attendus vers elle
    inbound, cut = f.get("inbound") or [], f.get("disabled_inbound") or []
    cut_text = "; cut on purpose: " + ", ".join(f"{c['sender']} ({c.get('reason') or '?'})" for c in cut) if cut else ""
    if not inbound:
        put("flows", "fail", f"No flow towards {uid} is expected{cut_text}", "Add peers to its mesh groups, or enable the cut flows")
    else:
        senders = sorted({x["sender"] for x in inbound})
        put("flows", "info" if cut else "ok", f"{len(inbound)} flows expected from {', '.join(senders)}{cut_text}")
    # écouteurs
    expected, running = f.get("listeners_expected") or 0, f.get("listeners_running")
    if expected == 0:
        put("listeners", "ok", "No iperf3 listener expected (outbound only, or its peers are reached the other way)")
    elif running is None:
        put("listeners", "info", f"{expected} iperf3 listeners expected; running ones not reported yet")
    elif running < expected:
        put("listeners", "fail", f"{running} of {expected} iperf3 listeners running", "Look at the port conflicts below and at the probe's log; restart the probe")
    else:
        put("listeners", "ok", f"{running} of {expected} iperf3 listeners running")
    # ports occupés
    problems = f.get("port_problems") or []
    if problems and _listeners_run_since_conflict(f, expected, running):
        # Conflits d'avant (journal des 24 h) : tous les écouteurs attendus tournent VRAIMENT depuis, conflit résolu
        put("ports", "info", f"Port conflicts in the probe's log of the last 24 h, all {running} listeners run since: "
                             + " | ".join(problems[:3]))
    elif problems:
        put("ports", "fail", " | ".join(problems[:3]), "Stop the program that holds the port, or change the listener port range of the server")
    else:
        put("ports", "ok", "No port conflict in the probe's log of the last 24 h")
    # adresses
    own = set(f.get("own_addresses") or [])
    odd = []
    for p in f.get("peer_addresses") or []:
        if p.get("reason") == "unknown" or not p.get("address"):
            odd.append(f"{p['peer']}: address unknown (dynamic probe not connected)")
        elif own and p["address"] not in own and not f.get("behind_nat"):
            odd.append(f"{p['peer']} reaches it at {p['address']}, an address it does not have (NAT or old address?)")
    if odd:
        put("addresses", "warn", "; ".join(odd), "Check its addresses on the Clients page (Addresses), or declare it behind a NAT")
    else:
        used = sorted({p["address"] for p in f.get("peer_addresses") or [] if p.get("address")})
        put("addresses", "ok", f"Its peers reach it at {', '.join(used) or '–'}")
    # accessibilité
    reach = f.get("reach")
    if f.get("behind_nat"):
        put("reach", "ok", "Declared behind a NAT (outbound only): its peers never connect to it, it opens every measurement")
    elif not reach:
        put("reach", "info", "Never tested", "Run a reachability test on the Clients page")
    else:
        age = f" ({_ago(now - reach['at'])} ago)" if reach.get("at") else ""
        lost = reach.get("reply_lost")
        if lost:
            others = ", ".join(sorted(own - {lost.get("address")})) or "another of its addresses"
            put("reach", "fail", f"Its peers reach it at {lost.get('address')} and it receives their UDP, but its replies do not come back{age}: it answers by another interface", f"Set the preferred address of {uid} to the one its peers should use ({others}) on the Clients page (Addresses)")
        elif reach.get("verdict") == "blocked" and own and reach.get("address") and reach["address"] not in own:
            # adresse préférée ou forcée périmée (sonde dynamique qui a changé d'adresse) : le pare-feu n'y est pour
            # rien, personne ne répond plus à cette adresse (W34650, production 2026-12-12)
            put("reach", "fail", f"Its peers could not reach it at {reach['address']}, an address it no longer has{age}: it now has {', '.join(sorted(own))}", f"Remove or correct the preferred and forced addresses of {uid} on the Clients page (Addresses)")
        elif reach.get("verdict") == "blocked":
            put("reach", "fail", f"Its peers could not reach any of its ports at {reach.get('address')}{age}", "Open the ports of its services in the firewall, or declare it behind a NAT (outbound only)")
        elif reach.get("verdict") == "partial":
            blocked = [k for k, s in (reach.get("services") or {}).items() if s.get("state") in ("blocked", "reply_lost")]
            put("reach", "warn", f"Partly reachable at {reach.get('address')}{age}: {', '.join(blocked) or 'some services'} blocked", "Open these ports in the firewall")
        elif reach.get("verdict") == "open":
            put("reach", "ok", f"Reachable at {reach.get('address')}{age}")
        else:
            put("reach", "info", f"Last test inconclusive{age}", "Run a reachability test on the Clients page")
    # données reçues
    silent = [s for s in f.get("silent") or [] if s.get("SERVER") == uid]
    last = f.get("last_data") or {}
    if silent:
        parts = [f"{s['CLIENT']} ({s['MESH_GROUP']}) for {_ago(s.get('for_s') or 0)}" for s in silent]
        put("data", "fail", f"No measurement from {', '.join(parts)}", "Follow the first failed check above; if none, look at the probe's log")
    elif last:
        put("data", "ok", f"Measurements from {len(last)} peers, the latest {_ago(now - max(last.values()))} ago")
    else:
        put("data", "info", "No measurement received since the server started")
    # lien
    link = f.get("link")
    if not link or not link.get("interfaces"):
        put("link", "info", "Interface not reported (probe older than 0.45.200)")
    else:
        weak, parts = [], []
        for name, i in link["interfaces"].items():
            w = i.get("wifi") or {}
            text = f"{name} ({i.get('type')})"
            if w.get("ssid"):
                text += f" on {w['ssid']}"
            if w.get("signal_dbm") is not None:
                text += f", {w['signal_dbm']} dBm"
                if w["signal_dbm"] < WEAK_SIGNAL_DBM:
                    weak.append(name)
            parts.append(text)
        if weak:
            put("link", "warn", f"Weak Wi-Fi signal: {'; '.join(parts)}", "Move the probe closer to the access point or connect it by cable")
        else:
            put("link", "ok", f"Uses {'; '.join(parts)}")
    # pertes dans la pile locale du poste : carte, noyau, UDP, sockets des écouteurs (10 dernières minutes)
    from lib import st_local_loss
    put("local", *st_local_loss.assess(f.get("local_loss"), f.get("listener_peers") or {}, f.get("wanted_buffer"),
                                       selftest=f.get("selftest"), bidir=set(f.get("bidir_listeners") or ())))
    # sans session, ces contrôles ne disent rien de l'instant
    if not connected:
        for cid in NEEDS_SESSION:
            checks[cid] = dict(checks[cid], status="skip", action=None)
    ordered = [checks[c] for c in ORDER]
    first = next((c for c in ordered if c["status"] == "fail"), None) or next(
        (c for c in ordered if c["status"] == "warn"), None)
    if first is None:
        return {"uid": uid, "status": "ok", "failed": None, "cause": "No problem found: measurements from its peers arrive", "action": None, "checks": ordered}
    return {"uid": uid, "status": first["status"], "failed": first["id"], "cause": first["detail"], "action": first["action"], "checks": ordered}


def _listeners_run_since_conflict(f, expected, running):
    """B424 : vrai seulement si les écouteurs attendus tournent (iperf3 vivant, état envoyé par la sonde) depuis
    assez longtemps, et depuis après le dernier conflit journalisé. Sonde qui n'envoie pas l'état (0.45.4x) ou état
    inconnu : faux, le conflit reste un échec (comportement d'avant B419)."""
    age = f.get("port_conflict_age_s")
    by_port, ports = f.get("listeners_by_port"), _conflict_ports(f.get("port_problems"))
    if by_port is not None and ports and running is not None and running >= expected:
        # W4 : seul l'écouteur du port en conflit compte (les autres, relancés après la sortie d'un one-off, n'y sont pour rien)
        for port in ports:
            slot = by_port.get(str(port))
            if slot is None or slot < LISTENER_STABLE_S or (age is not None and slot >= age):
                return False
        return True
    alive_for = f.get("listeners_alive_for_s")
    if running is None or running < expected or alive_for is None or alive_for < LISTENER_STABLE_S:
        return False
    return age is None or alive_for < age


def _conflict_ports(problems):
    """Ports nommés par les messages « PORT <numéro> ... » du journal de la sonde."""
    words = [str(p).split(None, 2) for p in problems or []]
    return sorted({int(w[1]) for w in words if len(w) > 1 and w[0] == "PORT" and w[1].isdigit()})


# --------------------------------------------------------------------------------------- serveur en service

def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - un fait manquant ne doit pas empêcher le reste du diagnostic
        return default


def gather(state, uid, now=None, logdir=None):
    """Faits sur la sonde uid, lus dans le serveur en service."""
    from lib import (st_addresses, st_baseline, st_flow_catalog, st_flow_watch, st_host_stats, st_maintenance,
                     st_reach)
    from lib.st_global import DefaultValues
    from lib.webui import st_status
    now = time.time() if now is None else now
    config = state["config"]
    generated = state.get("_dict_by_node_generated_config") or {}
    declared = {c.get("UID"): c for c in config.get("SERVER_CLIENT", [])}
    decl = declared.get(uid) or {}
    obj = (state.get("dict_of_clients") or {}).get(uid)
    since = getattr(obj, "status_since", None)
    clock = _safe(lambda: st_status._clock(obj), {}) if obj is not None else {}
    maint = _safe(lambda: st_maintenance.Maintenance(st_maintenance.load(state.get("config_file_path")), now))
    window = None
    if maint is not None:
        groups_of = set(decl.get("MESH_GROUP_UID_LIST") or [])
        for w in maint.windows:
            if (w.get("TARGET_TYPE") == "node" and w.get("TARGET") == uid) or (
                    w.get("TARGET_TYPE") == "mesh_group" and w.get("TARGET") in groups_of):
                window = {"uid": w.get("UID"), "target": w.get("TARGET")}
                break
    groups = [{"uid": g.get("UID"), "disabled": g.get("DISABLED") is True} for g in config.get("MESH_GROUP", [])
              if g.get("UID") in (decl.get("MESH_GROUP_UID_LIST") or [])]
    flows = _safe(lambda: st_flow_catalog.expected_flows(config, generated), [])
    inbound = [{"group": x["MESH_GROUP"], "sender": x["CLIENT"]} for x in flows if x.get("SERVER") == uid]
    cut = [{"group": g.get("UID"), "sender": e.get("SRC"), "reason": e.get("REASON")}
           for g in config.get("MESH_GROUP", []) for e in g.get("DISABLED_FLOWS") or [] if e.get("DST") == uid]
    threads = getattr(obj, "thread_status", None) if obj is not None else None
    running, alive_for, listeners_by_port = None, None, None
    if isinstance(threads, dict) and threads:
        lst = [t for t in threads.values() if isinstance(t, dict) and t.get("syntraf_instance_type") == "LISTENER"]
        if lst and all("alive" in t for t in lst):  # B424 : sonde qui envoie l'état des écouteurs
            def num(x):
                return isinstance(x, (int, float)) and not isinstance(x, bool)
            # W4 : un écouteur sorti (one-off, pair éteint) il y a moins de LISTENER_RESTART_GRACE_S, après avoir tourné,
            # va être relancé par la surveillance de la sonde : il compte, avec la durée de sa période continue
            up = [t for t in lst if t.get("alive") is True
                  or (num(t.get("down_s")) and t["down_s"] < LISTENER_RESTART_GRACE_S
                      and num(t.get("slot_s")) and t["slot_s"] >= LISTENER_STABLE_S)]
            running = len(up)
            runs = [t["slot_s"] if num(t.get("slot_s")) else t.get("running_s") for t in up]
            if up and all(num(r) for r in runs):
                alive_for = min(runs)
            if all(num(t.get("slot_s")) for t in lst):
                by_port = {}
                for t, r in zip(up, runs):
                    k = str(t.get("listener_port"))
                    by_port[k] = min(r, by_port.get(k, r)) if num(r) else by_port.get(k, 0.0)
                listeners_by_port = by_port
        else:
            running = len(lst)
    addresses = _safe(lambda: __import__("lib.st_mesh_group_ops", fromlist=["x"]).client_addresses(state, uid), {})
    own = sorted({a["address"] for a in addresses.get("learned") or []} | set(addresses.get("manual") or []))
    reach_rec = _safe(lambda: st_reach.store().latest(uid, finished=True))
    reach = None
    if reach_rec:
        reach = dict(st_reach.summary(reach_rec), address=reach_rec.get("address"))
    host = _safe(lambda: st_host_stats.latest(obj)) if obj is not None else None
    return {"uid": uid, "now": now, "declared": uid in declared, "paused": decl.get("PAUSED") is True,
            "maintenance": window, "status": getattr(obj, "status", "NEVER_SEEN") if obj is not None else "NEVER_SEEN",
            "status_since": since.timestamp() if hasattr(since, "timestamp") else None,
            "status_explanation": getattr(obj, "status_explanation", None) if obj is not None else None,
            "version": getattr(obj, "syntraf_version", "") if obj is not None else "",
            "server_version": DefaultValues.SYNTRAF_VERSION,
            "clock_offset_ms": (clock or {}).get("clock_offset_ms"),
            "clock_limit_ms": _safe(lambda: st_baseline.Settings.from_config(config).clock_offset_max_ms, 1000),
            "groups": groups, "inbound": inbound, "disabled_inbound": cut,
            "listeners_expected": len((generated.get(uid) or {}).get("LISTENERS") or {}),
            "listeners_running": running, "listeners_alive_for_s": alive_for, "listeners_by_port": listeners_by_port,
            "port_problems": _safe(lambda: port_problems(logdir, uid, now), []),
            "port_conflict_age_s": _safe(lambda: port_conflict_age(logdir, uid, now)),
            "behind_nat": st_nat.outbound_only(decl), "own_addresses": own,
            "peer_addresses": addresses.get("peers") or [], "reach": reach,
            "silent": _safe(lambda: st_flow_watch.silent_flows(state, now), []),
            "last_data": st_flow_watch.WATCH.last_seen_towards(uid),
            "link": (host or {}).get("link"),
            "local_loss": (host or {}).get("local_loss"),
            "listener_peers": listener_peers(generated, uid),
            "bidir_listeners": _safe(lambda: sorted(__import__("lib.st_local_loss", fromlist=["x"]).bidir_ports(generated, uid)), []),
            "wanted_buffer": _safe(lambda: __import__("lib.st_local_loss", fromlist=["x"]).wanted_buffer(generated, uid)),
            "selftest": _safe(lambda: __import__("lib.st_host_selftest", fromlist=["x"]).window_load(uid, now)),
            "learned_interfaces": [a["address"] for a in st_addresses.LEARNED.interfaces(uid)]}


def listener_peers(generated, uid):
    """{port: pair qui émet vers cet écouteur} d'après la configuration générée de la sonde."""
    from lib import st_local_loss
    return st_local_loss.peers_by_port((generated or {}).get(uid))


def _port_events(logdir, uid, now):
    import datetime as dt
    if not logdir:
        return []
    from lib import st_log_search
    since = dt.datetime.fromtimestamp(now - 86400, dt.timezone.utc)
    return [e for e in st_log_search.search(logdir, nodes=[uid], level="WARNING", query="PORT", since=since, limit=50)
            if str(e.get("message") or "").startswith("PORT ")
            and ("HELD BY ANOTHER PROGRAM" in str(e.get("message")) or "UNAVAILABLE" in str(e.get("message")))]


def port_problems(logdir, uid, now):
    """Ports d'écouteur occupés, signalés dans le journal de la sonde (lib/st_children.py) depuis 24 h."""
    out = []
    for e in _port_events(logdir, uid, now):
        msg = str(e.get("message"))[:300]
        if msg not in out:
            out.append(msg)
    return out


def port_conflict_age(logdir, uid, now):
    """Secondes écoulées depuis le dernier conflit de port journalisé (None : aucun, ou heure illisible)."""
    import datetime as dt
    ages = []
    for e in _port_events(logdir, uid, now):
        try:
            t = dt.datetime.fromisoformat(str(e.get("time")))
            ages.append(now - (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).timestamp())
        except (ValueError, TypeError):
            return 0.0  # heure illisible : prudence, le conflit est tenu pour tout récent
    return min(ages) if ages else None
