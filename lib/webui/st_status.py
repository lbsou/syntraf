"""État du serveur pour le tableau de bord, /healthz et /metrics. Lit les objets partagés, ne les modifie pas."""
import datetime as dt
import ipaddress
import json

from lib import st_host_stats, st_link, st_local_loss
from lib.st_global import DefaultValues

# Threads du serveur dont la mort rend le service inutilisable (les flux iperf3 vivent chez les clients).
CORE_THREAD_TYPES = ("SERVER", "SERVER_SOCKET", "STATS", "WEBUI", "UDP_HOLE")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


SECRET_MARKERS = ("TOKEN", "PASSWORD", "SECRET", "KEY")
MASK = "••••••••"


def display_value(value, key=""):
    """Valeur d'un paramètre de configuration à afficher : secrets et valeurs binaires masqués."""
    name = str(key).upper()
    # Un chemin, un dossier ou une empreinte n'est pas un secret, même si son nom contient KEY ou TOKEN
    secret_name = any(m in name for m in SECRET_MARKERS) and not name.endswith(("_DIRECTORY", "_PATH", "_FILE", "_SHA256"))
    if secret_name or isinstance(value, (bytes, bytearray)):
        return MASK
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, default=lambda o: MASK if isinstance(o, (bytes, bytearray)) else str(o))
    return value


def _s(value):
    """Horodatage ISO avec son fuseau (un datetime naïf est l'heure locale du serveur) : le navigateur l'affiche à
    l'heure de l'utilisateur, même quand le serveur tourne en UTC."""
    return value.astimezone().isoformat(timespec="seconds") if isinstance(value, dt.datetime) else value


def clients(state):
    """Un élément par client déclaré (SERVER_CLIENT) ou connu de la boucle de contrôle."""
    declared = {c["UID"]: c for c in state["config"].get("SERVER_CLIENT", [])}
    known = state["dict_of_clients"]
    generated = state["_dict_by_node_generated_config"]
    rows = []
    # Avant son authentification, une connexion est rangée sous son adresse IP (objet temporaire, gardé après un
    # refus) : ce n'est pas un client. Les demandes refusées ou en attente ont leur propre panneau.
    known = {u: o for u, o in list(known.items()) if u in declared or not _is_ip(u)}  # copie : les connexions vont et viennent
    index = _local_loss_index(generated)
    for uid in sorted(set(declared) | set(known)):
        obj, decl, gen = known.get(uid), declared.get(uid, {}), generated.get(uid) or {}
        host = st_host_stats.latest(obj)
        local_alerts = _local_loss_alerts(uid, host, generated, index, obj)
        rows.append({
            "uid": uid,
            "status": getattr(obj, "status", "NEVER_SEEN") if obj is not None else "NEVER_SEEN",
            "status_since": _s(getattr(obj, "status_since", None)),
            "status_explanation": getattr(obj, "status_explanation", None),
            "paused": decl.get("PAUSED") is True,
            "status_label": _status_label(obj, decl),
            "ip_address": getattr(obj, "ip_address", "") or decl.get("IP_ADDRESS", ""),
            "dynamic_ip": decl.get("IP_ADDRESS", "") in ("", "0.0.0.0"),
            "syntraf_version": getattr(obj, "syntraf_version", "") if obj is not None else "",
            "clock_skew_seconds": getattr(obj, "clock_skew_in_seconds", None) if obj is not None else None,
            **_clock(obj),
            "mesh_groups": decl.get("MESH_GROUP_UID_LIST", []),
            **_reply_lost(uid),
            "metrics_buffer": getattr(obj, "metrics_buffer", None) if obj is not None else None,
            "release": getattr(obj, "release_id", None) if obj is not None else None,
            "listeners": len(gen.get("LISTENERS") or {}),
            "connectors": len(gen.get("CONNECTORS") or {}),
            "declared": uid in declared,
            "host": host,  # charge du poste : CPU, mémoire, carte réseau (None si inconnue)
            "wifi": st_link.wifi_summary((host or {}).get("link")),  # icône Wi-Fi (lib/st_link.wifi_summary)
            "listener_peers": st_local_loss.peers_by_port(gen),  # port d'écoute -> pair (pertes par socket)
            "local_loss_alerts": local_alerts,
            "local_loss_hold": _local_loss_hold(uid, obj, local_alerts, generated, index, host),
        })
    return rows


_LOCAL_LOSS_LOGGED = 0.0  # dernière trace d'un verdict impossible (une par LOCAL_LOSS_LOG_S)
LOCAL_LOSS_LOG_S = 600


def _local_loss_failed(exc):
    global _LOCAL_LOSS_LOGGED
    import logging
    import time
    now = time.monotonic()
    if now - _LOCAL_LOSS_LOGGED >= LOCAL_LOSS_LOG_S or _LOCAL_LOSS_LOGGED == 0.0:
        _LOCAL_LOSS_LOGGED = now
        logging.getLogger(__name__).warning(f"LOCAL LOSS ALERT NOT JUDGED: {type(exc).__name__}: {exc}")


def _local_loss_index(generated):
    """Une passe sur les flux de toutes les sondes, une fois par instantané (lib/st_local_loss.probe_index)."""
    try:
        return st_local_loss.probe_index(generated)
    except Exception as exc:  # noqa: BLE001 - une indication : l'état s'affiche sans elle
        _local_loss_failed(exc)
        return None


def _local_loss_alerts(uid, host, generated, index, obj=None):
    """Verdicts des alertes de santé des pertes venues du poste (lib/st_local_loss.alerts) : {métrique: verdict ou
    None}, tous None si rien à juger. Une erreur est journalisée : sinon les alertes se tairaient pour toujours, ou
    resteraient ouvertes (lib/st_baseline.health_unknown)."""
    if not host or not host.get("local_loss") or index is None:
        return dict.fromkeys(st_local_loss.LOCAL_ALERTS)
    try:
        from lib import st_host_selftest
        mine = index.get(uid, st_local_loss.EMPTY_INDEX)
        # l'heure qui tient une alerte ouverte (lib/st_local_loss.HOLD_WINDOW_S) ; host["local_loss"] : 10 min
        held = st_local_loss.recent(obj, st_host_stats.time.time(), st_local_loss.HOLD_WINDOW_S) if obj is not None else None
        return st_local_loss.alerts(uid, host["local_loss"], st_local_loss.peers_by_port(generated.get(uid)),
                                    mine["wanted_buffer"], selftest=st_host_selftest.window_load(uid),
                                    bidir=mine["bidir"], held=held)
    except Exception as exc:  # noqa: BLE001 - une indication : l'état s'affiche sans elle
        _local_loss_failed(exc)
        return dict.fromkeys(st_local_loss.LOCAL_ALERTS)


_HOLD_CACHE = {}  # uid -> (heure du calcul, {métrique: heure})
HOLD_CACHE_S = 60


def _local_loss_hold(uid, obj, verdicts, generated, index, host=None):
    """Alertes de pertes locales OUVERTES et tenues par l'heure (verdict None, statistiques fraîches) : vers quelle
    heure elle ne comptera plus de rejet (lib/st_local_loss.hold_until), {métrique: heure} ; la page Alertes dit quand
    elles se refermeront. Calcul gardé HOLD_CACHE_S : l'instantané est demandé toutes les 3 s par onglet ouvert."""
    held = [m for m, v in (verdicts or {}).items() if v is None]
    if obj is None or index is None or not held or not (host or {}).get("local_loss"):
        return {}
    try:
        from lib import st_baseline
        opened = st_baseline.HEALTH_BOOK.open_keys()
        held = [m for m in held if ("SYNTRAF", uid, "", m) in opened]
        if not held:
            return {}
        now = st_host_stats.time.time()
        cached = _HOLD_CACHE.get(uid)
        if cached is not None and 0 <= now - cached[0] < HOLD_CACHE_S:
            until = cached[1]
        else:
            from lib import st_host_selftest
            mine = index.get(uid, st_local_loss.EMPTY_INDEX)
            until = st_local_loss.hold_until(obj, now, st_local_loss.peers_by_port(generated.get(uid)),
                                             selftest=st_host_selftest.window_load(uid), bidir=mine["bidir"])
            _HOLD_CACHE[uid] = (now, until)
        return {m: until.get(m) for m in held if until.get(m) is not None}
    except Exception as exc:  # noqa: BLE001 - une indication : l'état s'affiche sans elle
        _local_loss_failed(exc)
        return {}


def _reply_lost(uid):
    """Dernier test d'accessibilité où la sonde a reçu sans que ses réponses reviennent (lib/st_reach.py), et ses
    adresses apprises : l'alerte de santé probe_reply_lost les nomme."""
    try:
        from lib import st_addresses, st_reach
        return {"reply_lost": st_reach.reply_lost(st_reach.store().latest(uid, finished=True)),
                "addresses": [a["address"] for a in st_addresses.LEARNED.interfaces(uid)]}
    except Exception:  # noqa: BLE001 - une indication : l'état s'affiche sans elle
        return {"reply_lost": None, "addresses": []}


def _silent_flows(state, unjudged=None):
    """Flux attendus sans aucune mesure depuis 10 min (lib/st_flow_watch.py) ; unjudged reçoit ceux qu'on ne peut pas
    encore juger."""
    try:
        from lib import st_flow_watch
        return st_flow_watch.silent_flows(state, unjudged=unjudged)
    except Exception:  # noqa: BLE001 - une indication : l'état s'affiche sans elle
        return []


def _status_label(obj, decl):
    """Statut affiché : celui de la connexion, suivi de « PAUSED » pour une sonde mise en pause."""
    status = getattr(obj, "status", "NEVER_SEEN") if obj is not None else "NEVER_SEEN"
    return f"{status} - PAUSED" if decl.get("PAUSED") is True else status


def _clock(obj):
    from lib import st_clock
    est = st_clock.estimate_of(obj) or {}
    return {"clock_offset_ms": est.get("offset_ms"), "clock_drift_ppm": est.get("drift_ppm"),
            "clock_delay_ms": est.get("delay_ms"), **st_clock.sync_state_of(obj)}


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def databases(state, refresh=False):
    rows = []
    for db in state.get("conn_db") or []:
        if refresh:
            db.force_status_check()
        rows.append({"uid": db.DB_UID, "status": db.status, "status_since": _s(db.status_time),
                     "backlog": len(db.write_queue.queue)})
    return rows


def threads(state):
    rows = []
    for t in state.get("threads_n_processes") or []:
        try:
            alive = bool(t.getstatus())
        except Exception:  # noqa: BLE001 - un objet à moitié initialisé ne doit pas casser la page
            alive = False
        rows.append({"name": getattr(t, "name", "?"), "type": getattr(t, "syntraf_instance_type", "?"),
                     "alive": alive})
    return rows


def snapshot(state, refresh_databases=False):
    cl = clients(state)
    groups = state["config"].get("MESH_GROUP", [])
    th = threads(state)
    unjudged = []  # rempli par _silent_flows (flux attendus qu'on ne peut pas encore juger)
    return {
        "time": _s(dt.datetime.now().astimezone()),
        "version": DefaultValues.SYNTRAF_VERSION,
        "clients": cl,
        "clients_summary": {
            "total": len(cl),
            "connected": sum(c["status"] == "CONNECTED" for c in cl),
            "disconnected": sum(c["status"] != "CONNECTED" for c in cl),
        },
        "mesh_groups_summary": {
            "total": len(groups),
            "disabled": sum(g.get("DISABLED") is True for g in groups),
            "enabled": sum(g.get("DISABLED") is not True for g in groups),
        },
        "databases": databases(state, refresh_databases),
        "threads": th,
        "queue_length": len(state.get("dict_data_to_send_to_server") or {}),
        "pending_clients": _pending_count(state),
        "silent_flows": _silent_flows(state, unjudged),
        "unjudged_flows": unjudged,
    }


def _pending_count(state):
    path = state.get("config_file_path")
    if not path:
        return 0
    from lib.st_enrollment import Enrollment
    try:
        return len(Enrollment(path + ".pending.json").pending())
    except OSError:
        return 0


def health(state):
    """(statut HTTP, corps) : 503 si un thread essentiel est mort ou si aucune base n'est en ligne."""
    th = threads(state)
    dead = [t["name"] for t in th if t["type"] in CORE_THREAD_TYPES and not t["alive"]]
    dbs = databases(state)
    offline = [d["uid"] for d in dbs if d["status"] != "ONLINE"]
    checks = {
        "threads": {"ok": not dead, "dead": dead},
        "databases": {"ok": not dbs or len(offline) < len(dbs), "offline": offline},
    }
    ok = all(c["ok"] for c in checks.values())
    return (200 if ok else 503), {"status": "ok" if ok else "degraded", "version": DefaultValues.SYNTRAF_VERSION,
                                  "checks": checks}


def _label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def metrics(state):
    """Texte au format d'exposition Prometheus."""
    snap = snapshot(state)
    out = []

    def metric(name, help_text, kind, samples):
        out.append(f"# HELP {name} {help_text}")
        out.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            lab = ",".join(f'{k}="{_label(v)}"' for k, v in labels.items())
            out.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

    metric("syntraf_build_info", "SYNTRAF server version.", "gauge", [({"version": snap["version"]}, 1)])
    metric("syntraf_client_connected", "1 if the client control channel is connected.", "gauge",
           [({"client": c["uid"]}, int(c["status"] == "CONNECTED")) for c in snap["clients"]])
    metric("syntraf_client_flows", "iperf3 flows generated for the client.", "gauge",
           [({"client": c["uid"], "role": role}, c[role]) for c in snap["clients"] for role in ("listeners", "connectors")])
    metric("syntraf_client_buffered_points", "Measurements waiting on the client to be sent to the server.", "gauge",
           [({"client": c["uid"]}, c["metrics_buffer"]) for c in snap["clients"] if c["metrics_buffer"] is not None])
    metric("syntraf_client_clock_offset_seconds", "Server clock minus client clock (positive: the client is behind).",
           "gauge", [({"client": c["uid"]}, c["clock_offset_ms"] / 1000.0) for c in snap["clients"]
                     if c.get("clock_offset_ms") is not None and c["status"] == "CONNECTED"])
    metric("syntraf_client_clock_drift_ppm", "Drift of the client clock over the last hour (positive: it gains).",
           "gauge", [({"client": c["uid"]}, c["clock_drift_ppm"]) for c in snap["clients"]
                     if c.get("clock_drift_ppm") is not None and c["status"] == "CONNECTED"])
    # Charge du poste de chaque sonde connectée (dernière valeur reçue, moins d'une minute)
    for name, field, help_text in (
            ("syntraf_client_cpu_percent", "cpu_pct", "CPU used on the probe host, average of all cores (%)."),
            ("syntraf_client_cpu_busiest_core_percent", "cpu_busiest_core_pct",
             "CPU used by the busiest core of the probe host (%)."),
            ("syntraf_client_memory_used_percent", "mem_used_pct", "Memory used on the probe host (%)."),
            ("syntraf_client_nic_rx_bits_per_second", "nic_rx_bps",
             "Traffic received by the probe network interface (bit/s), all applications."),
            ("syntraf_client_nic_tx_bits_per_second", "nic_tx_bps",
             "Traffic sent by the probe network interface (bit/s), all applications."),
            ("syntraf_client_nic_speed_mbps", "nic_speed_mbps", "Link speed of the probe network interface (Mbit/s)."),
            ("syntraf_client_nic_rx_percent", "nic_rx_pct", "Receive usage of the probe network interface (%)."),
            ("syntraf_client_nic_tx_percent", "nic_tx_pct", "Transmit usage of the probe network interface (%).")):
        metric(name, help_text, "gauge", [({"client": c["uid"]}, c["host"][field]) for c in snap["clients"]
                                          if c.get("host") and c["host"].get(field) is not None])
    # Interface vers chaque pair et Wi-Fi (lib/st_link.py) : un changement de carte ou de borne se voit dans l'historique
    links = [(c["uid"], c["host"]["link"]) for c in snap["clients"] if c.get("host") and c["host"].get("link")]
    metric("syntraf_client_interface_info", "Network interface used by the probe towards its peers or the server.",
           "gauge", [({"client": uid, "interface": name, "type": i["type"]}, 1)
                     for uid, link in links for name, i in link["interfaces"].items()])
    metric("syntraf_client_peer_interface_info", "Interface by which the probe reaches each peer (peer=\"server\": "
           "the SYNTRAF server).", "gauge",
           [({"client": uid, "peer": peer, "interface": name, "type": link["interfaces"][name]["type"]}, 1)
            for uid, link in links
            for peer, name in sorted(link["peers"].items()) + ([("server", link["server"])] if link["server"] else [])])
    wifi = [({"client": uid, "interface": name, "ssid": w.get("ssid") or "", "bssid": w.get("bssid") or "",
              "channel": "" if w.get("channel") is None else str(w["channel"]), "band": w.get("band") or ""}, w)
            for uid, link in links for name, i in link["interfaces"].items() for w in [i.get("wifi")] if w]
    for name, field, help_text in (
            ("syntraf_client_wifi_signal_dbm", "signal_dbm", "Wi-Fi signal of the probe (dBm; estimated on Windows "
                                                             "when the driver gives only a quality)."),
            ("syntraf_client_wifi_signal_percent", "signal_pct", "Wi-Fi signal quality of the probe (%, Windows)."),
            ("syntraf_client_wifi_rx_rate_mbps", "rx_rate_mbps", "Wi-Fi receive link rate of the probe (Mbit/s)."),
            ("syntraf_client_wifi_tx_rate_mbps", "tx_rate_mbps", "Wi-Fi transmit link rate of the probe (Mbit/s).")):
        metric(name, help_text, "gauge", [(labels, w[field]) for labels, w in wifi if w.get(field) is not None])
    # Pertes dans la pile locale du poste (lib/st_local_loss.py) : cumuls depuis le démarrage de la sonde
    losses = [(c, c["host"]["local_loss"]["cumulated"]) for c in snap["clients"]
              if c.get("host") and (c["host"].get("local_loss") or {}).get("cumulated")]
    metric("syntraf_client_local_counter_total", "Local stack counters of the probe host since the probe started: "
           "card (nic_*), kernel queue (softnet_*), UDP (udp_*), datagrams read and lost by iperf3 (app_*).",
           "counter", [({"client": c["uid"], "counter": k}, v) for c, cum in losses
                       for k, v in sorted(cum["totals"].items())])
    metric("syntraf_client_socket_drops_total", "Datagrams dropped by the receive buffer of each iperf3 listener "
           "socket of the probe (Linux), since the probe started; peer: the probe sending to it.", "counter",
           [({"client": c["uid"], "port": port, "peer": (c.get("listener_peers") or {}).get(port, "")}, v)
            for c, cum in losses for port, v in sorted(cum["ports"].items(), key=lambda x: int(x[0]))])
    metric("syntraf_mesh_groups", "Mesh groups by state.", "gauge",
           [({"state": s}, snap["mesh_groups_summary"][s]) for s in ("enabled", "disabled")])
    metric("syntraf_database_up", "1 if the database is reachable.", "gauge",
           [({"database": d["uid"]}, int(d["status"] == "ONLINE")) for d in snap["databases"]])
    metric("syntraf_database_backlog", "Points waiting to be written to the database.", "gauge",
           [({"database": d["uid"]}, d["backlog"]) for d in snap["databases"]])
    metric("syntraf_thread_up", "1 if the server thread is alive.", "gauge",
           [({"thread": t["name"], "type": t["type"]}, int(t["alive"])) for t in snap["threads"]])
    metric("syntraf_queue_length", "Points received from clients and not yet forwarded.", "gauge",
           [({}, snap["queue_length"])])
    # Alertes (hors baseline, et santé de SYNTRAF) : 1 ouverte, 0 refermée récemment. Un collecteur (Zabbix,
    # Prometheus) découvre chacune et lève, puis résout, son propre problème.
    from lib import st_baseline
    alerts, unacked = {}, set()
    for value, rows in ((0, st_baseline.BOOK.recent() + st_baseline.HEALTH_BOOK.recent()),
                        (1, st_baseline.BOOK.open() + st_baseline.HEALTH_BOOK.open())):
        for alert in rows:
            labels = {"group": alert.get("MESH_GROUP", ""), "source": alert.get("SUBJECT") or alert.get("CLIENT", ""),
                      "destination": alert.get("SERVER", ""), "metric": alert.get("METRIC", ""),
                      "kind": alert.get("KIND", "")}
            alerts[tuple(labels.values())] = (labels, value)
            if value and not st_baseline.acked(alert):
                unacked.add(tuple(labels.values()))
    metric("syntraf_alert_open", "1 while the alert is open, 0 once closed (recent alerts only).", "gauge",
           list(alerts.values()))
    metric("syntraf_alerts_open", "Open alerts.", "gauge", [({}, sum(v for _, v in alerts.values()))])
    # Acquittées sur la page Alertes : un collecteur qui réveille quelqu'un s'en tient à celles que personne n'a vues
    metric("syntraf_alerts_unacknowledged", "Open alerts nobody has acknowledged yet.", "gauge",
           # mêmes alertes que syntraf_alerts_open (flux et santé, regroupées par étiquettes) : jamais plus que lui
           [({}, len(unacked))])
    return "\n".join(out) + "\n"


def filter_log_lines(lines, level="", query=""):
    """Garde les lignes du niveau demandé ou plus grave, et contenant query (sans tenir compte de la casse)."""
    level = (level or "").upper()
    accepted = LEVELS[LEVELS.index(level):] if level in LEVELS else None
    q = (query or "").lower()
    kept = []
    for line in lines:
        if accepted is not None and not any(f" - {lv} - " in line for lv in accepted):
            continue
        if q and q not in line.lower():
            continue
        kept.append(line)
    return kept
