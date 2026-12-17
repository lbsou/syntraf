"""Carte de la topologie en direct : les sondes et leurs liens, colorés selon la qualité de la dernière minute.

Liens : un par paire de sondes et par mesh group, tirés des flux attendus (lib/st_flow_catalog.expected_flows) — un
flux attendu sans mesure apparaît donc aussi (« pas de données »). Chaque lien porte ses deux sens (pertes, gigue,
MOS) et le RTT de la paire ; sa couleur est celle du pire sens, pour l'indicateur choisi.

Valeurs lues dans VictoriaMetrics (moyenne sur 1 min) ; sans VictoriaMetrics, la carte montre les sondes et les
liens attendus, sans couleur de qualité.

Relecture d'un incident : les mêmes requêtes à un instant passé (paramètre time de VictoriaMetrics), avec l'état des
sondes (syntraf_client_connected, collecté sur /metrics) et les alertes ouvertes à ce moment (SYNTRAF_BASELINE_ALERT) ;
la frise (timeline) donne le pire état de chaque pas pour trouver l'incident.
"""
from lib import st_pmtu

WINDOW = "1m"
PMTU_WINDOW = st_pmtu.KEEP_WINDOW
QUERIES = {
    "loss": f"avg by (CLIENT, SERVER, MESH_GROUP) (avg_over_time(SYNTRAF_RX_PCT_LOSS[{WINDOW}]))",
    "jitter": f"avg by (CLIENT, SERVER, MESH_GROUP) (avg_over_time(SYNTRAF_RX_JITTER[{WINDOW}]))",
    "mos": f"avg by (CLIENT, SERVER, MESH_GROUP) (avg_over_time(SYNTRAF_RX_MOS[{WINDOW}]))",
    "rtt": f"avg by (CLIENT, SERVER) (avg_over_time(SYNTRAF_LATENCY_RTT_MS[{WINDOW}]))",
    # iperf3v >= 3.22.1-v4 seulement : sans valeur (binaire plus ancien), le sens reste « no data », jamais 0 %
    "ooo": f"avg by (CLIENT, SERVER, MESH_GROUP) (avg_over_time(SYNTRAF_RX_PCT_OUT_OF_ORDER[{WINDOW}]))",
    # MTU du chemin (lib/st_pmtu.py) : un sondage toutes les 10 min, mais un balayage jugé peu fiable ne publie rien
    # (la dernière valeur reste) : la fenêtre est longue (st_pmtu.KEEP_WINDOW) et l'âge de la mesure est lu à part ;
    # étiquettes du sens SRC → DST remises en CLIENT → SERVER comme les autres mesures de la carte
    # un sens peut avoir deux séries (paire NAT devenue directe) : la valeur est celle de la plus récente, comme l'âge
    "pmtu": f'label_replace(label_replace(max by (SRC, DST, MESH_GROUP) (last_over_time(SYNTRAF_PMTU_BYTES[{PMTU_WINDOW}]) '
            f'and on ({st_pmtu.SERIES_KEYS}) {st_pmtu.freshest_series(PMTU_WINDOW)}), '
            '"CLIENT", "$1", "SRC", "(.*)"), "SERVER", "$1", "DST", "(.*)")',
    # CAPPED est un champ (une série par sens) : le drapeau est celui de la série la plus récente du sens, celle d'où vient
    # la valeur affichée (une ancienne série CAPPED = 0, gardée 6 h, ne doit pas faire passer une borne basse pour exacte)
    "pmtu_capped": f'label_replace(label_replace(min by (SRC, DST, MESH_GROUP) '
                   f'(last_over_time(SYNTRAF_PMTU_CAPPED[{PMTU_WINDOW}]) '
                   f'and on ({st_pmtu.SERIES_KEYS}) {st_pmtu.freshest_series(PMTU_WINDOW)}) == 1, '
                   '"CLIENT", "$1", "SRC", "(.*)"), "SERVER", "$1", "DST", "(.*)")',
    # âge (secondes) du dernier point du sens : celui de la plus récente des séries du sens, dont vient la valeur
    # (VictoriaMetrics : tlast_over_time)
    "pmtu_age": f'label_replace(label_replace(min by (SRC, DST, MESH_GROUP) '
                f'(time() - tlast_over_time(SYNTRAF_PMTU_BYTES[{PMTU_WINDOW}])), '
                '"CLIENT", "$1", "SRC", "(.*)"), "SERVER", "$1", "DST", "(.*)")',
}
# (seuils croissants vert → jaune → orange → rouge) ; MOS : plus haut est meilleur
GRADES = {
    "loss": (1, 5, 20),
    "jitter": (10, 30, 50),
    "rtt": (100, 200, 300),
    "mos": (4.0, 3.6, 3.1),
    "ooo": (0.5, 2, 5),  # mêmes seuils que la matrice Grafana Réordonnés
    "owd": (50, 100, 150),  # latence d'un sens : seuils du RTT divisés par deux (G.114 : 150 ms dans un sens)
}


def grade(kind, value):
    if value is None:
        return "nodata"
    a, b, c = GRADES[kind]
    if kind == "mos":
        return "green" if value >= a else "yellow" if value >= b else "orange" if value >= c else "red"
    return "green" if value < a else "yellow" if value < b else "orange" if value < c else "red"


def owd_grade(value, err, reliable):
    """(note, incertaine) de la latence d'un sens. La marge (somme des bornes d'erreur des deux horloges, ~la moitié
    de la latence de chaque sonde vers le serveur) dépasse souvent 10 % de la valeur sur un WAN : la couleur reste
    sûre si tout l'intervalle [valeur - marge, valeur + marge] tombe dans la même bande ; sinon couleur de la valeur,
    marquée incertaine. Plus négative que la marge : horloges non comparables, pas de couleur."""
    if value is None:
        return "nodata", False
    if reliable:
        return grade("owd", value), False
    err = abs(err) if err is not None else None
    if err is None or value < -err:
        return "nodata", False
    return grade("owd", value), grade("owd", max(value - err, 0.0)) != grade("owd", value + err)


def _query(vm, expr, at):
    return vm.query(expr) if at is None else vm.query(expr, time=at)


def read_metrics(vm, at=None):
    out = {k: {} for k in QUERIES}
    for kind, expr in QUERIES.items():
        try:
            result = _query(vm, expr, at)
        except Exception:  # noqa: BLE001 - une base indisponible : la carte reste sans couleurs
            result = []
        for r in result or []:
            m = r.get("metric", {})
            try:
                value = float(r.get("value", [0, "nan"])[1])
            except (TypeError, ValueError):
                continue
            if value != value:  # NaN
                continue
            key = (m.get("CLIENT"), m.get("SERVER")) + ((m.get("MESH_GROUP"),) if kind != "rtt" else ())
            out[kind][key] = value
    out.update(one_way(vm, at))
    return out


ONE_WAY_QUERIES = {
    "fwd": f"avg by (CLIENT, SERVER) (avg_over_time(SYNTRAF_LATENCY_OWD_FWD_MS[{WINDOW}]))",
    "rev": f"avg by (CLIENT, SERVER) (avg_over_time(SYNTRAF_LATENCY_OWD_REV_MS[{WINDOW}]))",
    "err": f"max by (CLIENT, SERVER) (max_over_time(SYNTRAF_LATENCY_OWD_ERR_MS[{WINDOW}]))",
    # fiable seulement si tous les points de la minute le sont
    "reliable": f"min by (CLIENT, SERVER) (min_over_time(SYNTRAF_LATENCY_OWD_RELIABLE[{WINDOW}]))",
}


def one_way(vm, at=None):
    """Latence de chaque sens (lib/st_twamp.py), clé (émetteur, récepteur) : {"owd", "owd_err", "owd_reliable"}.
    Une série (CLIENT = pair, SERVER = sonde qui mesure) donne les deux sens : aller SERVER → CLIENT, retour
    CLIENT → SERVER. Une paire sans NAT est mesurée par ses deux sondes : une mesure fiable l'emporte, puis la plus
    petite marge."""
    raw = {}
    for name, expr in ONE_WAY_QUERIES.items():
        try:
            result = _query(vm, expr, at)
        except Exception:  # noqa: BLE001 - une base indisponible : pas de latence d'un sens
            result = []
        for r in result or []:
            m = r.get("metric", {})
            try:
                value = float(r.get("value", [0, "nan"])[1])
            except (TypeError, ValueError):
                continue
            if value == value:
                raw.setdefault((m.get("CLIENT"), m.get("SERVER")), {})[name] = value
    best = {}
    for (peer, me), v in raw.items():
        if not {"fwd", "rev", "err"} <= set(v):
            continue
        reliable = v.get("reliable") == 1
        for direction, value in (((me, peer), v["fwd"]), ((peer, me), v["rev"])):
            if direction not in best or (not reliable, v["err"]) < (not best[direction][2], best[direction][1]):
                best[direction] = (value, v["err"], reliable)
    return {"owd": {k: x[0] for k, x in best.items()}, "owd_err": {k: x[1] for k, x in best.items()},
            "owd_reliable": {k: x[2] for k, x in best.items()}}


def read_status(vm, at):
    """{sonde: CONNECTED | DISCONNECTED} à cet instant ; {} sans collecte de /metrics."""
    try:
        result = _query(vm, "max by (client) (max_over_time(syntraf_client_connected[2m]))", at)
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for r in result or []:
        uid = (r.get("metric") or {}).get("client")
        try:
            out[uid] = "CONNECTED" if float(r["value"][1]) >= 1 else "DISCONNECTED"
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    return out


# Charge du poste (publiée sur /metrics par le serveur, collectée par VictoriaMetrics) : métrique -> champ
HOST_METRICS = {"syntraf_client_cpu_percent": "cpu_pct", "syntraf_client_cpu_busiest_core_percent": "cpu_busiest_core_pct",
                "syntraf_client_memory_used_percent": "mem_used_pct", "syntraf_client_nic_rx_bits_per_second": "nic_rx_bps",
                "syntraf_client_nic_tx_bits_per_second": "nic_tx_bps", "syntraf_client_nic_speed_mbps": "nic_speed_mbps",
                "syntraf_client_nic_rx_percent": "nic_rx_pct", "syntraf_client_nic_tx_percent": "nic_tx_pct"}


def read_host(vm, at):
    """{sonde: {champ: valeur}} : la charge de chaque poste à cet instant (dernière valeur des 2 minutes qui
    précèdent) ; {} sans collecte de /metrics."""
    out = {}
    for metric, field in HOST_METRICS.items():
        try:
            result = _query(vm, f"max by (client) (last_over_time({metric}[2m]))", at)
        except Exception:  # noqa: BLE001
            continue
        for r in result or []:
            uid = (r.get("metric") or {}).get("client")
            try:
                value = float(r["value"][1])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
            if value == value and value not in (float("inf"), float("-inf")):  # ni NaN ni infini
                out.setdefault(uid, {})[field] = round(value, 1)
    return out


def _finite(value):
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    return value if value == value and value not in (float("inf"), float("-inf")) else None


def read_wifi(vm, at):
    """{sonde: résumé Wi-Fi (lib/st_link.wifi_summary)} à cet instant, d'après les interfaces et le signal publiés
    sur /metrics (2 minutes qui précèdent) ; {} sans collecte ou si la base ne répond pas. Ne lève jamais."""
    from lib import st_link
    links = {}
    try:
        rows = _query(vm, 'max by (client, interface) (last_over_time(syntraf_client_interface_info{type="wifi"}[2m]))', at)
    except Exception:  # noqa: BLE001 - une base indisponible : pas d'icône
        return {}
    for r in rows or []:
        m = r.get("metric") if isinstance(r, dict) else None
        if isinstance(m, dict) and m.get("client") and m.get("interface") and m.get("type", "wifi") == "wifi":
            links.setdefault(m["client"], {"interfaces": {}})["interfaces"][m["interface"]] = {"type": "wifi"}
    try:
        rows = _query(vm, "max by (client, interface, ssid, bssid) (last_over_time(syntraf_client_wifi_signal_dbm[2m]))", at)
    except Exception:  # noqa: BLE001 - le Wi-Fi reste connu, sans son signal
        rows = []
    for r in rows or []:
        m = r.get("metric") if isinstance(r, dict) else None
        value = r.get("value") if isinstance(r, dict) else None
        dbm = _finite(value[1]) if isinstance(value, list) and len(value) > 1 else None
        if not isinstance(m, dict) or dbm is None:
            continue
        i = links.get(m.get("client"), {}).get("interfaces", {}).get(m.get("interface"))
        if i is not None and dbm < (i.get("wifi") or {}).get("signal_dbm", float("inf")):  # changement de borne : le pire
            i["wifi"] = {"ssid": m.get("ssid") or None, "bssid": m.get("bssid") or None, "signal_dbm": dbm}
    return {uid: s for uid, link in links.items() if (s := st_link.wifi_summary(link))}


def read_alerts(vm, at):
    """Alertes hors baseline ouvertes à cet instant : [{CLIENT, SERVER, MESH_GROUP, METRIC}]."""
    try:
        result = _query(vm, "max by (MESH_GROUP, CLIENT, SERVER, METRIC) "
                            "(max_over_time(SYNTRAF_BASELINE_ALERT[2m])) > 0", at)
    except Exception:  # noqa: BLE001
        return []
    keys = ("CLIENT", "SERVER", "MESH_GROUP", "METRIC")
    return [{k: (r.get("metric") or {}).get(k) for k in keys} for r in result or []]


def _label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


TIMELINE = {  # pire valeur de tous les flux, par pas
    "loss": "max(avg_over_time(SYNTRAF_RX_PCT_LOSS{sel}[{w}s]))",
    "jitter": "max(avg_over_time(SYNTRAF_RX_JITTER{sel}[{w}s]))",
    "mos": "min(avg_over_time(SYNTRAF_RX_MOS{sel}[{w}s]))",
    "rtt": "max(avg_over_time(SYNTRAF_LATENCY_RTT_MS[{w}s]))",  # sans mesh group dans ses étiquettes
    "ooo": "max(avg_over_time(SYNTRAF_RX_PCT_OUT_OF_ORDER{sel}[{w}s]))",
    "owd": 'max(avg_over_time({__name__=~"SYNTRAF_LATENCY_OWD_FWD_MS|SYNTRAF_LATENCY_OWD_REV_MS"}[{w}s]))',
    "alerts": "count(max_over_time(SYNTRAF_BASELINE_ALERT{sel}[{w}s]) > 0)",
}


def timeline(vm, start, end, step, mesh_group=None):
    """Frise de start à end : pour chaque pas, le pire état (perte, gigue, MOS, RTT, hors d'ordre) et le nombre
    d'alertes ouvertes."""
    start, end, step = int(start), int(end), max(int(step), 1)
    ts = list(range(start, end + 1, step))
    sel = f'{{MESH_GROUP="{_label(mesh_group)}"}}' if mesh_group else ""
    out = {"t": ts, "grade": {}}
    for kind, tmpl in TIMELINE.items():
        values = {}
        try:
            result = vm.query_range(tmpl.replace("{sel}", sel).replace("{w}", str(max(step, 60))), start, end, step)
        except Exception:  # noqa: BLE001
            result = []
        for serie in result or []:
            for t, v in serie.get("values", []):
                try:
                    values[int(float(t))] = float(v)
                except (TypeError, ValueError):
                    continue
        if kind == "alerts":
            out[kind] = [int(values.get(t, 0)) for t in ts]
        else:
            out[kind] = [values.get(t) for t in ts]
            out["grade"][kind] = [grade(kind, v) for v in out[kind]]
    return out


def _worst(values, kind):
    values = [v for v in values if v is not None]
    if not values:
        return None
    return min(values) if kind == "mos" else max(values)


def flow_paths(generated, networks, vpn_nets=(), vpn_clients=(), full_tunnel=False):
    """{(émetteur, récepteur, mesh group): {address, via}} d'après les connecteurs générés : l'adresse visée par le
    connecteur et son chemin (lib/st_addresses.classify) ; un connecteur --bidir (sonde derrière un NAT) porte aussi
    le sens inverse, par le même chemin."""
    from lib import st_addresses
    out = {}
    for cfg in (generated or {}).values():
        for c in ((cfg or {}).get("CONNECTORS") or {}).values():
            a, b, g = c.get("UID_CLIENT"), c.get("UID_SERVER"), c.get("MESH_GROUP")
            entry = {"address": c.get("DESTINATION_ADDRESS"),
                     "via": st_addresses.classify(c.get("DESTINATION_ADDRESS"), networks, vpn_nets,
                                                  a in vpn_clients, full_tunnel)}
            out[(a, b, g)] = entry
            if c.get("BIDIR"):
                out.setdefault((b, a, g), dict(entry))
    return out


def build(flows, clients, metrics, mesh_group=None, alerts=None, paths=None, disabled=None):
    """flows : flux attendus ({MESH_GROUP, CLIENT (émetteur), SERVER (récepteur)}) ; clients : état des sondes ;
    paths : chemin de chaque sens (flow_paths) ; disabled : mesures désactivées par sens
    (lib/st_disabled_flows.map_state) — un sens coupé sans flux attendu reste dessiné, sans mesure."""
    disabled = {k: v for k, v in (disabled or {}).items() if mesh_group in (None, "", k[0])}
    flows = [f for f in flows if mesh_group in (None, "", f.get("MESH_GROUP"))]
    known = {(f.get("MESH_GROUP"), f["CLIENT"], f["SERVER"]) for f in flows}
    flows = flows + [{"MESH_GROUP": g, "CLIENT": s, "SERVER": d} for g, s, d in sorted(disabled) if (g, s, d) not in known]
    pairs = {}
    for f in flows:
        a, b, g = f["CLIENT"], f["SERVER"], f.get("MESH_GROUP")
        key = (min(a, b), max(a, b), g)
        link = pairs.setdefault(key, {"a": key[0], "b": key[1], "mesh_group": g, "directions": []})
        if not any(d["from"] == a and d["to"] == b for d in link["directions"]):
            off = disabled.get((g, a, b))
            # UDP coupé (et appliqué) : les dernières valeurs encore dans la fenêtre sont périmées
            m = {} if off and "iperf3-udp" in off["tests"] and "iperf3-udp" not in off["pending"] else metrics
            # MTU du chemin : mesurée par l'écho, masquée quand l'écho du sens est coupé
            e = {} if off and "echo" in off["tests"] and "echo" not in off["pending"] else metrics
            pmtu = e.get("pmtu", {}).get((a, b, g))
            pmtu_age = e.get("pmtu_age", {}).get((a, b, g))
            d = {"from": a, "to": b, "disabled": off,
                 "loss_pct": m.get("loss", {}).get((a, b, g)),
                 "jitter_ms": m.get("jitter", {}).get((a, b, g)),
                 "mos": m.get("mos", {}).get((a, b, g)),
                 "ooo_pct": m.get("ooo", {}).get((a, b, g)),
                 "pmtu_bytes": int(pmtu) if pmtu is not None else None,
                 "pmtu_capped": pmtu is not None and (a, b, g) in e.get("pmtu_capped", {}),
                 # âge de la mesure : au-delà de st_pmtu.STALE_AFTER_S, la valeur gardée n'est plus récente
                 "pmtu_age_s": int(pmtu_age) if pmtu is not None and pmtu_age is not None else None,
                 "pmtu_stale": pmtu is not None and pmtu_age is not None and pmtu_age > st_pmtu.STALE_AFTER_S,
                 # latence de ce sens (écho, horloge SYNTRAF) : avec sa marge (voir owd_grade)
                 "owd_ms": e.get("owd", {}).get((a, b)), "owd_err_ms": e.get("owd_err", {}).get((a, b)),
                 "owd_reliable": e.get("owd_reliable", {}).get((a, b))}
            # Qualité de CE sens (la carte dessine une flèche par sens) ; le RTT est celui de la paire
            d["grade"] = {"loss": grade("loss", d["loss_pct"]), "jitter": grade("jitter", d["jitter_ms"]),
                          "mos": grade("mos", d["mos"]), "ooo": grade("ooo", d["ooo_pct"]),
                          "owd": None}
            d["grade"]["owd"], d["owd_uncertain"] = owd_grade(d["owd_ms"], d["owd_err_ms"], d["owd_reliable"])
            path = (paths or {}).get((a, b, g)) or {}
            d["via"], d["address"] = path.get("via", "unknown"), path.get("address")
            link["directions"].append(d)
    links = []
    for link in pairs.values():
        d = link["directions"]
        rtt = metrics.get("rtt", {}).get((link["a"], link["b"]), metrics.get("rtt", {}).get((link["b"], link["a"])))
        link.update(loss_pct=_worst([x["loss_pct"] for x in d], "loss"),
                    jitter_ms=_worst([x["jitter_ms"] for x in d], "jitter"),
                    mos=_worst([x["mos"] for x in d], "mos"), ooo_pct=_worst([x["ooo_pct"] for x in d], "ooo"),
                    rtt_ms=rtt)
        link["grade"] = {"loss": grade("loss", link["loss_pct"]), "jitter": grade("jitter", link["jitter_ms"]),
                         "mos": grade("mos", link["mos"]), "rtt": grade("rtt", rtt),
                         "ooo": grade("ooo", link["ooo_pct"])}
        link["alerts"] = [f"{x.get('CLIENT')} → {x.get('SERVER')} {x.get('METRIC')}" for x in (alerts or [])
                          if x.get("MESH_GROUP") == link["mesh_group"] and {x.get("CLIENT"), x.get("SERVER")} == {link["a"], link["b"]}]
        links.append(link)
    used = {x for l in links for x in (l["a"], l["b"])}
    nodes = [{"id": c["uid"], "status": c.get("status", "UNKNOWN"), "behind_nat": bool(c.get("behind_nat")),
              "nat_declared": bool(c.get("nat_declared")),
              "mesh_groups": c.get("mesh_groups", []), "host": c.get("host"), "wifi": c.get("wifi")}
             for c in clients if mesh_group in (None, "") or c["uid"] in used]
    known = {n["id"] for n in nodes}
    nodes += [{"id": u, "status": "UNKNOWN", "behind_nat": False, "nat_declared": False, "mesh_groups": [], "host": None,
               "wifi": None}
              for u in sorted(used - known)]
    return {"nodes": nodes, "links": sorted(links, key=lambda l: (l["mesh_group"] or "", l["a"], l["b"])),
            "grades": {k: list(v) for k, v in GRADES.items()}}
