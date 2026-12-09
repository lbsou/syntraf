"""Flux attendus dont aucune mesure n'arrive au serveur : alerte de santé « flow_no_data » (lib/st_baseline.py).

Une sonde dont iperf3 se tait envoie des points à 100 % de pertes (lib/st_outage.py) : les lignes de base les jugent.
Mais un flux attendu qui ne produit rien du tout (écouteur jamais lancé, lecteur bloqué, points perdus en route)
n'ouvrait aucune alerte : seulement du rouge dans les tableaux de bord.

Le serveur note l'heure du dernier point iperf3 (mesure SYNTRAF) reçu pour chaque sens (MESH_GROUP, CLIENT émetteur,
SERVER récepteur) ; un flux attendu (lib/st_flow_catalog.expected_flows) est muet quand rien n'est arrivé depuis
NO_DATA_S alors que ses deux sondes sont connectées depuis au moins NO_DATA_S, et qu'il est attendu depuis au moins
autant (un flux nouveau, une sonde qui vient de se connecter ou un serveur qui redémarre ont ce délai de grâce).
Une absence courte d'une sonde (moins de RECONNECT_GAP_S entre la dernière évaluation où elle était connectée et sa
reconnexion) ne relance pas ce délai : une sonde qui se reconnecte en boucle le relançait sans fin et aucun flux muet
n'était signalé tant que la boucle durait. L'état est en mémoire : après un redémarrage du serveur, le délai repart.
Bibliothèque standard uniquement.
"""
import threading
import time

NO_DATA_S = 600  # 10 min : plus long que le démarrage d'un écouteur et que les relances d'iperf3
RECONNECT_GAP_S = 180  # absence plus courte : même présence (la santé est évaluée toutes les 60 s)


class FlowWatch:
    def __init__(self):
        self._lock = threading.Lock()
        self._seen = {}            # (MESH_GROUP, CLIENT, SERVER) -> heure du dernier point reçu
        self._expected_since = {}  # même clé -> heure où le flux a été vu attendu pour la première fois
        self._present = {}         # sonde -> [heure de connexion annoncée, début de présence, dernière fois vue connectée]

    def _presence(self, connected_since, now):
        """{sonde: début de sa présence} : une reconnexion après une absence courte garde le début d'origine."""
        out = {}
        for uid, since in connected_since.items():
            seen = self._present.get(uid)
            if seen is None:
                seen = [since, since, now]
            elif since != seen[0]:  # reconnectée (ou heure corrigée)
                start = min(seen[1], since) if since - seen[2] <= RECONNECT_GAP_S else since
                seen = [since, start, now]
            else:
                seen[2] = now
            self._present[uid] = seen
            out[uid] = seen[1]
        for uid in [u for u, s in self._present.items() if now - s[2] > RECONNECT_GAP_S]:
            self._present.pop(uid)  # absente depuis longtemps : sa présence repartira de sa reconnexion
        return out

    def record(self, points, now=None):
        """Points d'une sonde (SAVE_METRIC) : seuls ceux d'iperf3 comptent."""
        now = time.time() if now is None else now
        keys = set()
        for p in points or []:
            if not isinstance(p, dict) or p.get("measurement") != "SYNTRAF":
                continue
            tags = p.get("tags") or {}
            keys.add((tags.get("MESH_GROUP"), tags.get("CLIENT"), tags.get("SERVER")))
        if keys:
            with self._lock:
                for k in keys:
                    self._seen[k] = now

    def silent(self, flows, connected_since, now=None, unjudged=None):
        """Flux muets : [{MESH_GROUP, CLIENT, SERVER, last_seen (ou None), for_s}]. connected_since : {uid: heure de
        connexion} des sondes connectées. unjudged (liste) : y ajoute les flux attendus qu'on ne peut pas encore juger
        (une sonde déconnectée, délai de grâce) ; leur alerte ouverte reste en l'état (redémarrage du serveur)."""
        now = time.time() if now is None else now
        out = []
        with self._lock:
            connected_since = self._presence(connected_since, now)
            wanted = {(f["MESH_GROUP"], f["CLIENT"], f["SERVER"]) for f in flows}
            for k in [k for k in self._expected_since if k not in wanted]:
                self._expected_since.pop(k)
            for k in sorted(wanted, key=lambda k: tuple(str(x) for x in k)):
                since = self._expected_since.setdefault(k, now)
                group, sender, receiver = k
                if sender not in connected_since or receiver not in connected_since:
                    if unjudged is not None:
                        unjudged.append({"MESH_GROUP": group, "CLIENT": sender, "SERVER": receiver})
                    continue
                start = max(since, connected_since[sender], connected_since[receiver])
                last = self._seen.get(k)
                quiet_from = max(start, last) if last is not None else start
                if (last is None or last < start) and now - start <= NO_DATA_S and unjudged is not None:
                    unjudged.append({"MESH_GROUP": group, "CLIENT": sender, "SERVER": receiver})
                if now - quiet_from > NO_DATA_S:
                    out.append({"MESH_GROUP": group, "CLIENT": sender, "SERVER": receiver, "last_seen": last,
                                "for_s": int(now - (last if last is not None else start))})
        return out

    def last_seen_towards(self, receiver):
        """{émetteur: heure du dernier point reçu} des flux mesurés par receiver (diagnostic, lib/st_diagnosis.py)."""
        with self._lock:
            out = {}
            for (_, sender, rcv), at in self._seen.items():
                if rcv == receiver:
                    out[sender] = max(at, out.get(sender, at))
            return out


WATCH = FlowWatch()


def silent_flows(state, now=None, unjudged=None):
    """Flux muets du serveur en service (pour l'instantané d'état, lib/webui/st_status.py)."""
    import datetime as dt
    from lib import st_flow_catalog
    flows = st_flow_catalog.expected_flows(state["config"], state.get("_dict_by_node_generated_config") or {})
    connected = {}
    for uid, obj in list((state.get("dict_of_clients") or {}).items()):
        if getattr(obj, "status", None) != "CONNECTED":
            continue
        since = getattr(obj, "status_since", None)
        connected[uid] = since.timestamp() if isinstance(since, dt.datetime) else 0.0
    return WATCH.silent(flows, connected, now, unjudged)
