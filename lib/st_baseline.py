"""Baseline de chaque flux pour chaque métrique, et alertes quand une mesure en sort (dans le mauvais sens).

La norme d'un flux : médiane et écart robuste (MAD × 1.4826) de ses 7 derniers jours (moyennes de 5 min), insensibles
aux pannes passées ; par heure du jour dès 3 jours d'historique (une heure chargée ne se compare qu'aux mêmes heures).
Hors baseline : la moyenne des 5 dernières minutes s'écarte de la médiane, du côté du pire, de plus que
max(k × écart, marge minimale de la métrique) ; la marge évite qu'un flux toujours à 0 % de pertes alerte à 0,1 %.
Une alerte s'ouvre après OPEN_AFTER minutes hors baseline et se ferme après CLOSE_AFTER minutes franchement revenues
(à moins de la moitié du seuil) : pas de clignotement. Pas de norme (apprentissage) avant 24 h d'historique ; un
changement des paramètres du groupe (débit, taille de paquet, DSCP, intervalle) relance l'apprentissage.

Le silence (plus aucune mesure) n'est pas jugé ici : c'est une panne, signalée en absolu par les tableaux de bord et
par l'alerte de santé flow_no_data (lib/st_flow_watch.py).

Détecteurs interchangeables (DETECTORS) : un détecteur ne fait que fournir la norme d'une série ; le jugement, les
marges et les alertes sont communs. Un détecteur appris (ML) ne s'ajoute que s'il fait mieux que « robust » sur le banc
d'essai du lab (lab/bench_alerts.py : pannes injectées à des instants connus).

Points publiés : SYNTRAF_BASELINE{MESH_GROUP, CLIENT, SERVER, METRIC} = MEDIAN, LIMIT (seuil d'alerte), CURRENT, SCORE
(écart / seuil : au-delà de 1, hors baseline). Bibliothèque standard uniquement.
"""
import collections
import datetime as dt
import logging
import re
import secrets
import statistics
import threading
import time
import unicodedata

from lib import st_pmtu

log = logging.getLogger("syntraf." + __name__)

LEARN_S = 24 * 3600
SEASONAL_AFTER_S = 3 * 24 * 3600
MIN_BUCKET = 30
HISTORY_S = 7 * 24 * 3600
STEP_S = 300
RECENT_S = 300             # la mesure jugée : moyenne des 5 dernières minutes
EXCLUDE_S = 900            # l'historique s'arrête 15 min avant : une dérive en cours ne devient pas sa propre norme
DEFAULT_K = 4.0
OPEN_AFTER = 3
CLOSE_AFTER = 3
PERIOD_S = 60

Spec = collections.namedtuple("Spec", "name label unit metric worse abs_margin rel_margin keys window")
METRICS = {
    "loss": Spec("loss", "Loss", " %", "SYNTRAF_RX_PCT_LOSS", "up", 1.0, 0.0, "MESH_GROUP,CLIENT,SERVER", "5m"),
    "jitter": Spec("jitter", "Jitter", " ms", "SYNTRAF_RX_JITTER", "up", 2.0, 0.5, "MESH_GROUP,CLIENT,SERVER", "5m"),
    "rtt": Spec("rtt", "Round trip", " ms", "SYNTRAF_LATENCY_RTT_MS", "up", 10.0, 0.25, "MESH_GROUP,CLIENT,SERVER", "5m"),
    "mos": Spec("mos", "MOS", "", "SYNTRAF_RX_MOS", "down", 0.3, 0.0, "MESH_GROUP,CLIENT,SERVER", "5m"),
    # un point par test planifié : la norme est celle des tests précédents, la valeur jugée le dernier test
    "tcp": Spec("tcp", "TCP bitrate", " Mbit/s", "SYNTRAF_TCP_BITRATE_MBPS", "down", 0.0, 0.3,
                "MESH_GROUP,CLIENT,SERVER,DIRECTION,TEST", "2h"),
    # MTU du chemin (lib/st_pmtu.py) : un sondage toutes les 10 min ; un balayage faussé par les pertes n'est pas
    # publié (B423) et la dernière valeur reste jugée, comme sur la carte, pendant st_pmtu.KEEP_WINDOW (6 h) : une
    # alerte ouverte ne se ferme pas faute de mesure pendant un épisode de pertes (décision du 2026-12-16) ; une borne basse (champ CAPPED) n'est jamais jugée, mais reste dans l'historique (le retour d'une
    # paire NAT est plafonné tant qu'il vaut l'aller : sa baisse doit pouvoir alerter) ; le sens est SRC → DST ;
    # marge de 4 octets : 1500 → 1492 (PPPoE) alerte
    "mtu": Spec("mtu", "Path MTU", " B", "SYNTRAF_PMTU_BYTES", "down", 4.0, 0.0, "MESH_GROUP,SRC,DST",
                st_pmtu.KEEP_WINDOW),
    # Latence aller simple (lib/st_twamp.py, horloge SYNTRAF) : jugée contre le passé du même sens, un biais constant
    # d'horloge s'annule (pas besoin de OWD_RELIABLE) ; mêmes marges que le RTT. Aller : SERVER → CLIENT.
    "owd_fwd": Spec("owd_fwd", "One-way delay", " ms", "SYNTRAF_LATENCY_OWD_FWD_MS", "up", 10.0, 0.25,
                    "MESH_GROUP,CLIENT,SERVER", "5m"),
    "owd_rev": Spec("owd_rev", "One-way delay", " ms", "SYNTRAF_LATENCY_OWD_REV_MS", "up", 10.0, 0.25,
                    "MESH_GROUP,CLIENT,SERVER", "5m"),
}
# Métriques dont les étiquettes de flux ne sont pas CLIENT (émetteur) / SERVER (récepteur) : leur correspondance,
# pour l'affichage des alertes et les fenêtres de maintenance
FLOW_LABELS = {"mtu": ("SRC", "DST"), "owd_fwd": ("SERVER", "CLIENT")}
# Latence d'un sens : seuls les points dont la marge d'erreur ne dépasse pas la marge de l'alerte sont jugés (une
# correction d'horloge plus grande que la marge pourrait à elle seule ouvrir une alerte) ; sous-requête pour garder
# le filtre dans la fenêtre
OWD_ALERT_MAX_ERR_MS = 10.0
GUARDS = {"owd_fwd": f"SYNTRAF_LATENCY_OWD_ERR_MS <= {OWD_ALERT_MAX_ERR_MS:g}",
          "owd_rev": f"SYNTRAF_LATENCY_OWD_ERR_MS <= {OWD_ALERT_MAX_ERR_MS:g}"}
GUARD_RESOLUTION = "30s"


def _range(spec, window):
    """Sélecteur de plage de la métrique d'une alerte, filtré par sa garde s'il y en a une."""
    guard = GUARDS.get(spec.name)
    if guard is None:
        return f"{spec.metric}[{window}]"
    return f"({spec.metric} and {guard})[{window}:{GUARD_RESOLUTION}]"
FRAGMENTATION_HEADERS = 28   # en-têtes IPv4 + UDP : paquet IP = PACKET_SIZE (charge UDP d'iperf3) + 28
FRAGMENTATION_MAX = 1500     # au-delà, la MTU sondée plafonne : pas de jugement

Baseline = collections.namedtuple("Baseline", "median spread n seasonal")


class Verdict(collections.namedtuple("Verdict", "anomalous score explanation current median limit")):
    __slots__ = ()

    def __new__(cls, anomalous, score, explanation, current=None, median=None, limit=None):
        return super().__new__(cls, anomalous, score, explanation, current, median, limit)


def robust(values):
    """(médiane, écart robuste) : MAD × 1.4826, l'écart-type d'une loi normale, mais insensible aux valeurs aberrantes."""
    values = list(values)
    median = statistics.median(values)
    return median, 1.4826 * statistics.median(abs(v - median) for v in values)


def since(points, t):
    return [(ts, v) for ts, v in points if ts >= t]


class RobustDetector:
    name = "robust"

    def baseline(self, points, now):
        if not points or now - points[0][0] < LEARN_S:
            return None
        values, seasonal = [v for _, v in points], False
        if now - points[0][0] >= SEASONAL_AFTER_S:
            hour = dt.datetime.fromtimestamp(now).hour
            bucket = [v for ts, v in points if dt.datetime.fromtimestamp(ts).hour == hour]
            if len(bucket) >= MIN_BUCKET:
                values, seasonal = bucket, True
        median, spread = robust(values)
        return Baseline(median, spread, len(values), seasonal)


DETECTORS = {"robust": RobustDetector}


def detector(name):
    return DETECTORS[name]()


def _fmt(v):
    return f"{v:.2f}".rstrip("0").rstrip(".") if abs(v) < 100 else f"{v:.0f}"


def judge(spec, base, current, k=DEFAULT_K, margin=None):
    """margin : marge minimale réglée (Server › Global) ; pour le débit TCP, en % de la norme."""
    sign = 1 if spec.worse == "up" else -1
    deviation = (current - base.median) * sign
    if margin is None:
        margin = max(spec.abs_margin, spec.rel_margin * abs(base.median))
    elif spec.name == "tcp":
        margin = margin / 100.0 * abs(base.median)
    else:
        margin = max(margin, spec.rel_margin * abs(base.median))
    limit = max(k * base.spread, margin, 1e-9)
    score = deviation / limit
    label, now_v, usual = spec.label, f"{_fmt(current)}{spec.unit}", f"{_fmt(base.median)}{spec.unit}"
    edge = f"{_fmt(base.median + sign * limit)}{spec.unit}"
    # Phrases entières (l'interface les traduit telles quelles, valeurs comprises)
    if sign > 0 and base.seasonal:
        explanation = f"{label} {now_v} instead of {usual} usually at this hour (alert above {edge})"
    elif sign > 0:
        explanation = f"{label} {now_v} instead of {usual} usually (alert above {edge})"
    elif base.seasonal:
        explanation = f"{label} {now_v} instead of {usual} usually at this hour (alert below {edge})"
    else:
        explanation = f"{label} {now_v} instead of {usual} usually (alert below {edge})"
    return Verdict(deviation > limit, score, explanation, current, base.median, limit)


# fn(event, alert) à chaque ouverture (« open ») ou fermeture (« close ») d'une alerte, quel que soit le carnet (flux,
# santé, cibles) : courriels d'alerte (lib/st_herald.py). Appelée hors du verrou du carnet, avec une copie de l'alerte ;
# une exception est journalisée et n'empêche ni l'alerte ni les autres auditeurs. Les alertes reprises au démarrage
# (persist) ne sont pas annoncées.
ALERT_LISTENERS = []

# Identifiant d'une alerte ouverte (acquittement par l'API) : une alerte qui se rouvre plus tard en reçoit un nouveau
_ID_RE = re.compile(r"[0-9a-f]{16}")


def _new_id():
    return secrets.token_hex(8)


def _ack_ok(ack):
    """Acquittement compris : un dict avec qui (texte non vide). Un autre (fichier abîmé ou édité) vaut « aucun »."""
    return isinstance(ack, dict) and isinstance(ack.get("by"), str) and bool(ack["by"])


def acked(alert):
    """L'alerte est-elle acquittée ? (le même critère partout : page, métriques, résumé)"""
    return _ack_ok(alert.get("ack"))


def _time_ok(t):
    """Heure Unix plausible ; des comparaisons seulement (un entier immense ferait lever math.isfinite), NaN et
    l'infini refusés (ils rendraient la réponse de l'API illisible pour le navigateur)."""
    return isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= t < 1e11


def _restored_fields_ok(alert):
    """Champs d'une alerte reprise dont dépendent l'évaluation, la page Alertes et /metrics."""
    score = alert.get("score")
    return (_time_ok(alert.get("opened_at")) and _time_ok(alert.get("last_at"))
            and isinstance(score, (int, float)) and not isinstance(score, bool) and -1e9 < score < 1e9
            and isinstance(alert.get("explanation"), str))


def _restored_ack(ack):
    """Acquittement relu du fichier des alertes ouvertes, peut-être édité : nettoyé, ou None s'il n'est pas compris
    (un substitut isolé ferait échouer chaque écriture suivante du fichier)."""
    # auteur illisible (substitut, contrôle, texte inversé, espaces autour, rien de visible) : abandonné plutôt
    # qu'affiché autrement ; un nom de compte ou de jeton est fait de lettres, chiffres et ponctuation
    if not _ack_ok(ack) or len(ack["by"]) > 100 or " ".join(_visible_only(ack["by"]).split()) != ack["by"] \
            or not any(unicodedata.category(c)[0] in "LNPS" for c in ack["by"]):
        return None
    at = ack.get("at")
    try:
        comment = ack_comment(ack.get("comment")) if isinstance(ack.get("comment"), str) else ""
    except ValueError:
        comment = ""
    ok = _time_ok(at)
    return {"by": ack["by"], "at": at if ok else None,
            "comment": comment}


def _announce(emitted):
    for event, alert in emitted:
        for listener in list(ALERT_LISTENERS):
            try:
                listener(event, dict(alert))
            except Exception as exc:  # noqa: BLE001 - un auditeur en panne ne gêne pas les alertes
                log.warning(f"ALERT LISTENER FAILED: {type(exc).__name__}:{exc}")


class AlertBook:
    """État des alertes, avec hystérésis : ouverte après open_after jugements hors baseline de suite, fermée après
    close_after jugements franchement revenus (score < 0.5)."""

    def __init__(self, open_after=OPEN_AFTER, close_after=CLOSE_AFTER, keep=200, per_result=False):
        self.open_after, self.close_after = open_after, close_after
        # jugé à chaque résultat (cibles externes, toutes les 1 min à 1 h) plutôt qu'une fois par minute : la page
        # Alertes compte alors en résultats, pas en minutes
        self.per_result = per_result
        self.state, self._open, self._recent = {}, {}, collections.deque(maxlen=keep)
        self.lock = threading.Lock()
        self._history, self._name = None, ""
        # Écritures sur disque hors du verrou du carnet (GET /api/v1/alerts et /metrics le prennent dans la boucle du
        # serveur web) : les refermées attendent dans _pending ; _flush les écrit, puis l'état des ouvertes du moment
        self._pending, self._write_lock = [], threading.Lock()

    def persist(self, history, name):
        """Garde les alertes sur disque (lib/st_alert_history.py) : chaque alerte refermée est ajoutée à
        l'historique, et les ouvertes reprennent au redémarrage avec leur heure d'ouverture (un flux qui n'existe
        plus les referme à la première évaluation, par forget). Les refermées récentes sont relues de l'historique.
        Une seule fois : le serveur l'appelle depuis sa boucle principale, et recharger remettrait à zéro le retour à
        la normale des alertes reprises (elles ne se refermeraient jamais)."""
        if self._history is not None:
            return
        restored = history.load_open(name)
        recent = history.query(limit=self._recent.maxlen or 200, book=name)
        with self.lock:
            self._history, self._name = history, name
            for alert in restored:
                key = alert["key"]
                # B213 : une clé mal formée (fichier abîmé ou édité) est ignorée au lieu de lever à chaque démarrage
                if not isinstance(key, list) or not key or not all(isinstance(k, (str, int, float)) for k in key):
                    log.warning(f"OPEN ALERT IGNORED, KEY NOT UNDERSTOOD: {repr(key)[:200]}")
                    continue
                try:
                    if not _restored_fields_ok(alert):
                        raise ValueError("opened_at, last_at, score or explanation not understood")
                    key, state = tuple(key), {"bad": self.open_after, "good": 0}
                    # retour à la normale repris à 0 ; une alerte d'une version sans identifiant en reçoit un
                    kept = dict(alert, closing=self._closing(state),
                                id=alert["id"] if _ID_RE.fullmatch(str(alert.get("id", ""))) else _new_id())
                    if "ack" in alert:
                        ack = _restored_ack(alert["ack"])
                        if ack is None:
                            log.warning(f"ACKNOWLEDGEMENT IGNORED, NOT UNDERSTOOD: {str(alert['ack'])[:200]}")
                            del kept["ack"]
                        else:
                            kept["ack"] = ack
                except Exception as exc:  # noqa: BLE001 - une alerte illisible n'arrête pas la reprise des autres
                    log.warning(f"OPEN ALERT IGNORED, NOT UNDERSTOOD: id {str(alert.get('id'))[:40]}, key "
                                f"{repr(key)[:200]}: {type(exc).__name__}: {str(exc)[:200]}")
                    continue
                self.state[key], self._open[key] = state, kept
            self._recent.clear()
            self._recent.extend(recent)
        if restored:
            self._flush()   # identifiants donnés aux reprises, acquittements nettoyés : les mêmes au prochain démarrage

    def _closed(self, alert):
        """Sous le verrou : l'alerte refermée rejoint les récentes et attend d'être écrite dans l'historique."""
        self._recent.appendleft(alert)
        if self._history is not None:
            self._pending.append(dict(alert, BOOK=self._name))

    def _flush(self):
        """Hors du verrou du carnet. Sous le verrou d'écriture : les refermées en attente dans l'historique, puis les
        ouvertes telles qu'elles sont à cet instant. Celui qui écrit le fichier des ouvertes a donc toujours écrit
        avant lui les refermées qui n'y sont plus : un arrêt du serveur entre deux écritures ne perd aucune alerte."""
        if self._history is None:
            return
        with self._write_lock:
            with self.lock:
                closed, self._pending = self._pending, []
                alerts = [dict(a) for a in self._open.values()]
            for alert in closed:
                try:
                    self._history.append(alert)
                except Exception as exc:  # noqa: BLE001 - l'historique ne doit jamais arrêter les alertes
                    log.warning(f"ALERT HISTORY NOT WRITTEN: {type(exc).__name__}: {exc}")
            try:
                self._history.save_open(self._name, alerts)
            except Exception as exc:  # noqa: BLE001
                log.warning(f"OPEN ALERTS NOT SAVED: {type(exc).__name__}: {exc}")

    def update(self, key, verdict, now, info=None):
        with self.lock:
            st = self.state.setdefault(key, {"bad": 0, "good": 0})
            if verdict.anomalous:
                st["bad"], st["good"] = st["bad"] + 1, 0
            else:
                st["bad"] = 0
                st["good"] = st["good"] + 1 if verdict.score < 0.5 else 0
            alert, events, emitted = self._open.get(key), [], []
            if alert is not None:
                alert.update(last_at=now, explanation=verdict.explanation if verdict.anomalous else alert["explanation"],
                             score=round(max(alert["score"], verdict.score), 2), closing=self._closing(st),
                             judged_at=now)
                if st["good"] >= self.close_after:
                    alert["closed_at"] = now
                    alert.pop("closing", None)
                    alert.pop("judged_at", None)
                    self._closed(self._open.pop(key))
                    events.append("close")
                    emitted.append(("close", dict(alert)))
            elif st["bad"] >= self.open_after:
                self._open[key] = dict(info or {}, key=list(key), id=_new_id(), opened_at=now, last_at=now, closed_at=None,
                                       explanation=verdict.explanation, score=round(verdict.score, 2),
                                       closing=self._closing(st), judged_at=now)
                events.append("open")
                emitted.append(("open", dict(self._open[key])))
        if events:
            self._flush()
        _announce(emitted)
        return events

    def _closing(self, st):
        """Quand l'alerte se refermera (page Alertes) : dans in_min jugements si elle revient, sinon close_after
        jugements après son retour franc à la normale. Un jugement par minute, ou par résultat (per_result)."""
        unit = {"unit": "result"} if self.per_result else {}
        if st["good"]:
            return {"state": "recovering", "in_min": max(1, self.close_after - st["good"]), **unit}
        return {"state": "out", "after_min": self.close_after, **unit}

    def hint(self, key, closing, now=None):
        """Contrôle qu'on ne juge pas en ce moment (lib/st_baseline.evaluate_health) : ce qui refermera son alerte."""
        with self.lock:
            if key in self._open:
                self._open[key]["closing"] = closing
                if now is not None:
                    self._open[key]["judged_at"] = now

    def unjudged(self, now):
        """Fin d'une évaluation : une alerte ouverte que ce tour n'a ni jugée ni indiquée (maintenance, flux en
        apprentissage) garde son état ; la page le dit au lieu d'un retour à la normale figé."""
        with self.lock:
            for alert in self._open.values():
                if alert.get("judged_at") != now:
                    alert["closing"] = {"state": "unjudged", "why": "not_checked"}

    def forget(self, keys_alive):
        """Flux qui n'existent plus (groupe retiré) : leurs alertes se ferment."""
        emitted, write = [], False
        with self.lock:
            gone = [k for k in self._open if k not in keys_alive]
            for key in gone:
                alert = self._open.pop(key)
                alert["closed_at"] = alert["last_at"]
                alert.pop("closing", None)
                alert.pop("judged_at", None)
                self._closed(alert)
                emitted.append(("close", dict(alert)))
            # une fois par évaluation : la dernière activité des ouvertes (last_at) est gardée aussi (B212)
            write = bool(gone or self._open)
            for key in [k for k in self.state if k not in keys_alive]:
                del self.state[key]
        if write:
            self._flush()
        _announce(emitted)

    def _by_id(self, alert_id):
        return next((a for a in self._open.values() if a.get("id") == alert_id), None)

    def acknowledge(self, alert_id, by, now, comment=""):
        """« Vue, je m'en occupe » : l'alerte garde son cours (elle se referme toute seule) ; qui, quand, commentaire.
        None si elle n'est pas (ou plus) ouverte dans ce carnet. Déjà acquittée par quelqu'un d'autre : rien ne
        change, l'alerte est rendue avec l'acquittement en place (deux personnes qui cliquent en même temps)."""
        with self.lock:
            alert = self._by_id(alert_id)
            if alert is None:
                return None
            if acked(alert) and alert["ack"]["by"] != by:
                return dict(alert)
            alert["ack"] = {"by": by, "at": now, "comment": comment}
            alert = dict(alert)
        self._flush()
        return alert

    def unacknowledge(self, alert_id):
        """(alerte, True s'il y avait un acquittement) ; (None, False) si elle n'est pas (ou plus) ouverte."""
        with self.lock:
            alert = self._by_id(alert_id)
            if alert is None:
                return None, False
            had = alert.pop("ack", None) is not None
            alert = dict(alert)
        if had:
            self._flush()
        return alert, had

    def open_keys(self):
        with self.lock:
            return set(self._open)

    def open(self):
        with self.lock:
            return sorted((dict(a) for a in self._open.values()), key=lambda a: a["opened_at"], reverse=True)

    def recent(self, limit=50):
        with self.lock:
            return [dict(a) for a in list(self._recent)[:limit]]


# --------------------------------------------------------------------------------- lecture dans VictoriaMetrics

def _key(spec, metric):
    return tuple(metric.get(k, "") for k in spec.keys.split(",")) + (spec.name,)


def history(vm, spec, now):
    if spec.name == "mtu":  # un point toutes les 10 min : chaque pas de 5 min prend le dernier sondage de 10 min
        q = f"max by ({spec.keys}) (max_over_time({spec.metric}[{2 * STEP_S}s]))"
    elif spec.name != "tcp":
        q = f"avg by ({spec.keys}) (avg_over_time({_range(spec, f'{STEP_S}s')}))"
    else:
        q = f"last_over_time({spec.metric}[{STEP_S}s])"
    out = {}
    for serie in vm.query_range(q, now - HISTORY_S, now - EXCLUDE_S, STEP_S):
        pts = [(float(t), float(v)) for t, v in serie.get("values", [])]
        if spec.name == "tcp":  # un point par test, pas un par pas de requête
            pts = [p for i, p in enumerate(pts) if i == 0 or p[1] != pts[i - 1][1]]
        out[_key(spec, serie["metric"])] = pts
    return out


def current(vm, spec):
    if spec.name == "mtu":
        # sans les bornes basses (champ CAPPED = 1 ; CAPPED!="1" : sondes plus anciennes, qui l'écrivaient en étiquette)
        q = (f'max by ({spec.keys}) (last_over_time({spec.metric}{{CAPPED!="1"}}[{spec.window}]) '
             f'unless on (MESH_GROUP, SERVER, CLIENT, SRC, DST) (last_over_time(SYNTRAF_PMTU_CAPPED[{spec.window}]) == 1))')
    elif spec.name != "tcp":
        q = f"avg by ({spec.keys}) (avg_over_time({_range(spec, f'{RECENT_S}s')}))"
    else:
        q = f"last_over_time({spec.metric}[{spec.window}])"
    return {_key(spec, s["metric"]): float(s["value"][1]) for s in vm.query(q)}


def group_resets(vm, now):
    """Dernier changement des paramètres de chaque groupe (au plus 7 jours) : l'historique repart de là."""
    # Regroupé par groupe et par métrique avant de chercher un changement : le nombre de membres et de flux sont des
    # étiquettes, un nouveau membre crée de nouvelles séries sans qu'aucune valeur ne change
    names = '{__name__=~"SYNTRAF_GROUP_(BANDWIDTH_KBPS|PACKET_SIZE|DSCP|INTERVAL)"}'
    q = (f"max by (MESH_GROUP) (tlast_change_over_time((max by (MESH_GROUP, __name__) ({names}))"
         f"[{HISTORY_S}s:{STEP_S}s]))")
    try:
        return {s["metric"].get("MESH_GROUP"): float(s["value"][1]) for s in vm.query(q)}
    except Exception as exc:  # noqa: BLE001 - sans cette information, on garde tout l'historique
        log.debug(f"BASELINE: GROUP CHANGES NOT READ: {exc}")
        return {}


# Réglages (Server › Global, et sensibilité propre au profil d'un groupe) : clé → (spec, défaut)
MARGIN_KEYS = {"loss": "BASELINE_MARGIN_LOSS", "jitter": "BASELINE_MARGIN_JITTER", "rtt": "BASELINE_MARGIN_RTT",
               "mos": "BASELINE_MARGIN_MOS", "tcp": "BASELINE_MARGIN_TCP"}


def _number(value, default, low=None, high=None):
    try:
        v = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    if (low is not None and v < low) or (high is not None and v > high):
        return default
    return v


class Settings:
    def __init__(self, k=DEFAULT_K, margins=None, open_after=OPEN_AFTER, close_after=CLOSE_AFTER, k_by_group=None,
                 clock_offset_max_ms=None, clock_drift_max_ppm=None):
        from lib import st_clock
        self.k, self.margins = k, dict(margins or {})
        self.open_after, self.close_after = int(open_after), int(close_after)
        self.k_by_group = dict(k_by_group or {})
        self.clock_offset_max_ms = float(clock_offset_max_ms if clock_offset_max_ms is not None else st_clock.OFFSET_MAX_MS)
        self.clock_drift_max_ppm = float(clock_drift_max_ppm if clock_drift_max_ppm is not None else st_clock.DRIFT_MAX_PPM)

    @classmethod
    def from_config(cls, config):
        g = (config or {}).get("GLOBAL", {}) or {}
        k = _number(g.get("BASELINE_SENSITIVITY"), DEFAULT_K, 1, 10)
        margins = {}
        for metric, key in MARGIN_KEYS.items():
            if str(g.get(key, "") or "").strip():
                value = _number(g.get(key), None, 0, 100 if metric == "tcp" else None)
                if value is not None:
                    margins[metric] = value
        if "rtt" in margins:  # la latence d'un sens suit la marge réglée pour le RTT
            margins.setdefault("owd_fwd", margins["rtt"])
            margins.setdefault("owd_rev", margins["rtt"])
        profiles = {p.get("UID"): p for p in (config or {}).get("IPERF3_PROFILE", []) or []}
        k_by_group = {}
        for group in (config or {}).get("MESH_GROUP", []) or []:
            own = profiles.get(group.get("IPERF3_PROFILE"), {}).get("BASELINE_SENSITIVITY")
            if str(own or "").strip():
                k_by_group[group.get("UID")] = _number(own, k, 1, 10)
        from lib import st_clock
        return cls(k, margins, _number(g.get("BASELINE_OPEN_AFTER"), OPEN_AFTER, 1, 60),
                   _number(g.get("BASELINE_CLOSE_AFTER"), CLOSE_AFTER, 1, 60), k_by_group,
                   _number(g.get("CLOCK_OFFSET_MAX_MS"), st_clock.OFFSET_MAX_MS, 1, 3600000),
                   _number(g.get("CLOCK_DRIFT_MAX_PPM"), st_clock.DRIFT_MAX_PPM, 0.1, 10000))

    def k_for(self, group):
        return self.k_by_group.get(group, self.k)

    def margin(self, metric):
        return self.margins.get(metric, METRICS[metric].abs_margin if metric != "tcp" else
                                METRICS[metric].rel_margin * 100)


STATUS = {"watched": 0, "learning": 0, "in_maintenance": 0, "maintenance_windows": [], "evaluated_at": None, "detector": "robust", "sensitivity": DEFAULT_K}
BOOK = AlertBook()


OPEN_LISTENERS = []  # fn(info, now) appelée à l'ouverture d'une alerte de flux (ex. : trace du chemin, lib/st_paths.py)


def mtu_live_filter(config, generated, clients, now, grace_s=RECENT_S):
    """Prédicat (groupe, SRC, DST) → bool pour les alertes de MTU : la dernière valeur gardée six heures (st_pmtu.KEEP_WINDOW)
    ne sert que tant que ce sens est mesuré et que ses deux sondes sont là. Un sens que la config ne mesure plus, ou une
    sonde déconnectée depuis plus de grace_s (la fenêtre des autres métriques : 5 min), ferme l'alerte comme les autres
    métriques, qui n'ont plus de mesure. La maintenance garde son comportement (alerte en attente, evaluate)."""
    # le MTU se mesure par sens, comme st_twamp.targets : l'aller de chaque connecteur dont l'echo n'est pas coupé et qui a
    # une adresse ; le retour seulement par une paire NAT (BIDIR). iperf3 ne mesure pas le MTU : ses flux ne comptent pas
    directions = set()
    for node in (generated or {}).values():
        for e in ((node or {}).get("CONNECTORS") or {}).values():
            address = str(e.get("DESTINATION_ADDRESS") or "")
            if e.get("ECHO") is False or not address or address == "0.0.0.0":
                continue
            directions.add((e.get("MESH_GROUP"), e.get("UID_CLIENT"), e.get("UID_SERVER")))
            if e.get("BIDIR"):
                directions.add((e.get("MESH_GROUP"), e.get("UID_SERVER"), e.get("UID_CLIENT")))
    down = set()
    for uid, obj in (clients or {}).items():
        if getattr(obj, "status", None) == "CONNECTED":
            continue
        since = getattr(obj, "status_since", None)
        if not hasattr(since, "timestamp") or now - since.timestamp() >= grace_s:
            down.add(uid)

    def live(group, src, dst):
        return (group, src, dst) in directions and src not in down and dst not in down
    return live


def evaluate(vm, now=None, det=None, book=BOOK, k=None, specs=None, write=None, settings=None, maintenance=None,
             mtu_live=None):
    now = now if now is not None else time.time()
    det = det or RobustDetector()
    if settings is not None:  # délais réglés ; sinon ceux du carnet
        book.open_after, book.close_after = settings.open_after, settings.close_after
    settings = settings or Settings(k if k is not None else DEFAULT_K)
    resets = group_resets(vm, now)
    alive, watched, learning, points, paused = set(), 0, 0, [], 0

    def record(events, info, verdict, metric):
        for event in events:
            flow = f"{info.get('CLIENT')} → {info.get('SERVER')}"
            action = "OPENED" if event == "open" else "CLOSED"
            (log.warning if event == "open" else log.info)(
                f"ALERT {action}: {info.get('MESH_GROUP')} {flow} {info.get('LABEL', '').upper()}: {verdict.explanation}")
            # Repère sur les courbes de Grafana (annotation « Alertes »)
            points.append({"measurement": "SYNTRAF_ALERT", "time": dt.datetime.fromtimestamp(now, dt.timezone.utc),
                           "tags": {"ACTION": action, "MESH_GROUP": info.get("MESH_GROUP", ""),
                                    "METRIC": metric, "FLOW": flow, "SUMMARY": verdict.explanation[:200]},
                           "fields": {"EVENT": 1}})
            if event == "open":
                for listener in list(OPEN_LISTENERS):
                    try:
                        listener(dict(info), now)
                    except Exception as exc:  # noqa: BLE001 - un auditeur en panne ne gêne pas l'évaluation
                        log.warning(f"ALERT LISTENER FAILED: {type(exc).__name__}:{exc}")

    def flow_keys(spec_name, info_keys):
        src, dst = FLOW_LABELS.get(spec_name, ("CLIENT", "SERVER"))
        return dict(info_keys, CLIENT=info_keys.get(src), SERVER=info_keys.get(dst))

    evaluated = list(specs or METRICS.values())
    for spec in evaluated:
        hist, cur = history(vm, spec, now), current(vm, spec)
        for key, value in cur.items():
            info_keys = flow_keys(spec.name, dict(zip(spec.keys.split(","), key)))
            if spec.name == "mtu" and mtu_live is not None and not mtu_live(
                    info_keys.get("MESH_GROUP"), info_keys.get("CLIENT"), info_keys.get("SERVER")):
                continue  # paire retirée ou sonde absente : plus de mesure, l'alerte se ferme (forget)
            alive.add(key)
            if maintenance is not None and maintenance.covers_flow(info_keys.get("MESH_GROUP"), info_keys.get("CLIENT"),
                                                                   info_keys.get("SERVER")):
                paused += 1  # fenêtre de maintenance : pas d'alerte (l'état reste, sans nouveau jugement)
                continue
            pts = since(hist.get(key, []), resets.get(key[0], 0))
            base = det.baseline(pts, now)
            if base is None:
                learning += 1
                continue
            watched += 1
            verdict = judge(spec, base, value, settings.k_for(key[0]),
                            settings.margins.get(spec.name))
            info = dict(info_keys, METRIC=spec.name, LABEL=spec.label, KIND="baseline")
            record(book.update(key, verdict, now, info), info, verdict, spec.name)
            points.append({"measurement": "SYNTRAF_BASELINE", "time": dt.datetime.fromtimestamp(now, dt.timezone.utc),
                           "tags": {k2: v for k2, v in info.items() if k2 not in ("LABEL", "KIND")},
                           "fields": {"MEDIAN": base.median, "LIMIT": verdict.median + verdict.limit *
                                      (1 if spec.worse == "up" else -1), "CURRENT": value,
                                      "SCORE": round(verdict.score, 3),
                                      "ALERT": 1 if key in book.open_keys() else 0}})
    if any(spec.name == "mtu" for spec in evaluated):
        for key, verdict, info in fragmentation(vm, mtu_live):
            alive.add(key)
            if maintenance is not None and maintenance.covers_flow(info.get("MESH_GROUP"), info.get("CLIENT"),
                                                                   info.get("SERVER")):
                paused += 1
                continue
            record(book.update(key, verdict, now, info), info, verdict, "mtu_fragmentation")
    book.forget(alive)
    book.unjudged(now)
    STATUS.update(watched=watched, learning=learning, evaluated_at=now, detector=det.name, sensitivity=settings.k,
                  in_maintenance=paused,
                  maintenance_windows=maintenance.active_uids() if maintenance is not None else [])
    if write and points:
        write(points)
    return STATUS


def group_packet_sizes(vm):
    """{mesh group: taille de paquet en vigueur}. La taille est aussi une étiquette de SYNTRAF_GROUP_PACKET_SIZE :
    après un changement, l'ancienne série reste visible une heure à côté de la nouvelle ; seule compte la série
    publiée en dernier (pas la plus grande, qui jugerait une heure durant contre l'ancienne taille)."""
    def labels(s):  # last_over_time garde le nom de la métrique, tlast_over_time non (VictoriaMetrics)
        return tuple(sorted((k, v) for k, v in s["metric"].items() if k != "__name__"))
    when, value = {}, {}
    for s in vm.query("tlast_over_time(SYNTRAF_GROUP_PACKET_SIZE[1h])"):
        when[labels(s)] = float(s["value"][1])
    for s in vm.query("last_over_time(SYNTRAF_GROUP_PACKET_SIZE[1h])"):
        value[labels(s)] = float(s["value"][1])
    out, latest = {}, {}
    for labels, at in when.items():
        group = dict(labels).get("MESH_GROUP")
        if labels in value and at >= latest.get(group, float("-inf")):
            latest[group], out[group] = at, value[labels]
    return out


def fragmentation(vm, live=None):
    """Règle absolue (pas de baseline) : la MTU d'un sens (dernière valeur des 30 dernières minutes, borne basse
    exclue) est plus petite que les paquets IP des flux de son mesh group (PACKET_SIZE + 28) : ils sont fragmentés.
    [(clé, verdict, info)] pour chaque sens mesuré d'un groupe dont la taille de paquet est connue et ≤ 1500."""
    spec = METRICS["mtu"]
    try:
        sizes = group_packet_sizes(vm)
        cur = current(vm, spec)
    except Exception as exc:  # noqa: BLE001 - sans ces mesures, pas de jugement
        log.debug(f"FRAGMENTATION RULE NOT EVALUATED: {exc}")
        return []
    out = []
    for key, value in cur.items():
        info = dict(zip(spec.keys.split(","), key))
        size = sizes.get(info.get("MESH_GROUP"))
        if live is not None and not live(info.get("MESH_GROUP"), info.get("SRC"), info.get("DST")):
            continue
        if size is None or size + FRAGMENTATION_HEADERS > FRAGMENTATION_MAX:
            continue
        threshold = size + FRAGMENTATION_HEADERS
        bad = value < threshold
        v, g, t = _fmt(value), info.get("MESH_GROUP"), _fmt(threshold)
        if bad:  # phrase entière, sur une ligne : l'interface la traduit telle quelle, valeurs comprises
            explanation = f"Path MTU {v} B below the packets of mesh group {g} ({t} B): the measured flows are fragmented"
        else:
            explanation = f"Path MTU {v} B, packets of mesh group {g} {t} B"
        info.update(CLIENT=info.get("SRC"), SERVER=info.get("DST"), METRIC="mtu_fragmentation", LABEL="Path MTU",
                    KIND="absolute")
        out.append((key[:-1] + ("mtu_fragmentation",), Verdict(bad, 1.0 if bad else 0.0, explanation, value, None,
                                                               threshold), info))
    return out


# ------------------------------------------------------------------------------------- santé de SYNTRAF

PROBE_BACKLOG = 1000      # mesures en attente chez une sonde (elles n'arrivent plus au serveur)
DATABASE_BACKLOG = 10000  # points en attente d'écriture dans une base
SERVER_QUEUE = 10000      # mesures reçues que le serveur n'a pas encore transmises
HEALTH_BOOK = AlertBook()
# Cibles externes (lib/st_targets_server.py) : seuils fixes jugés à chaque résultat reçu
TARGET_BOOK = AlertBook(open_after=OPEN_AFTER, close_after=CLOSE_AFTER, per_result=True)


_PERSIST_TRIED = False


def persist_alerts(history=None):
    """Au démarrage du serveur : alertes gardées sur disque (historique, ouvertes reprises). Un disque illisible
    n'empêche pas les alertes de fonctionner en mémoire."""
    global _PERSIST_TRIED
    if _PERSIST_TRIED:
        return  # B213 : une seule tentative (appelé à chaque tour de la boucle principale)
    _PERSIST_TRIED = True
    from lib import st_alert_history
    try:
        history = history or st_alert_history.history()
    except Exception as exc:  # noqa: BLE001 - les alertes continuent en mémoire
        log.warning(f"ALERT HISTORY UNAVAILABLE, ALERTS KEPT IN MEMORY ONLY: {type(exc).__name__}: {exc}")
        return
    # un carnet illisible n'empêche pas la reprise des autres
    for book, name in ((BOOK, "flow"), (HEALTH_BOOK, "health"), (TARGET_BOOK, "targets")):
        try:
            book.persist(history, name)
        except Exception as exc:  # noqa: BLE001 - ce carnet continue en mémoire
            log.warning(f"ALERTS OF {name.upper()} KEPT IN MEMORY ONLY: {type(exc).__name__}: {str(exc)[:200]}")


def health_checks(snap, settings=None):
    """Contrôles absolus de l'outil lui-même (pas de baseline) : sondes déclarées déconnectées ou qui n'arrivent plus
    à envoyer leurs mesures, bases injoignables ou en retard, fils du serveur arrêtés, file du serveur qui gonfle."""
    out = []

    def check(metric, subject, bad, explanation):
        out.append({"metric": metric, "subject": subject, "anomalous": bool(bad), "explanation": explanation})
    for c in snap.get("clients", []):
        if not c.get("declared"):
            continue
        uid = c["uid"]
        since = c.get("status_since") or "?"
        check("probe_disconnected", uid, c.get("status") != "CONNECTED", f"Probe {uid} disconnected since {since}")
        backlog = c.get("metrics_buffer") or 0
        check("probe_backlog", uid, backlog > PROBE_BACKLOG,
              f"{backlog} measurements waiting on probe {uid} (they do not reach the server)")
        # Reçoit mais ses réponses ne reviennent pas (test d'accessibilité, lib/st_reach.py) : W34650, deux interfaces
        if c.get("status") == "CONNECTED":
            lost = c.get("reply_lost") or {}
            address = lost.get("address") or "?"
            others = ", ".join(a for a in c.get("addresses") or [] if a != address) or "?"
            text = f"Probe {uid} receives UDP on {address} but its replies do not come back: it probably answers by another interface ({others}); set its preferred address to the one its peers should use"
            check("probe_reply_lost", uid, bool(lost.get("services")), text)
        # Horloge (lib/st_clock.py) : mesurée tant que la sonde est connectée
        offset, drift = c.get("clock_offset_ms"), c.get("clock_drift_ppm")
        if c.get("status") == "CONNECTED" and offset is not None:
            from lib import st_clock
            limits = settings or Settings()
            gap = st_clock.human(offset / 1000)
            if offset > 0:
                text = f"Clock of probe {uid} is {gap} behind the server's"
            else:
                text = f"Clock of probe {uid} is {gap} ahead of the server's"
            check("probe_clock_offset", uid, abs(offset) > limits.clock_offset_max_ms, text)
            if drift is not None:
                per_day = st_clock.human(abs(drift) * 1e-6 * 86400)
                if drift > 0:
                    text = f"Clock of probe {uid} gains {per_day} per day ({drift} ppm): is time synchronization (NTP) running on it?"
                else:
                    text = f"Clock of probe {uid} loses {per_day} per day ({drift} ppm): is time synchronization (NTP) running on it?"
                # la dérive ne compte qu'au-delà de la moitié du seuil d'écart : un poste Windows synchronisé se recale
                # par à-coups (dérive mesurée +55 puis -15 ppm, écart 128 ms) et l'alerte battait (production)
                check("probe_clock_drift", uid, abs(drift) > limits.clock_drift_max_ppm
                      and abs(offset) > limits.clock_offset_max_ms / 2, text)
        # Pertes de mesure venues du poste lui-même (lib/st_local_loss.alerts), une alerte par cause, sur 10 min
        if c.get("status") == "CONNECTED":
            for metric, local in (c.get("local_loss_alerts") or {}).items():
                if local is not None:
                    check(metric, uid, local["anomalous"], local["explanation"])
    # Flux attendus sans aucune mesure (lib/st_flow_watch.py) : sujet « groupe:émetteur>récepteur »
    for f in snap.get("silent_flows", []):
        group, sender, receiver = f["MESH_GROUP"], f["CLIENT"], f["SERVER"]
        minutes = max(int(f.get("for_s") or 0) // 60, 1)
        text = f"No measurement of flow {sender} → {receiver} (mesh group {group}) for {minutes} min, while both probes are connected"
        out.append({"metric": "flow_no_data", "subject": f"{group}:{sender}>{receiver}", "anomalous": True,
                    "explanation": text, "client": sender, "server": receiver, "mesh_group": group})
    for d in snap.get("databases", []):
        uid = d["uid"]
        check("database_down", uid, d.get("status") != "ONLINE", f"Database {uid} unreachable")
        backlog = d.get("backlog") or 0
        check("database_backlog", uid, backlog > DATABASE_BACKLOG, f"{backlog} points waiting to be written to database {uid}")
    for t in snap.get("threads", []):
        name = t["name"]
        check("thread_dead", name, not t.get("alive"), f"Server thread {name} is not running")
    queue = snap.get("queue_length") or 0
    check("server_queue", "server", queue > SERVER_QUEUE, f"{queue} measurements received and not yet forwarded by the server")
    return out


def health_unknown(snap):
    """Contrôles qu'on ne peut pas juger maintenant : horloge et réponses d'une sonde déconnectée ou pas encore
    mesurée, flux encore dans son délai de grâce. Leur alerte ouverte reste en l'état au lieu de se refermer puis de
    se rouvrir (au redémarrage du serveur : deux courriels pour rien). (metric, subject)."""
    from lib.st_local_loss import LOCAL_ALERTS
    out = set()
    for c in snap.get("clients", []):
        if not c.get("declared"):
            continue
        uid, connected = c["uid"], c.get("status") == "CONNECTED"
        if not connected:
            out.add(("probe_reply_lost", uid))
        local = c.get("local_loss_alerts") or {}  # sonde ancienne, redémarrée (historique court), entre deux seuils
        out |= {(metric, uid) for metric in LOCAL_ALERTS if not connected or local.get(metric) is None}
        if not connected or c.get("clock_offset_ms") is None:
            out |= {("probe_clock_offset", uid), ("probe_clock_drift", uid)}
        elif c.get("clock_drift_ppm") is None:
            out.add(("probe_clock_drift", uid))
    for f in snap.get("unjudged_flows", []):
        out.add(("flow_no_data", f"{f['MESH_GROUP']}:{f['CLIENT']}>{f['SERVER']}"))
    return out


MIN_LOCAL_SPAN_S = 60  # = lib/st_local_loss.MIN_SPAN_S : en deçà, pas de statistiques pour juger


def _hint_unknown(snap, unknown, book, now=None):
    """Alertes ouvertes de contrôles qu'on ne juge pas maintenant (health_unknown) : ce qui les refermera. Pertes
    locales tenues par l'heure : vers local_loss_hold + close_after min s'il n'y a plus de rejet (lib/st_local_loss
    .hold_until) ; sonde déconnectée : elles restent en l'état jusqu'à son retour."""
    from lib.st_local_loss import LOCAL_ALERTS
    clients = {c.get("uid"): c for c in snap.get("clients", [])}
    for metric, subject in unknown:
        c = clients.get(subject) or {}
        fresh = int(((c.get("host") or {}).get("local_loss") or {}).get("span_s") or 0) >= MIN_LOCAL_SPAN_S
        if metric in LOCAL_ALERTS and c.get("status") == "CONNECTED" and fresh:
            until = (c.get("local_loss_hold") or {}).get(metric)
            closing = {"state": "held", "at": until + book.close_after * 60 if until is not None else None}
        elif c and c.get("status") != "CONNECTED":
            closing = {"state": "unjudged", "why": "disconnected"}
        else:
            closing = {"state": "unjudged", "why": "waiting"}
        book.hint(("SYNTRAF", subject, "", metric), closing, now)


def evaluate_health(snap, now=None, book=HEALTH_BOOK, write=None, settings=None, maintenance=None):
    now = now if now is not None else time.time()
    if settings is not None:
        book.open_after, book.close_after = settings.open_after, settings.close_after
    # Contrôles qu'on ne peut pas juger : leur alerte OUVERTE reste en l'état, sans limite de durée, jusqu'à ce qu'ils
    # soient jugés de nouveau ou que la sonde ou le flux quitte la configuration (une limite refermait puis rouvrait
    # l'alerte : B306). Sans alerte ouverte, rien n'est gardé : la série hors seuil repart de zéro au retour (B300).
    unknown = health_unknown(snap)
    alive = {("SYNTRAF", subject, "", metric) for metric, subject in unknown} & book.open_keys()
    _hint_unknown(snap, unknown, book, now)
    points = []
    when = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    # Fenêtres actives : zone « Maintenance » dans Grafana (un point par minute tant qu'elles durent)
    for w in (maintenance.windows if maintenance is not None else []):
        points.append({"measurement": "SYNTRAF_MAINTENANCE", "time": when, "fields": {"ACTIVE": 1},
                       "tags": {"UID": w.get("UID", ""), "TARGET_TYPE": w.get("TARGET_TYPE", ""),
                                "TARGET": w.get("TARGET", ""), "DESCRIPTION": str(w.get("DESCRIPTION", ""))[:100]}})
    for c in health_checks(snap, settings):
        key = ("SYNTRAF", c["subject"], "", c["metric"])
        alive.add(key)
        if maintenance is not None and c["metric"].startswith("probe_") and maintenance.covers_node(c["subject"]):
            continue  # sonde en maintenance : déconnexion attendue
        if maintenance is not None and c.get("client") and maintenance.covers_flow(c.get("mesh_group"), c["client"],
                                                                                     c.get("server")):
            continue  # flux d'une sonde ou d'un groupe en maintenance
        verdict = Verdict(c["anomalous"], 2.0 if c["anomalous"] else 0.0, c["explanation"])
        info = {"KIND": "health", "METRIC": c["metric"], "SUBJECT": c["subject"], "MESH_GROUP": "SYNTRAF",
                "CLIENT": c.get("client") or c["subject"], "SERVER": c.get("server") or ""}
        for event in book.update(key, verdict, now, info):
            action = "OPENED" if event == "open" else "CLOSED"
            (log.warning if event == "open" else log.info)(f"ALERT {action}: SYNTRAF {c['explanation']}")
            points.append({"measurement": "SYNTRAF_ALERT", "time": dt.datetime.fromtimestamp(now, dt.timezone.utc),
                           "tags": {"ACTION": action, "MESH_GROUP": "SYNTRAF", "METRIC": c["metric"],
                                    "FLOW": c["subject"], "SUMMARY": c["explanation"][:200]},
                           "fields": {"EVENT": 1}})
    book.forget(alive)
    book.unjudged(now)
    if write and points:
        write(points)


class HealthPublisher:
    """Une vérification par minute, avec l'état du serveur (sondes, bases, fils)."""

    def __init__(self, period_s=PERIOD_S):
        self.period_s, self.last, self.lock, self.running = period_s, None, threading.Lock(), False

    def maybe(self, state, conn_db, now=None):
        """Dans un fil à part : l'écriture des alertes dans une base lente ou arrêtée (délai de 10 s) ne retient pas
        le chien de garde."""
        now = now if now is not None else time.time()
        with self.lock:
            if self.running or (self.last is not None and now - self.last < self.period_s):
                return False
            self.last, self.running = now, True
        threading.Thread(target=self._run, args=(state, conn_db, now), name="HEALTH", daemon=True).start()
        return True

    def _run(self, state, conn_db, now):
        try:
            from lib.webui import st_status
            from lib.st_flow_catalog import _write
            from lib import st_maintenance
            evaluate_health(st_status.snapshot(state), now, settings=Settings.from_config(state.get("config")),
                            write=lambda pts: _write(pts, conn_db, "HEALTH_ALERTS"),
                            maintenance=st_maintenance.Maintenance(
                                st_maintenance.load(state.get("config_file_path")), now))
        except Exception as exc:  # noqa: BLE001 - jamais bloquant
            log.warning(f"SYNTRAF HEALTH NOT CHECKED: {type(exc).__name__}:{exc}")
        finally:
            with self.lock:
                self.running = False


HEALTH = HealthPublisher()


def summary(book=None, health_book=None, target_book=None):
    book = BOOK if book is None else book
    health_book = HEALTH_BOOK if health_book is None else health_book
    target_book = TARGET_BOOK if target_book is None else target_book
    alerts = sorted(health_book.open() + book.open() + target_book.open(), key=lambda a: a["opened_at"],
                    reverse=True)
    recent = sorted(health_book.recent() + book.recent() + target_book.recent(),
                    key=lambda a: a.get("closed_at") or 0, reverse=True)
    return {"open": alerts, "recent": recent[:50], "acknowledged": sum(1 for a in alerts if acked(a)), **STATUS}


ACK_COMMENT_MAX = 200
# Contrôles bidirectionnels (propriété Bidi_Control) : ils inverseraient l'affichage du texte qui suit
_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _visible_only(text):
    """Retire ce qui est dangereux, rien d'autre : contrôles (nul, échappements de terminal dans les journaux),
    substituts isolés (encodage impossible) et contrôles bidirectionnels (texte affiché inversé). Le commentaire est
    échappé partout où il s'affiche : émojis, drapeaux, sélecteurs, écritures du monde entier restent tels quels.
    (Un filtre plus fin des caractères invisibles a été essayé : chaque règle ouvrait un nouveau cas limite.)"""
    return "".join(c for c in text
                   if c.isspace() or not (unicodedata.category(c) in ("Cc", "Cs") or c in _BIDI_CONTROLS))


def ack_comment(comment):
    """Commentaire d'un acquittement : une ligne, sans espaces autour, ACK_COMMENT_MAX caractères au plus."""
    if comment is None:
        return ""
    if not isinstance(comment, str):
        raise ValueError("COMMENT must be text")
    text = " ".join(_visible_only(comment).split())
    if len(text) > ACK_COMMENT_MAX:
        raise ValueError(f"COMMENT: {ACK_COMMENT_MAX} characters at most")
    return text


def _books():
    return (BOOK, HEALTH_BOOK, TARGET_BOOK)


def acknowledge(alert_id, by, comment="", now=None):
    """Acquitte l'alerte ouverte alert_id, quel que soit son carnet ; None si elle n'est pas (ou plus) ouverte."""
    comment = ack_comment(comment)
    now = time.time() if now is None else now
    for book in _books():
        alert = book.acknowledge(alert_id, by, now, comment)
        if alert is not None:
            return alert
    return None


def unacknowledge(alert_id):
    """(alerte, True s'il y avait un acquittement) ; (None, False) si elle n'est pas (ou plus) ouverte."""
    for book in _books():
        alert, had = book.unacknowledge(alert_id)
        if alert is not None:
            return alert, had
    return None, False


class Publisher:
    """Une évaluation par minute, dans un fil à part (une base lente ne retarde pas le chien de garde)."""

    def __init__(self, period_s=PERIOD_S):
        self.period_s, self.last, self.lock, self.running = period_s, None, threading.Lock(), False

    config_path = None
    live = None

    def maybe(self, config, conn_db, now=None, config_path=None, live=None):
        """live : fonction sans argument rendant (configuration générée, sondes) pour les alertes de MTU (mtu_live_filter)."""
        now = now if now is not None else time.time()
        self.config_path = config_path or self.config_path
        self.live = live
        g = config.get("GLOBAL", {})
        if str(g.get("BASELINE", True)).lower() in ("false", "0", "no", "off"):
            return False
        with self.lock:
            if self.running or (self.last is not None and now - self.last < self.period_s):
                return False
            self.last, self.running = now, True
        threading.Thread(target=self._run, args=(config, conn_db), name="BASELINE", daemon=True).start()
        return True

    def _run(self, config, conn_db):
        try:
            dbs = [d for d in config.get("DATABASE", []) if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"]
            if not dbs:
                return
            from lib.st_vm_admin import VmAdmin
            from lib.st_flow_catalog import _write
            from lib import st_maintenance
            mtu_live = None
            if getattr(self, "live", None) is not None:
                try:
                    generated, clients = self.live()
                    mtu_live = mtu_live_filter(config, generated, clients, time.time())
                except Exception as exc:  # noqa: BLE001 - sans cette information, la valeur gardée sert comme avant
                    log.debug(f"BASELINE: MTU PAIRS NOT READ: {exc}")
            evaluate(VmAdmin(dbs[0]), settings=Settings.from_config(config),
                     write=lambda pts: _write(pts, conn_db, "BASELINE"),
                     maintenance=st_maintenance.Maintenance(st_maintenance.load(self.config_path), time.time()),
                     mtu_live=mtu_live)
        except Exception as exc:  # noqa: BLE001 - jamais bloquant
            log.warning(f"BASELINE NOT EVALUATED: {type(exc).__name__}:{exc}")
        finally:
            with self.lock:
                self.running = False


PUBLISHER = Publisher()
