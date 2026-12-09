"""Cibles externes côté serveur : listes envoyées aux sondes, résultats reçus, grille de l'interface, « run now ».

- tick (surveillance du serveur) : chaque sonde connectée qui annonce la capacité TARGETS reçoit l'action TARGETS
  (sa liste, lib/st_targets.payload_for) quand cette liste change ou quand la sonde s'est reconnectée. Une action à
  part plutôt que NEWCONFIG : elle atteint aussi une sonde sans flux iperf3 et ne régénère rien.
- receive (enregistrement des mesures) : les points SYNTRAF_TARGET d'une instance attribuée à la sonde qui les
  envoie sont gardés ; leur DETAIL (texte, jamais en base) est rangé avec le dernier résultat ; les autres sont
  rejetés.
- TargetStore : dernier résultat de chaque (instance, sonde), sur disque (<données>/targets.json).
- Alertes (judge_result) : chaque résultat est jugé contre les seuils de l'instance (lib/st_targets.judge) dans le
  carnet st_baseline.TARGET_BOOK (ouverte après 3 résultats hors seuil de suite, fermée après 3 bons) ; sonde en
  maintenance : pas de jugement ; à l'ouverture, trace du chemin de la sonde vers l'hôte de la cible (st_paths).

Bibliothèque standard uniquement.
"""
import atexit
import datetime
import json
import logging
import os
import threading
import time
import urllib.parse

from lib import st_targets
from lib.st_cc_commands import enqueue, replace_action

log = logging.getLogger("syntraf." + __name__)

SAVE_EVERY_S = 10.0
FORGET_EVERY_S = 60.0
SENT = {}            # sonde → (session, empreintes envoyées)
CONTEXT = {"config_path": None, "forgot": None, "forgot_at": 0.0}
_STORE = []


class TargetStore:
    def __init__(self, path):
        self.path, self.lock, self.results, self.saved_at = str(path), threading.RLock(), {}, 0.0
        self.dirty = False   # changements retenus par l'espacement des écritures
        try:
            with open(self.path, encoding="utf-8") as f:
                for key, value in json.load(f).items():
                    target, _, probe = key.partition("|")
                    if probe and isinstance(value, dict):
                        self.results[(target, probe)] = value
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError) as exc:
            log.warning(f"TARGET RESULTS {self.path} UNREADABLE, STARTING EMPTY: {type(exc).__name__}: {exc}")

    def _save(self, force=False):
        now = time.monotonic()
        if not force and now - self.saved_at < SAVE_EVERY_S:
            self.dirty = True
            return
        self.saved_at, self.dirty = now, True
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({f"{t}|{p}": v for (t, p), v in self.results.items()}, f)
            os.replace(tmp, self.path)
            self.dirty = False
        except OSError as exc:
            log.warning(f"TARGET RESULTS NOT SAVED: {exc}")

    def record(self, probe, target, type_name, fields, detail, at):
        with self.lock:
            first = (target, probe) not in self.results
            self.results[(target, probe)] = {"type": type_name, "fields": dict(fields), "detail": dict(detail or {}),
                                             "at": at}
            self._save(force=first)

    def flush(self):
        """À l'arrêt du serveur : écrit ce que l'espacement des écritures (SAVE_EVERY_S) a retenu, sinon la grille
        réaffiche après redémarrage un résultat plus ancien jusqu'à la passe suivante."""
        with self.lock:
            if self.dirty:
                self._save(force=True)

    def latest(self):
        with self.lock:
            return {k: dict(v) for k, v in self.results.items()}

    def drop(self, keys_alive):
        with self.lock:
            gone = [k for k in self.results if k not in keys_alive]
            for k in gone:
                del self.results[k]
            if gone:
                self._save(force=True)


def store():
    """Le magasin du serveur : <données>/targets.json."""
    if not _STORE:
        from lib.st_global import DefaultValues
        _STORE.append(TargetStore(os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "targets.json")))
        atexit.register(_STORE[0].flush)   # l'arrêt (signal → sys.exit) passe par atexit
    return _STORE[0]


# ------------------------------------------------------------------------------------------ configuration

def _targets(config):
    return [t for t in (config or {}).get("TARGET", []) or [] if isinstance(t, dict)]


def _valid(config):
    """{uid: instance} des instances valables de la configuration."""
    groups = {g.get("UID") for g in (config or {}).get("MESH_GROUP", []) or [] if isinstance(g, dict)}
    clients = {c.get("UID") for c in (config or {}).get("SERVER_CLIENT", []) or [] if isinstance(c, dict)}
    return {str(t["UID"]).strip(): t for t in _targets(config) if not st_targets.field_errors(t, groups, clients,
                                                                                         strict_refs=False)}


def _connected(client):
    return client is not None and getattr(client, "status", None) == "CONNECTED"


# ------------------------------------------------------------------------------------------------ réception

def _maintenance(now):
    from lib import st_maintenance
    return st_maintenance.Maintenance(st_maintenance.load(CONTEXT["config_path"]), now)


def _host(target):
    """Hôte à tracer pour une instance (None : pas d'hôte, comme MNAT ou un DNS sur le résolveur du système)."""
    type_def = st_targets.TYPES.get(str(target.get("TYPE", "")).upper())
    if type_def is None or not type_def.host_param:
        return None
    params = target.get("PARAMS") if isinstance(target.get("PARAMS"), dict) else {}
    value = params.get(type_def.host_param) or next(
        (p.default for p in type_def.params if p.name == type_def.host_param), None)
    if not value:
        return None
    if type_def.host_param == "URL":
        try:
            value = urllib.parse.urlsplit(str(value)).hostname
        except ValueError:
            return None
    return value if value and st_targets.HOST_RE.match(str(value)) else None


def _trace(path_store, probe, target_uid, target, info, now):
    from lib import st_paths
    host = _host(target)
    if not host or not st_paths.AUTO["enabled"]:
        return
    path_store = path_store or st_paths.store()
    key = ("target", probe, target_uid)
    with path_store.lock:
        if now - path_store.last_auto.get(key, -1e18) < st_paths.AUTO_COOLDOWN_S:
            return
        path_store.last_auto[key] = now
    path_store.request(probe, target_uid, "alert", now, alert=dict(info), address=host)


def judge_result(book, config, probe, target_uid, fields, now, maintenance=None, path_store=None):
    """Juge un résultat contre les seuils de l'instance ; renvoie les événements du carnet (open, close)."""
    from lib.st_baseline import Verdict
    target = _valid(config).get(target_uid)
    if target is None or (maintenance is not None and maintenance.covers_node(probe)):
        return []
    type_name = str(target["TYPE"]).upper()
    events = []
    failed = _number(fields.get("FAILED")) == 1
    for metric, (bad, explanation) in st_targets.judge(type_name, target.get("THRESHOLDS"), fields).items():
        if failed and metric != "FAILED":
            continue   # hôte injoignable : une alerte FAILED, pas aussi LOSS_PCT ou FAILED_PCT pour le même incident
        info = {"KIND": "target", "TARGET": target_uid, "TYPE": type_name, "SERVER": probe, "METRIC": metric}
        ev = book.update((target_uid, probe, metric), Verdict(bad, 1.0 if bad else 0.0, explanation), now, info)
        if "open" in ev:
            try:
                _trace(path_store, probe, target_uid, target, info, now)
            except Exception as exc:  # noqa: BLE001 - une trace ratée n'empêche pas l'alerte
                log.warning(f"PATH TO TARGET {target_uid} NOT REQUESTED: {type(exc).__name__}: {exc}")
        events += ev
    return events


MAX_DETAIL = 8192           # octets de DETAIL acceptés d'une sonde (au-delà : ignoré)
REFUSED_LOG_EVERY_S = 600   # points refusés : une ligne par sonde et instance, au plus toutes les 10 min
_REFUSED = {}               # (sonde, instance connue ou « * ») → [dernière ligne écrite, points refusés depuis]


MALFORMED = "#malformed"
_STORE_FAILED = [float("-inf")]   # dernière ligne écrite pour un échec du magasin de la grille


def _refused(reporter, target, now, known=(), why=None):
    """Une ligne par sonde et instance de la configuration ; toutes les valeurs inconnues (instance supprimée, valeur
    arbitraire d'une sonde) partagent une seule entrée, les points mal formés une autre : le dictionnaire reste borné
    par la configuration."""
    target = str(target)[:60]
    key = MALFORMED if why else (target if target in known else "*")
    entry = _REFUSED.setdefault((reporter, key), [None, 0])
    entry[1] += 1
    if entry[0] is None or now - entry[0] >= REFUSED_LOG_EVERY_S:
        reason = f"MALFORMED ({why})" if why else f"{target!r} NOT ASSIGNED"
        log.warning(f"TARGET RESULT FROM {reporter} IGNORED: {reason} ({entry[1]} point(s))")
        entry[0], entry[1] = now, 0


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _point_time(p, now):
    """Heure de début de la passe (champ time du point) ; l'heure de réception si elle manque, est illisible ou
    dans le futur. La grille date ainsi un résultat vidé de la file après une coupure à sa passe, pas à son arrivée."""
    t = p.get("time")
    try:
        if hasattr(t, "timestamp"):
            at = t.timestamp()
        elif isinstance(t, (int, float)):
            at = float(t)
        elif isinstance(t, str):
            at = datetime.datetime.fromisoformat(t).timestamp()
        else:
            return now
    except (TypeError, ValueError, OverflowError, OSError):
        return now
    return at if 0 < at <= now else now


def _detail(raw):
    """DETAIL d'une sonde (JSON) : {} s'il est trop long, illisible ou trop imbriqué."""
    if not isinstance(raw, str) or len(raw) > MAX_DETAIL:
        return {}
    try:
        detail = json.loads(raw or "{}")
    except Exception:  # noqa: BLE001 - RecursionError d'un tableau très imbriqué, entre autres
        return {}
    return detail if isinstance(detail, dict) else {}


def receive_safely(payload, config, reporter):
    """receive, sans jamais laisser passer les points SYNTRAF_TARGET non filtrés si elle échoue."""
    try:
        return receive(payload, config, reporter)
    except Exception as exc:  # noqa: BLE001
        log.warning(f"TARGET RESULTS NOT FILED: {type(exc).__name__}: {exc}")
        return [p for p in payload or [] if not (isinstance(p, dict) and p.get("measurement") == "SYNTRAF_TARGET")]


def receive(payload, config, reporter, target_store=None, book=None, maintenance=None, now=None, path_store=None):
    """Points reçus d'une sonde : ceux des cibles rangés (DETAIL retiré) et jugés ; ceux qui ne lui sont pas attribués
    rejetés."""
    now = now if now is not None else time.time()
    valid = None
    kept = []
    for p in payload or []:
        if not (isinstance(p, dict) and p.get("measurement") == "SYNTRAF_TARGET"):
            kept.append(p)
            continue
        if valid is None:
            valid = _valid(config)
        if not isinstance(p.get("tags") or {}, dict) or not isinstance(p.get("fields") or {}, dict):
            _refused(reporter, None, now, why="tags or fields not a table")   # n'écarte que ce point
            continue
        tags, fields = dict(p.get("tags") or {}), dict(p.get("fields") or {})
        target = valid.get(str(tags.get("TARGET", "")))
        if target is None or tags.get("SERVER") != reporter or tags.get("TYPE") != str(target["TYPE"]).upper() \
                or reporter not in st_targets.effective_probes(target, config):
            _refused(reporter, tags.get("TARGET"), now, valid)
            continue
        detail = _detail(fields.pop("DETAIL", "{}"))
        try:  # le magasin de la grille est un plus : la mesure va en base même s'il échoue
            (target_store or store()).record(reporter, tags["TARGET"], tags["TYPE"], fields, detail,
                                             _point_time(p, now))
        except Exception as exc:  # noqa: BLE001
            if now - _STORE_FAILED[0] >= REFUSED_LOG_EVERY_S:      # une ligne par 10 min, pas une par point
                _STORE_FAILED[0] = now
                log.warning(f"TARGET RESULT NOT STORED FOR THE GRID: {type(exc).__name__}: {exc}")
        try:
            if book is None:
                from lib.st_baseline import TARGET_BOOK as book
            if maintenance is None:
                maintenance = _maintenance(now)
            judge_result(book, config, reporter, tags["TARGET"], fields, now, maintenance, path_store)
        except Exception as exc:  # noqa: BLE001 - l'alerte est un plus : la mesure est gardée
            log.warning(f"TARGET RESULT NOT JUDGED: {type(exc).__name__}: {exc}")
        kept.append(dict(p, fields=fields))
    return kept


# ----------------------------------------------------------------------------------------- envoi aux sondes

def _cleanup(config, book, target_store, now, dict_of_clients=None):
    """Instances retirées, désactivées ou sondes qui n'en font plus partie : alertes refermées, résultats oubliés.
    Une sonde connectée qui ne peut plus exécuter le type (outil désinstallé) : ses alertes se referment aussi."""
    pairs, keys, skipped = set(), set(), set()
    for uid, t in _valid(config).items():
        if str(t.get("ENABLED", True)).lower() in ("false", "0", "no", "off"):
            continue
        type_name = str(t["TYPE"]).upper()
        metrics = ["FAILED"] + list(st_targets.TYPES[type_name].thresholds)
        for probe in st_targets.effective_probes(t, config):
            pairs.add((uid, probe))
            obj = (dict_of_clients or {}).get(probe)
            reason = _connected(obj) and st_targets.skip_reason(type_name, getattr(obj, "target_types", None),
                                                                getattr(obj, "platform", "") or "")
            if reason:
                skipped.add((uid, probe, reason, str(getattr(obj, "status_since", ""))))
                continue
            keys.update((uid, probe, m) for m in metrics)
    if skipped != CONTEXT.get("skipped"):  # diagnostic : ses alertes de cette instance se referment (forget)
        for uid, probe, reason, since in sorted(skipped - (CONTEXT.get("skipped") or set())):
            log.info(f"TARGET {uid}: CONNECTED PROBE {probe} LEFT OUT: {reason} (CONNECTED SINCE {since})")
        CONTEXT["skipped"] = skipped
    if target_store is not None:
        target_store.drop(pairs)
    if book is not None and (CONTEXT["forgot"] != keys or now - CONTEXT["forgot_at"] >= FORGET_EVERY_S
                             or any(k not in keys for k in book.open_keys())):
        book.forget(keys)
        CONTEXT["forgot"], CONTEXT["forgot_at"] = keys, now


def tick(config, dict_of_clients, commands, now=None, sent=None, book=None, target_store=None, config_path=None):
    """Envoie sa liste à chaque sonde connectée dont la liste ou la session a changé ; renvoie les UID servis.
    Avec book et target_store : referme les alertes et oublie les résultats des instances qui ne s'appliquent plus."""
    now = now if now is not None else time.time()
    if config_path:
        CONTEXT["config_path"] = config_path
    if book is not None or target_store is not None:
        _cleanup(config, book, target_store, now, dict_of_clients)
    sent = SENT if sent is None else sent
    served, plan = [], None
    for uid, client in sorted((dict_of_clients or {}).items()):
        if not _connected(client) or "TARGETS" not in (getattr(client, "capabilities", None) or ()):
            continue
        plan = st_targets.assignments(config or {}) if plan is None else plan   # une fois par tour
        items = st_targets.payload_for(uid, config, getattr(client, "target_types", None),
                                       getattr(client, "platform", None), plan)
        key = (str(getattr(client, "status_since", "")), tuple(i["FP"] for i in items))
        if sent.get(uid) == key:
            continue
        replace_action(commands, uid, {"ACTION": "TARGETS", "TARGETS": items})
        sent[uid] = key
        served.append(uid)
    return served


def run_now(config, uid, dict_of_clients, commands):
    """« Run now » : action TARGET_RUN aux sondes connectées qui exécutent cette instance ; renvoie leurs UID."""
    target = _valid(config).get(uid)
    if target is None:
        return []
    out = []
    for probe in st_targets.effective_probes(target, config):
        client = (dict_of_clients or {}).get(probe)
        if _connected(client) and "TARGETS" in (getattr(client, "capabilities", None) or ()) and not \
                st_targets.skip_reason(str(target["TYPE"]).upper(), getattr(client, "target_types", None),
                                       getattr(client, "platform", None)):
            enqueue(commands, probe, {"ACTION": "TARGET_RUN", "UID": uid})
            out.append(probe)
    return out


# ------------------------------------------------------------------------------------------------- grille

def _summary(target):
    type_def = st_targets.TYPES.get(str(target.get("TYPE", "")).upper())
    params = target.get("PARAMS") if isinstance(target.get("PARAMS"), dict) else {}
    if type_def is None:
        return ""
    if type_def.host_param:
        value = params.get(type_def.host_param) or next(
            (p.default for p in type_def.params if p.name == type_def.host_param), "") or ""
        port = params.get("PORT")
        return f"{value}:{port}" if port and type_def.name in ("TCP_CONNECT", "IPERF3", "STUN") else str(value)
    return type_def.label


def cell_state(type_name, thresholds, fields):
    if fields.get("FAILED"):
        return "failed"
    return "warn" if any(bad for bad, _ in st_targets.judge(type_name, thresholds, fields).values()) else "ok"


def grid(config, dict_of_clients, target_store=None):
    """Instances × sondes pour l'interface : état de chaque case (ok, warn, failed, skipped, pending, unassigned,
    disabled), valeur de la métrique principale, raison d'exclusion."""
    config = config or {}
    groups = {g.get("UID") for g in config.get("MESH_GROUP", []) or [] if isinstance(g, dict)}
    clients = sorted(c.get("UID") for c in config.get("SERVER_CLIENT", []) or [] if isinstance(c, dict)
                     and c.get("UID"))
    latest = (target_store or store()).latest()
    targets, cells = [], {}
    for t in sorted(_targets(config), key=lambda x: str(x.get("UID", ""))):
        uid = str(t.get("UID", "")).strip()
        errors = st_targets.field_errors(t, groups, set(clients), strict_refs=False)
        type_name = str(t.get("TYPE", "")).upper()
        enabled = str(t.get("ENABLED", True)).lower() not in ("false", "0", "no", "off")
        targets.append({"uid": uid, "type": type_name, "description": t.get("DESCRIPTION", ""),
                        "every": t.get("EVERY"), "synchronized": str(t.get("SYNCHRONIZED", False)).lower() in
                        ("true", "1", "yes", "on"), "enabled": enabled, "target": _summary(t),
                        "mesh_groups": st_targets._list(t.get("MESH_GROUP_UID_LIST")),
                        "clients": st_targets._list(t.get("CLIENT_UID_LIST")),
                        "main_metric": st_targets.TYPES[type_name].main_metric if type_name in st_targets.TYPES
                        else None, "error": errors or None, "no_probe": False, "warning": None})
        if errors:
            continue
        if type_name == "IPERF3":   # espacement vérifié à l'écriture ; des sondes ajoutées au groupe ensuite le cassent
            offsets, enough = st_targets.iperf3_offsets(t, config)
            if not enough:
                need = int(-(-len(offsets) * st_targets.pass_seconds(t) * 1.5 // 1))
                targets[-1]["warning"] = f"Too short for {len(offsets)} probes: at least {need} s"
        assigned = set(st_targets.effective_probes(t, config))
        targets[-1]["no_probe"] = not assigned   # sonde ou groupe supprimé : la cible ne tourne nulle part
        main = st_targets.TYPES[type_name].main_metric
        for probe in clients:
            key = f"{uid}|{probe}"
            if probe not in assigned:
                cells[key] = {"state": "unassigned"}
                continue
            if not enabled:
                cells[key] = {"state": "disabled"}
                continue
            client = (dict_of_clients or {}).get(probe)
            if _connected(client):
                reason = st_targets.skip_reason(type_name, getattr(client, "target_types", None),
                                                getattr(client, "platform", None))
                if reason:
                    cells[key] = {"state": "skipped", "reason": reason}
                    continue
            last = latest.get((uid, probe))
            if last is None:
                cells[key] = {"state": "pending"}
                continue
            fields = last.get("fields") or {}
            cells[key] = {"state": cell_state(type_name, t.get("THRESHOLDS"), fields), "value": fields.get(main),
                          "unit": st_targets.unit(main), "at": last.get("at"), "fields": fields,
                          "detail": last.get("detail") or {}}
    probes = [{"uid": c, "connected": _connected((dict_of_clients or {}).get(c)),
               "platform": getattr((dict_of_clients or {}).get(c), "platform", None)} for c in clients]
    return {"targets": targets, "probes": probes, "cells": cells}
