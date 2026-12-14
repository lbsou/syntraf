"""Auto-test du poste d'une sonde : le poste suit-il, sans le réseau ?

Demandé depuis la page de diagnostic (API POST /api/v1/clients/<uid>/host-selftest, débit et durée au choix). Le
serveur envoie l'action HOST_SELFTEST ; la sonde, dans un fil à part, lance iperf3 en boucle locale (serveur --one-off
sur 127.0.0.1, client UDP) au débit demandé (par défaut ce qu'elle reçoit de ses pairs × 1,5, au moins MIN_RATE), avec
leur taille de paquet la plus courante :
1. avec le tampon UDP par défaut du système ;
2. avec un tampon agrandi (-w), borné à ce que le système accorde vraiment (mesuré : setsockopt puis getsockopt ;
   Linux accorde 2 × rmem_max / wmem_max au plus) : au-delà, iperf3 échoue au lieu de se limiter
   (iperf_udp_buffercheck, IESETBUF2). Sautée quand la première passe n'a rien perdu : elle n'apprendrait rien.
Lecture : une perte en boucle locale ne doit rien au réseau ; si elle disparaît avec le tampon agrandi, c'est le
tampon de la socket ; sinon le poste ne suit pas (CPU). Les deux iperf3 tournent sur le même poste : le test est
plus exigeant que la réalité. La boucle locale ne passe ni par la carte ni par son pilote (le contrôle « Local
drops » du diagnostic les couvre, lib/st_local_loss.py).

Les pertes du poste viennent par rafales (le récepteur bloqué plus longtemps que tampon ÷ débit) : le détail seconde
par seconde, lu dans le JSON du serveur iperf3 (le récepteur), distingue des pertes réparties d'une rafale isolée.

Résultat : mesure SYNTRAF_HOST_SELFTEST{SERVER, CLIENT (la sonde elle-même), RUN_ID}, écrite dans la base ; le
serveur garde les demandes en cours et l'historique sur disque (<données>/host_selftests.json).
Sondes d'avant CAPABILITY_V2 : 30 s par passe au plus, pas d'arrêt, deux passes toujours, pas de détail par seconde.
Bibliothèque standard uniquement.
"""
import collections
import datetime as dt
import json
import logging
import math
import os
import random
import re
import socket
import subprocess
import threading
import time
import uuid

from lib import st_tcp_tests

log = logging.getLogger("syntraf." + __name__)

MIN_RATE = 10_000_000       # plancher du débit proposé
MIN_RATE_REQUEST = 100_000  # plus bas débit demandé à la main (ce que toutes les sondes acceptent)
MAX_RATE = 2_000_000_000
MARGIN = 1.5
DEFAULT_LENGTH = 1400
DURATION_S = 30             # par passe, par défaut
MIN_DURATION_S = 2
OLD_MAX_DURATION_S = 30     # ce qu'accepte une sonde sans CAPABILITY_V2
MAX_DURATION_S = 3600
BIG_BUFFER = 4 * 1024 * 1024
LOSS_OK_PCT = 0.1
RATE_OK_SHARE = 0.9         # en dessous de 90 % du débit demandé, le poste n'a pas su l'envoyer
SEND_SLACK_S = 180          # la commande peut partir vers la sonde jusque-là après la demande (sonde reconnectée)
PASS_SLACK_S = 45           # par passe : écoute du serveur iperf3 (5 s), délai du client (+20 s), fin (3 s), lecture (5 s),
#                             lancement des processus et marge
STOP_RESEND_S = 30          # arrêt renvoyé tant que la sonde n'a pas répondu (session tombée entre-temps)
MAX_EVENTS = 300            # secondes avec pertes détaillées par passe
KEEP_PER_PROBE = 50
KEEP_EVENTS = 10            # tests par sonde qui gardent leur détail par seconde (taille du fichier)
RETENTION_DAYS = 90
RUN_ID_RE = re.compile(r"[A-Za-z0-9]{1,40}")
CAPABILITY = "HOST_SELFTEST"  # annoncée par une sonde qui sait faire l'auto-test (lib/st_mesh.CLIENT_CAPABILITIES)
CAPABILITY_V2 = "HOST_SELFTEST_V2"  # durée jusqu'à MAX_DURATION_S, arrêt, seconde passe sautée, détail par seconde
# Champs gardés d'un résultat (une sonde authentifiée ne peut pas gonfler le carnet d'autre chose)
_PASS_FIELDS = ("PACKETS", "LOST", "LOSS_PCT", "BITRATE_MBPS", "CPU_LOCAL", "CPU_REMOTE", "FAILED", "RCVBUF_BYTES",
                "SECONDS", "LOSS_SECONDS", "WORST_SECOND_PCT", "LOSS_EVENTS_MORE", "PARTIAL")
FIELDS = frozenset(("RATE_MBPS", "LENGTH", "DURATION", "BUFFER_BYTES", "STOPPED", "BUSY", "BUSY_LEFT_S", "SKIPPED_BIG")
                   + _PASS_FIELDS + tuple(f"{k}_BIG" for k in _PASS_FIELDS))


def run_timeout(duration):
    """Fin au plus tard d'un auto-test, depuis la demande : départ de la commande, puis deux passes."""
    return SEND_SLACK_S + 2 * (int(duration) + PASS_SLACK_S)


# ------------------------------------------------------------------------------------------ plan (serveur)

def plan(generated, uid):
    """Débit et taille de paquet de l'auto-test : ce que la sonde reçoit (connecteurs de ses pairs vers elle, et ses
    propres connecteurs bidirectionnels), × MARGIN, entre MIN_RATE et MAX_RATE ; la taille la plus courante."""
    rate, sizes = 0.0, collections.Counter()
    for source, cfg in (generated or {}).items():
        for c in list(((cfg or {}).get("CONNECTORS") or {}).values()):
            if c.get("IPERF3") is False:
                continue
            if (source != uid and c.get("UID_SERVER") == uid) or (source == uid and c.get("BIDIR")):
                rate += st_tcp_tests.size_bps(c.get("BANDWIDTH")) or 0
                try:
                    sizes[int(c.get("PACKET_SIZE"))] += 1
                except (TypeError, ValueError):
                    pass
    rate = int(min(MAX_RATE, max(MIN_RATE, rate * MARGIN)))
    length = sizes.most_common(1)[0][0] if sizes else DEFAULT_LENGTH
    return {"RATE_BPS": rate, "LENGTH": length}


def new_command(p, duration=DURATION_S):
    return {"ACTION": "HOST_SELFTEST", "RUN_ID": uuid.uuid4().hex[:16], "RATE_BPS": int(p["RATE_BPS"]),
            "LENGTH": int(p["LENGTH"]), "DURATION": int(duration)}


def requested(params, proposed):
    """(débit en bit/s, durée en s) demandés ({RATE_MBPS, DURATION_S}, chacun facultatif), ou ValueError avec la
    raison. Sans valeur : le débit proposé (plan) et DURATION_S."""
    rate, duration = int(proposed), DURATION_S
    raw = params.get("RATE_MBPS")
    if raw not in (None, ""):
        try:
            mbps = float(raw) if not isinstance(raw, bool) else math.nan
        except (TypeError, ValueError):
            mbps = math.nan
        if not math.isfinite(mbps) or not MIN_RATE_REQUEST <= round(mbps * 1e6) <= MAX_RATE:
            raise ValueError(f"Bandwidth: {MIN_RATE_REQUEST / 1e6} to {MAX_RATE // 1_000_000} Mb/s")
        rate = int(round(mbps * 1e6))
    raw = params.get("DURATION_S")
    if raw not in (None, ""):
        try:
            seconds = float(raw) if not isinstance(raw, bool) else math.nan
        except (TypeError, ValueError):
            seconds = math.nan
        if not math.isfinite(seconds) or seconds != int(seconds) or not MIN_DURATION_S <= seconds <= MAX_DURATION_S:
            raise ValueError(f"Duration: {MIN_DURATION_S} to {MAX_DURATION_S} whole seconds per pass")
        duration = int(seconds)
    return rate, duration


# -------------------------------------------------------------------------------------- résultats (serveur)

def _events(value):
    """Secondes avec pertes [[décalage_s, perdus], …] envoyées par la sonde (chaîne JSON) ou relues du carnet (liste) ;
    [] si illisible."""
    try:
        ev = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return []
    if not isinstance(ev, list):
        return []
    ok = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)  # noqa: E731
    return [[int(e[0]), int(e[1])] for e in ev[:MAX_EVENTS] if isinstance(e, list) and len(e) == 2 and all(map(ok, e))]


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _clean_fields(fields):
    """Champs d'un résultat : ceux de FIELDS, nombres finis (reçus d'une sonde ou relus du carnet)."""
    return {k: v for k, v in fields.items() if k in FIELDS and _number(v)} if isinstance(fields, dict) else {}


def _measured(rec):
    """Le résultat porte-t-il une mesure (pas seulement « arrêté » ou « échoué ») ?"""
    f = rec.get("fields")
    return isinstance(f, dict) and any(k in f for k in ("LOSS_PCT", "SECONDS", "PACKETS"))


def _clean_row(r):
    """Ligne relue du carnet : types de ce que lisent le verdict, l'API et la page."""
    out = dict(r)
    for k in ("requested_at", "sent_at", "stop_sent_at", "finished_at", "received_at", "deadline", "prev_last_end",
              "rate_mbps", "length", "duration"):
        if k in out and not _number(out[k]):
            out[k] = None
    for k in ("requested_by", "status", "time"):
        if k in out and not isinstance(out[k], str):
            out[k] = None
    if "fields" in out:
        if isinstance(out["fields"], dict):
            out["fields"] = _clean_fields(out["fields"])
        else:  # sans champs : pas un résultat (status, overview le reconnaissent à un dict)
            del out["fields"]
    for k in ("events", "events_big"):
        if k in out:
            out[k] = _events(out[k])
    for k in ("stopping", "events_dropped"):
        if k in out:
            out[k] = out[k] is True
    return out


def _public(rec):
    return {k: v for k, v in rec.items() if k != "prev_last_end"} if rec else None


def _with_verdict(rec):
    rec = _public(rec)
    if rec and isinstance(rec.get("fields"), dict):
        rec["verdict"] = verdict(rec["fields"])
    return rec


class SelfTestStore:
    """Auto-tests en cours, fin du dernier trafic par sonde (mise de côté des compteurs, lib/st_local_loss) et
    historique ; gardés sur disque (JSON) quand path est donné."""

    def __init__(self, path=None, keep=KEEP_PER_PROBE, days=RETENTION_DAYS):
        self.path, self.keep, self.days = (str(path) if path else None), keep, days
        self.lock = threading.RLock()
        self.running, self.last_end, self.history = {}, {}, {}
        self.stopping = set()  # sondes avec un arrêt à transmettre : lu SANS verrou par next_stop (chaque échange)
        if self.path:
            self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except OSError:
            return
        except Exception:  # noqa: BLE001 - ValueError, RecursionError (imbrication) : illisible
            d = None
        try:
            if not isinstance(d, dict):
                raise ValueError("not a JSON object")
            self._adopt(d)
        except Exception as exc:  # noqa: BLE001 - forme inattendue : jamais d'exception hors du constructeur
            self.running, self.last_end, self.history, self.stopping = {}, {}, {}, set()
            aside = f"{self.path}.bad-{time.strftime('%Y%m%d-%H%M%S')}"
            try:  # mis de côté plutôt qu'écrasé à la prochaine écriture
                os.replace(self.path, aside)
                log.warning(f"HOST SELF-TESTS FILE UNREADABLE ({type(exc).__name__}): KEPT AS {aside}")
            except OSError as err:
                log.warning(f"HOST SELF-TESTS FILE UNREADABLE AND NOT MOVED: {err}")

    def _adopt(self, d):
        good = lambda r: (isinstance(r, dict) and isinstance(r.get("run_id"), str)  # noqa: E731
                          and RUN_ID_RE.fullmatch(r["run_id"]) is not None)
        running = {}
        for u, r in (d.get("running") or {}).items():
            if isinstance(u, str) and good(r) and _number(r.get("deadline")) and _number(r.get("requested_at")):
                running[u] = _clean_row(r)
        last_end = {u: float(t) for u, t in (d.get("last_end") or {}).items() if isinstance(u, str) and _number(t)}
        history = {}
        for u, rows in (d.get("history") or {}).items():
            if isinstance(u, str) and isinstance(rows, list):
                history[u] = [_clean_row(r) for r in rows if good(r)]
        self.running, self.last_end, self.history = running, last_end, history
        now = time.time()
        self._prune(now)
        # la file des commandes vit en mémoire : une demande pas encore partie est perdue avec l'ancien serveur ; un
        # arrêt déjà envoyé l'est peut-être aussi : il repartira (next_stop)
        for uid, rec in list(self.running.items()):
            if not rec.get("sent_at"):
                self._finish(uid, "timed_out", now, traffic=False)
            elif rec.get("stopping"):
                rec["stop_sent_at"] = None
                self.stopping.add(uid)

    def _save(self):
        if self.path:
            self._write(json.dumps({"running": self.running, "last_end": self.last_end, "history": self.history}))

    def _write(self, data):
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning(f"HOST SELF-TESTS NOT SAVED: {exc}")

    def _prune(self, now):
        """Rétention : RETENTION_DAYS jours, KEEP_PER_PROBE tests par sonde ; aussi pour une sonde retirée."""
        oldest = now - self.days * 86400
        for uid in list(self.history):
            rows = [r for r in self.history[uid]
                    if (r.get("finished_at") or r.get("requested_at") or r.get("received_at") or now) >= oldest]
            if not rows:
                del self.history[uid]
                continue
            rows = rows[-self.keep:]
            for r in rows[:-KEEP_EVENTS]:  # détail par seconde des derniers tests seulement
                if r.get("events") or r.get("events_big"):
                    r.update(events=[], events_big=[], events_dropped=True)
            self.history[uid] = rows

    def _append(self, uid, rec, now):
        self.history[uid] = self.history.get(uid, []) + [rec]
        self._prune(now)

    def _finish(self, uid, status, now, traffic=True):
        """Sort la demande en cours de uid vers l'historique. Sans trafic (jamais partie), la fin du dernier trafic
        redevient celle d'avant la demande."""
        rec = self.running.pop(uid)
        self.stopping.discard(uid)
        prev = rec.pop("prev_last_end", None)
        if not traffic:
            if prev is None:
                self.last_end.pop(uid, None)
            else:
                self.last_end[uid] = prev
        rec.update(status=status, finished_at=now)
        self._append(uid, rec, now)
        self._save()

    def _expire(self, uid, now):
        rec = self.running.get(uid)
        if rec and not rec.get("sent_at") and now - rec["requested_at"] > SEND_SLACK_S:
            self._finish(uid, "timed_out", now, traffic=False)  # jamais partie : la sonde est libre
        elif rec and now > rec["deadline"]:
            self._finish(uid, "stopped" if rec.get("stopping") else "timed_out", now, traffic=bool(rec.get("sent_at")))

    def reserve(self, uid, command, now, actor=""):
        """Retient la demande si aucun auto-test n'est en cours (vérification et réservation d'un bloc) ; False sinon."""
        with self.lock:
            self._expire(uid, now)
            if uid in self.running:
                return False
            duration = int(command.get("DURATION") or DURATION_S)
            rec = {"run_id": command["RUN_ID"], "requested_at": now, "requested_by": actor,
                   "rate_mbps": round(command["RATE_BPS"] / 1e6, 2), "length": command["LENGTH"], "duration": duration,
                   "deadline": now + run_timeout(duration), "sent_at": None, "stopping": False,
                   "stop_sent_at": None, "prev_last_end": self.last_end.get(uid)}
            self.running[uid] = rec
            self.last_end[uid] = rec["deadline"]  # au pire : le trafic peut durer jusque-là
            self._save()
            return True

    def still_wanted(self, uid, run_id, now):
        """La commande run_id peut-elle encore partir vers la sonde ? Non si elle a attendu plus de SEND_SLACK_S (sonde
        reconnectée tard : le tir sortirait de la fin prévue, donc de la mise de côté des compteurs,
        lib/st_local_loss.selftest_disturbs) ou si elle a été arrêtée ; une commande qui ne partira plus est close.
        Oui : l'envoi est réservé d'un bloc (sent_at posé) ; un arrêt demandé ensuite passe par la sonde."""
        with self.lock:
            rec = self.running.get(uid)
            if not rec or rec["run_id"] != run_id or rec.get("stopping"):
                return False
            if now - rec["requested_at"] > SEND_SLACK_S:
                self._finish(uid, "timed_out", now, traffic=False)
                return False
            rec["sent_at"] = rec.get("sent_at") or now
            self._save()
            return True

    def mark_sent(self, uid, run_id, now):
        with self.lock:
            rec = self.running.get(uid)
            if rec and rec["run_id"] == run_id and not rec.get("sent_at"):
                rec["sent_at"] = now
                self._save()

    def stop(self, uid, now, can_stop=True):
        """None : rien en cours ; "cancelled" : la commande n'était pas partie, close sans trafic ; "refused" : partie
        vers une sonde qui ne sait pas arrêter (can_stop faux) ; "stopping" : la sonde doit l'arrêter (next_stop) ;
        la demande reste ouverte jusqu'à son résultat, au plus jusqu'à la fin prévue (le tir peut durer jusque-là)."""
        with self.lock:
            self._expire(uid, now)
            rec = self.running.get(uid)
            if not rec:
                return None
            if not rec.get("sent_at"):
                self._finish(uid, "stopped", now, traffic=False)
                return "cancelled"
            if not can_stop:
                return "refused"
            if not rec.get("stopping"):
                rec.update(stopping=True, stop_sent_at=None)
                self._save()
            self.stopping.add(uid)
            return "stopping"

    def next_stop(self, uid, now):
        """RUN_ID à arrêter chez la sonde uid, renvoyé toutes les STOP_RESEND_S tant qu'elle n'a pas répondu (session
        tombée, serveur redémarré). Appelé à chaque échange avec chaque sonde : sans verrou ni écriture le plus souvent."""
        if uid not in self.stopping:
            return None
        with self.lock:
            self._expire(uid, now)  # fin prévue passée : plus d'arrêt à envoyer
            rec = self.running.get(uid)
            if not rec or not rec.get("stopping"):
                self.stopping.discard(uid)
                return None
            last = rec.get("stop_sent_at")
            if last is not None and now - last < STOP_RESEND_S:
                return None
            rec["stop_sent_at"] = now  # pas écrit : remis à zéro au chargement, l'arrêt repart après un redémarrage
            return rec["run_id"]

    def current(self, uid, now):
        with self.lock:
            self._expire(uid, now)
            return _public(self.running.get(uid))

    def window_load(self, uid, now):
        with self.lock:
            self._expire(uid, now)
            if uid in self.running:
                return {"running": True}
            end = self.last_end.get(uid)
            return None if end is None else {"running": False, "ago_s": max(0.0, now - end)}

    def record(self, points, now):
        for p in points or []:
            if not isinstance(p, dict) or p.get("measurement") != "SYNTRAF_HOST_SELFTEST":
                continue
            tags, fields = p.get("tags") or {}, p.get("fields") or {}
            uid, run_id = tags.get("SERVER"), tags.get("RUN_ID")
            if not uid or not isinstance(fields, dict) or not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
                continue
            t = p.get("time")
            # str(datetime) en transit (« 2026-12-09 04:32:16+00:00 ») : ISO 8601, que tout navigateur sait lire
            when = t.isoformat() if hasattr(t, "isoformat") else str(t).replace(" ", "T", 1)
            nums = _clean_fields(fields)
            result = {"time": when, "received_at": now, "fields": nums,
                      "events": _events(fields.get("LOSS_EVENTS")), "events_big": _events(fields.get("LOSS_EVENTS_BIG")),
                      "status": "busy" if nums.get("BUSY") else ("stopped" if nums.get("STOPPED") else "done")}
            busy = result["status"] == "busy"
            with self.lock:
                rec = self.running.get(uid)
                if rec and rec["run_id"] == run_id:
                    rec.update({k: v for k, v in result.items() if k != "status"})
                    if busy:  # cette demande n'a rien envoyé ; le tir qui tourne finit dans BUSY_LEFT_S au plus
                        deadline = rec["deadline"]
                        self._finish(uid, "busy", now, traffic=False)
                        # sans BUSY_LEFT_S (sonde antérieure) : la fin prévue de la demande, prudente
                        longest = 2 * (MAX_DURATION_S + PASS_SLACK_S)  # le plus long tir qu'une sonde lance
                        end = (now + min(longest, max(0.0, nums["BUSY_LEFT_S"])) if "BUSY_LEFT_S" in nums
                               else deadline)
                        self.last_end[uid] = max(self.last_end.get(uid, end), end)
                    else:
                        self.last_end[uid] = now
                        self._finish(uid, result["status"], now)
                    self._save()
                    continue
                old = next((r for r in self.history.get(uid, []) if r.get("run_id") == run_id), None)
                if old is not None:  # résultat en retard (demande expirée) ou doublon (arrêts renvoyés)
                    if isinstance(old.get("fields"), dict) and (_measured(old) or not _measured(result)):
                        continue  # jamais une mesure remplacée, ni un doublon sans mesure qui repousse la fin
                    old.update(result)
                else:  # demandé avant un serveur qui a perdu son état : gardé quand même
                    self._append(uid, {"run_id": run_id, "requested_at": None, "requested_by": None,
                                       "rate_mbps": nums.get("RATE_MBPS"), "length": nums.get("LENGTH"),
                                       "duration": nums.get("DURATION"), **result}, now)
                if uid in self.last_end and not busy:  # son trafic est plus récent que l'expiration
                    self.last_end[uid] = max(self.last_end[uid], now)
                # sans demande connue : tir antérieur à l'historique, rien à mettre de côté
                self._save()

    def status(self, uid, now):
        """{pending, timed_out, result (avec son verdict)} de la sonde."""
        with self.lock:
            self._expire(uid, now)
            rec, rows = self.running.get(uid), self.history.get(uid, [])
            timed_out = bool(not rec and rows and rows[-1].get("status") == "timed_out")
            result = next((r for r in reversed(rows) if isinstance(r.get("fields"), dict)), None)
            return {"pending": _public(rec), "timed_out": timed_out, "result": _with_verdict(result)}

    def list(self, uid, limit=20):
        with self.lock:
            return [_with_verdict(r) for r in reversed(self.history.get(uid, []))][:limit]

    def overview(self, uids, now):
        """Une ligne par sonde : en cours, dernier résultat, nombre de tests gardés."""
        with self.lock:
            rows = []
            for uid in sorted(set(uids) | set(self.running) | set(self.history)):
                self._expire(uid, now)
                hist = self.history.get(uid, [])
                last = next((r for r in reversed(hist) if isinstance(r.get("fields"), dict)), None)
                rows.append({"uid": uid, "running": _public(self.running.get(uid)), "last": _with_verdict(last),
                             "last_status": hist[-1].get("status") if hist else None, "runs": len(hist)})
            return rows


_STORE = []
_STORE_LOCK = threading.Lock()


def store():
    """Le carnet du serveur : <données>/host_selftests.json."""
    with _STORE_LOCK:
        if not _STORE:
            from lib.st_global import DefaultValues
            _STORE.append(SelfTestStore(os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "host_selftests.json")))
        return _STORE[0]


def _now(now):
    return time.time() if now is None else now


def reserve(uid, command, now=None, actor=""):
    return store().reserve(uid, command, _now(now), actor)


def still_wanted(uid, run_id, now=None):
    return store().still_wanted(uid, run_id, _now(now))


def mark_sent(uid, run_id, now=None):
    store().mark_sent(uid, run_id, _now(now))


def stop(uid, now=None, can_stop=True):
    return store().stop(uid, _now(now), can_stop)


def next_stop(uid, now=None):
    return store().next_stop(uid, _now(now))


def current(uid, now=None):
    return store().current(uid, _now(now))


def window_load(uid, now=None):
    """Pour le diagnostic (lib/st_local_loss.selftest_disturbs) : {"running": True} pendant l'auto-test ; ensuite
    {"running": False, "ago_s": depuis la fin de son trafic} ; None sans auto-test connu.
    Sans résultat (sonde muette), la fin est l'expiration de la demande : le trafic a pu avoir lieu."""
    return store().window_load(uid, _now(now))


def record(points, now=None):
    """Retient les résultats d'auto-test reçus (points de la sonde déjà filtrés par st_channel_guard)."""
    store().record(points, _now(now))


def status(uid, now=None):
    return store().status(uid, _now(now))


def history(uid, limit=20):
    return store().list(uid, limit)


def overview(uids, now=None):
    return store().overview(uids, _now(now))


def verdict(f):
    """{status (ok, warn, fail, stopped), text, action} d'un résultat. Chaque phrase est un gabarit entier (traduit
    d'un bloc)."""
    rate, length, big = f.get("RATE_MBPS"), f.get("LENGTH"), f.get("BUFFER_BYTES")
    a, b, lost = f.get("LOSS_PCT", 0), f.get("LOSS_PCT_BIG", 0), f.get("LOST", 0)
    if f.get("BUSY"):
        return {"status": "fail", "text": "Another self-test was already running on the probe",
                "action": "Wait for it to end, or stop it, then run the self-test again"}
    if f.get("STOPPED"):
        if not f.get("FAILED") and f.get("SECONDS"):
            return {"status": "stopped", "text": f"The self-test was stopped before its end: {lost} datagrams lost ({a}%) over the {f['SECONDS']} seconds measured", "action": None}
        return {"status": "stopped", "text": "The self-test was stopped before its end", "action": None}
    if f.get("FAILED"):
        return {"status": "fail", "text": "The self-test could not run on the probe (iperf3 failed)",
                "action": "Look at the probe's log"}
    if not isinstance(f.get("LOSS_PCT"), (int, float)):  # jamais « ok » sans perte mesurée
        return {"status": "fail", "text": "The self-test returned no measure", "action": "Look at the probe's log"}
    got = f.get("BITRATE_MBPS")
    if a <= LOSS_OK_PCT and isinstance(got, (int, float)) and isinstance(rate, (int, float)) and got < RATE_OK_SHARE * rate:
        return {"status": "warn", "text": f"The host could not reach the requested rate: {got} of {rate} Mb/s over its loopback, the sender is short of CPU",
                "action": "Relieve the probe's CPU, or test a lower bandwidth"}
    if a <= LOSS_OK_PCT:
        if lost:
            return {"status": "ok", "text": f"The host keeps up: {rate} Mb/s in {length}-byte datagrams over its loopback, {lost} datagrams lost ({a}%)", "action": None}
        return {"status": "ok", "text": f"The host keeps up: {rate} Mb/s in {length}-byte datagrams over its loopback, without loss", "action": None}
    if f.get("FAILED_BIG"):
        return {"status": "warn", "text": f"Loss of {a}% over the loopback at {rate} Mb/s with the default UDP buffer (the larger buffer could not be tested)",
                "action": "Relieve the probe's CPU or try a larger Socket buffer"}
    if b <= LOSS_OK_PCT:
        return {"status": "warn", "text": f"Loss of {a}% over the loopback at {rate} Mb/s with the default UDP buffer, none with {big} bytes: the socket buffer is too small",
                "action": f"Set the Socket buffer of the mesh group to {big} bytes"}
    if isinstance(big, (int, float)) and big < BIG_BUFFER:  # plafonné par rmem_max / wmem_max : pas forcément le CPU
        return {"status": "fail", "text": f"Loss of {a}% over the loopback at {rate} Mb/s, still {b}% with a {big}-byte buffer, the most the system grants",
                "action": f"Raise net.core.rmem_max and net.core.wmem_max to {BIG_BUFFER} on the probe, then run the self-test again"}
    return {"status": "fail", "text": f"Loss of {a}% over the loopback at {rate} Mb/s, still {b}% with a {big}-byte buffer: the host does not keep up",
            "action": "Relieve the probe's CPU or lower the bandwidth of its flows"}


# ----------------------------------------------------------------------------------------- exécution (sonde)

def command_problem(c):
    """None si l'action reçue est sûre (aucune valeur ne peut devenir une option d'iperf3), sinon la raison."""
    if not isinstance(c, dict):
        return "not an object"
    if not RUN_ID_RE.fullmatch(str(c.get("RUN_ID", ""))):
        return "bad run id"
    for key, low, high in (("RATE_BPS", MIN_RATE_REQUEST, MAX_RATE), ("LENGTH", 16, 65507),
                           ("DURATION", MIN_DURATION_S, MAX_DURATION_S)):
        value = c.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            return f"bad {key.lower()}"
    return None


def big_buffer(granted):
    """Tampon agrandi : BIG_BUFFER, sans dépasser ce que le système accorde (granted, mesuré ; None : inconnu)."""
    return min(BIG_BUFFER, granted) if granted else BIG_BUFFER


def granted_buffer(wanted=BIG_BUFFER):
    """Plus grand tampon UDP que le système accorde à une socket, en émission comme en réception (ce que relit
    getsockopt, la valeur qu'iperf3 compare à sa demande) ; None si la mesure échoue."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            granted = []
            for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
                s.setsockopt(socket.SOL_SOCKET, opt, wanted)
                granted.append(s.getsockopt(socket.SOL_SOCKET, opt))
            return min(granted)
    except OSError:
        return None


def free_port():
    """Port libre en UDP ET en TCP (canal de contrôle d'iperf3 ; wait_listening ne doit voir que le sien).
    Le port vient de TCP : Windows n'attribue jamais un port TCP réservé (Hyper-V, WSL : blocs de 100 ports et plus),
    alors que ses ports UDP éphémères se suivent et peuvent tous tomber dans un bloc réservé en TCP. Ports au hasard en
    dernier recours (la suite TCP peut aussi buter sur un bloc réservé en UDP)."""
    for attempt in range(40):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
                t.bind(("127.0.0.1", 0 if attempt < 20 else random.randint(49152, 65535)))
                port = t.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise OSError("no loopback port free in both UDP and TCP")  # _run répond FAILED plutôt qu'un port pris


def parse_client(text):
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return {"FAILED": 1}
    if not isinstance(d, dict):
        return {"FAILED": 1}
    end = d.get("end") if isinstance(d.get("end"), dict) else {}
    rx = next((s for s in (end.get("sum_received"), end.get("sum")) if isinstance(s, dict)
               and s.get("packets") is not None), None)
    if d.get("error") or rx is None:
        return {"FAILED": 1}
    cpu = end.get("cpu_utilization_percent") if isinstance(end.get("cpu_utilization_percent"), dict) else {}
    try:
        return _fields(d, rx, cpu)
    except (TypeError, ValueError):
        return {"FAILED": 1}


def _fields(d, rx, cpu):
    packets, lost = int(rx.get("packets") or 0), max(0, int(rx.get("lost_packets") or 0))
    f = {"PACKETS": packets, "LOST": lost, "LOSS_PCT": round(100.0 * lost / packets, 2) if packets else 100.0,
         "BITRATE_MBPS": round(float(rx.get("bits_per_second") or 0) / 1e6, 2),
         "CPU_LOCAL": round(float(cpu.get("host_total") or 0), 1), "CPU_REMOTE": round(float(cpu.get("remote_total") or 0), 1),
         "FAILED": 0}
    rcvbuf = (d.get("start") if isinstance(d.get("start"), dict) else {}).get("rcvbuf_actual")
    if isinstance(rcvbuf, int):
        f["RCVBUF_BYTES"] = rcvbuf
    return f


def parse_seconds(text):
    """Détail par seconde, lu dans le JSON du serveur iperf3 (le récepteur : lost_packets par intervalle) :
    SECONDS, LOSS_SECONDS, WORST_SECOND_PCT, LOSS_EVENTS (chaîne JSON [[décalage_s, perdus], …], MAX_EVENTS au plus)
    et LOSS_EVENTS_MORE (secondes avec pertes au-delà). {} si illisible."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return {}
    intervals = d.get("intervals") if isinstance(d, dict) else None
    if not isinstance(intervals, list):
        return {}
    seconds = losing = more = 0
    worst, events = 0.0, []
    for iv in intervals:
        s = iv.get("sum") if isinstance(iv, dict) else None
        if not isinstance(s, dict) or s.get("omitted"):
            continue
        try:
            packets, lost = int(s.get("packets") or 0), max(0, int(s.get("lost_packets") or 0))
            start = float(s.get("start") or 0)
            pct = float(s["lost_percent"]) if isinstance(s.get("lost_percent"), (int, float)) else (
                100.0 * lost / packets if packets else 100.0)
        except (TypeError, ValueError):
            continue
        if not (math.isfinite(start) and math.isfinite(pct)):
            continue
        length = s.get("seconds")
        if not lost and isinstance(length, (int, float)) and length < 0.5:
            continue  # bout d'intervalle en fin de test (serveur en retard sur le client) : pas une seconde
        seconds += 1
        if lost:
            losing += 1
            worst = max(worst, pct)
            if len(events) < MAX_EVENTS:
                events.append([int(round(start)), lost])
            else:
                more += 1
    if not seconds:
        return {}
    return {"SECONDS": seconds, "LOSS_SECONDS": losing, "WORST_SECOND_PCT": round(worst, 2),
            "LOSS_EVENTS": json.dumps(events, separators=(",", ":")), "LOSS_EVENTS_MORE": more}


def _listening(port):
    """Un socket TCP écoute-t-il sur ce port ? None : table des connexions illisible."""
    try:
        import psutil
        # l'adresse aussi : un autre programme peut écouter sur 0.0.0.0 au même port (Windows l'admet)
        return any(c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port
                   and c.laddr.ip == "127.0.0.1" for c in psutil.net_connections(kind="tcp4"))
    except Exception:  # noqa: BLE001 - psutil absent ou droits insuffisants
        return None


def wait_listening(port, timeout_s=5.0):
    """Attend que le serveur iperf3 écoute (démarrage lent : antivirus sous Windows), SANS s'y connecter : une
    connexion terminerait iperf3 -s -1. False au bout de timeout_s ; table illisible : l'ancienne pause de 0,5 s."""
    deadline = time.monotonic() + timeout_s
    while True:
        state = _listening(port)
        if state is None:
            time.sleep(0.5)
            return True
        if state:
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)


# Arrêt demandé par le serveur (HOST_SELFTEST_STOP) : le client iperf3 est interrompu proprement ; le serveur iperf3
# voit le client partir, finit seul et écrit ses intervalles (le résultat partiel). Sans client encore lancé, _one_pass
# arrête le serveur. Un arrêt arrivé avant le tir (ou entre les deux passes) est retenu par son RUN_ID.
_STOP_LOCK = threading.Lock()
_STOP_REQUESTED = collections.deque(maxlen=20)
_ACCEPTED = collections.deque(maxlen=50)  # RUN_ID reçus par ce processus (run_command)
_ANSWERED = {}  # RUN_ID inconnus ou finis déjà répondus (stopped_point) → time.monotonic() de la réponse
_DONE = collections.deque(maxlen=50)  # RUN_ID des tirs finis (résultat mis en file)
_CURRENT_ID = [None]  # RUN_ID du tir en cours
_PROCS = {}  # RUN_ID → {iperf3 en cours: "server" | "client"}


def _kill(proc):
    try:
        proc.kill()
    except OSError:
        pass


def _terminate(proc):
    try:
        proc.terminate()  # SIGTERM : iperf3 ferme sa connexion de contrôle (Windows : TerminateProcess, même effet)
    except OSError:
        pass


def _interrupt(procs):
    # le client seulement : un serveur encore seul (client pas lancé, ou pas encore inscrit) est arrêté par _one_pass,
    # qui voit l'arrêt après l'attente d'écoute ; tué ici, il perdrait les intervalles d'un client en train de partir
    for p, role in procs.items():
        if role == "client":
            _terminate(p)


def stop_run(run_id):
    """Arrête le tir run_id : "running" (iperf3 interrompus), "pending" (reçu, pas encore lancé, ou entre deux passes :
    retenu), "finished" (fini, son résultat a pu se perdre dans la file bornée) ou "unknown" (jamais reçu par ce
    processus : sonde redémarrée, commande perdue). Pour "finished" et "unknown", répondre par stopped_point."""
    with _STOP_LOCK:
        if run_id not in _STOP_REQUESTED:
            _STOP_REQUESTED.append(run_id)
        procs = dict(_PROCS.get(run_id, {}))
        known = run_id in _ACCEPTED
        done = run_id in _DONE
        if not known:
            # répondu au plus une fois par STOP_RESEND_S / 2 : la réponse peut se perdre (file bornée), le serveur
            # renvoie l'arrêt jusqu'à en recevoir une ; il ignore les doublons
            now = time.monotonic()
            last = _ANSWERED.get(run_id)
            # moitié du renvoi du serveur : la gigue d'acheminement ne fait pas sauter une réponse
            if last is not None and now - last < STOP_RESEND_S / 2:
                known = True
            else:
                _ANSWERED[run_id] = now
                while len(_ANSWERED) > 50:
                    _ANSWERED.pop(next(iter(_ANSWERED)))
    _interrupt(procs)
    return "running" if procs else ("pending" if known else ("finished" if done else "unknown"))


def stopped_point(config, run_id):
    """Réponse à l'arrêt d'un tir inconnu ou fini : sans elle, le serveur attendrait la fin prévue (jusqu'à 2 h)."""
    return _point(config, run_id, {"STOPPED": 1, "FAILED": 1}, time.time())


def _stopped(run_id):
    with _STOP_LOCK:
        return run_id in _STOP_REQUESTED


def _track(run_id, proc, role):
    with _STOP_LOCK:
        mine = _PROCS.setdefault(run_id, {})
        mine[proc] = role
        late = run_id in _STOP_REQUESTED  # arrêt arrivé entre le lancement et l'inscription
        procs = dict(mine)
    if late:
        _interrupt(procs)


def _untrack(run_id, *procs):
    with _STOP_LOCK:
        mine = _PROCS.get(run_id, {})
        for p in procs:
            mine.pop(p, None)
        if not mine:
            _PROCS.pop(run_id, None)


def server_totals(text):
    """Paquets et pertes d'une passe interrompue, d'après les intervalles du serveur iperf3 ; {} si illisible."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return {}
    intervals = d.get("intervals") if isinstance(d, dict) else None
    packets = lost = 0
    bits = seconds = 0.0
    for iv in intervals if isinstance(intervals, list) else []:
        s = iv.get("sum") if isinstance(iv, dict) else None
        if not isinstance(s, dict) or s.get("omitted"):
            continue
        try:
            packets += int(s.get("packets") or 0)
            lost += max(0, int(s.get("lost_packets") or 0))
            bits += 8.0 * float(s.get("bytes") or 0)
            seconds += float(s.get("seconds") or 0)
        except (TypeError, ValueError):
            continue
    if not packets:
        return {}
    return {"PACKETS": packets, "LOST": lost, "LOSS_PCT": round(100.0 * lost / packets, 2),
            "BITRATE_MBPS": round(bits / seconds / 1e6, 2) if seconds > 0 and math.isfinite(bits) else 0.0}


def _one_pass(binary, port, command, window=None):
    """Un tir en boucle locale : ses champs, avec le détail par seconde lu chez le serveur iperf3."""
    run_id = command.get("RUN_ID")
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    text = dict(encoding="utf-8", errors="replace")
    server = subprocess.Popen([binary, "-s", "-1", "-B", "127.0.0.1", "-p", str(port), "-J"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=no_window, **text)
    client, out = None, {}
    _track(run_id, server, "server")
    # lu en continu : le serveur écrit son JSON (plusieurs Mo pour une heure) sans attendre qu'on le lise
    reader = threading.Thread(target=lambda: out.update(server=server.stdout.read() if server.stdout else ""),
                              name=f"HOST_SELFTEST_READ:{run_id}", daemon=True)
    reader.start()
    try:
        wait_listening(port)  # sinon le client échoue : FAILED, ce qui reste juste
        if _stopped(run_id):  # arrêté pendant l'attente : le serveur seul a été tué
            return {"FAILED": 1}
        args = [binary, "-c", "127.0.0.1", "-p", str(port), "-u", "-b", str(command["RATE_BPS"]),
                "-l", str(command["LENGTH"]), "-t", str(command["DURATION"]), "-J"]  # boucle locale : pas de délai de connexion
        if window:
            args += ["-w", str(window)]
        client = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=no_window,
                                  **text)
        _track(run_id, client, "client")
        try:
            stdout, _ = client.communicate(timeout=command["DURATION"] + 20)
        except subprocess.TimeoutExpired:
            _kill(client)
            stdout, _ = client.communicate()
        fields = parse_client(stdout)
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            _kill(server)
        reader.join(timeout=5)
        if fields.get("FAILED") and _stopped(run_id):  # interrompu : ce que le serveur a mesuré jusque-là
            partial = server_totals(out.get("server"))
            if partial:
                fields = partial | {"FAILED": 0, "PARTIAL": 1}
        if not fields.get("FAILED"):
            fields.update(parse_seconds(out.get("server")))
        return fields
    finally:
        if server.poll() is None:
            _kill(server)
        _untrack(run_id, server, client)


def run_command(config, command, queue, enqueue):
    with _STOP_LOCK:
        _ACCEPTED.append(command.get("RUN_ID"))
    threading.Thread(target=_run, args=(config, command, queue, enqueue),
                     name=f"HOST_SELFTEST:{command.get('RUN_ID')}", daemon=True).start()


def _finished(run_id):
    """Tir fini ou refusé (résultat mis en file) : un arrêt reçu ensuite est répondu (stopped_point), le résultat a pu
    se perdre dans la file bornée. Une seule réception retirée, jamais celle du tir en cours (RUN_ID reçu deux fois)."""
    with _STOP_LOCK:
        if run_id in _ACCEPTED:
            _ACCEPTED.remove(run_id)
        if run_id not in _ACCEPTED and run_id != _CURRENT_ID[0]:
            _DONE.append(run_id)


_RUNNING = threading.Lock()
_CURRENT_END = [0.0]  # fin au plus tard du tir en cours (time.monotonic), donnée au serveur dans une réponse BUSY


def _point(config, run_id, fields, start):
    me = (config.get("CLIENT") or {}).get("CLIENT_UID", "")
    return {"measurement": "SYNTRAF_HOST_SELFTEST", "tags": {"SERVER": me, "CLIENT": me, "RUN_ID": run_id},
            "time": dt.datetime.fromtimestamp(start, dt.timezone.utc), "fields": fields}


def _claim(command):
    """Prend la place du tir en cours ; sa fin au plus tard est posée dans la même section (lue par un refus)."""
    with _STOP_LOCK:
        if not _RUNNING.acquire(blocking=False):
            return False
        _CURRENT_ID[0] = command.get("RUN_ID")
        try:
            _CURRENT_END[0] = time.monotonic() + 2 * (int(command.get("DURATION") or DURATION_S) + PASS_SLACK_S)
        except (TypeError, ValueError):
            _CURRENT_END[0] = time.monotonic() + 2 * (MAX_DURATION_S + PASS_SLACK_S)
        return True


def _run(config, command, queue, enqueue):
    run_id = command.get("RUN_ID")
    if not _claim(command):  # répondu, pour que le serveur n'attende pas un tir qui n'aura pas lieu
        log.warning(f"HOST SELF-TEST {run_id}: ANOTHER ONE IS RUNNING, REFUSED")
        with _STOP_LOCK:
            left = int(max(0.0, _CURRENT_END[0] - time.monotonic()))  # durée : pas d'heure, insensible aux horloges
        enqueue(queue, _point(config, run_id, {"FAILED": 1, "BUSY": 1, "BUSY_LEFT_S": left,
                                               "DURATION": command.get("DURATION"),
                                               "RATE_MBPS": round(command["RATE_BPS"] / 1e6, 2),
                                               "LENGTH": command.get("LENGTH")}, time.time()))
        _finished(run_id)
        return
    try:
        binary = (config.get("GLOBAL") or {}).get("IPERF3_BINARY_PATH") or "iperf3"
        big = big_buffer(granted_buffer())
        fields = {"RATE_MBPS": round(command["RATE_BPS"] / 1e6, 2), "LENGTH": command["LENGTH"],
                  "DURATION": command["DURATION"], "BUFFER_BYTES": big}
        start = time.time()
        try:
            if not _stopped(run_id):
                fields.update(_one_pass(binary, free_port(), command))
            if _stopped(run_id) or fields.get("FAILED"):
                pass
            elif fields.get("LOSS_PCT", 0) > LOSS_OK_PCT:
                second = _one_pass(binary, free_port(), command, window=big)
                fields.update({f"{k}_BIG": v for k, v in second.items()})
            else:
                fields["SKIPPED_BIG"] = 1  # verdict déjà « ok » : le tampon agrandi n'y changerait rien
        except Exception as exc:  # noqa: BLE001 - iperf3 absent, port pris : on répond quand même
            log.warning(f"HOST SELF-TEST {run_id}: {type(exc).__name__}:{exc}")
            fields.setdefault("FAILED", 1)
            fields.setdefault("FAILED_BIG", 1)
        if _stopped(run_id):
            fields["STOPPED"] = 1
            fields.setdefault("FAILED", 1)  # arrêté avant toute mesure
        enqueue(queue, _point(config, run_id, fields, start))
        log.info(f"HOST SELF-TEST {run_id}: { {k: v for k, v in fields.items() if not k.startswith('LOSS_EVENTS')} }")
    finally:
        with _STOP_LOCK:
            _CURRENT_ID[0] = None
        _finished(run_id)
        _RUNNING.release()
