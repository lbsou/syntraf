"""Planificateur des cibles externes sur la sonde.

Le serveur envoie la liste des instances de la sonde (action TARGETS, lib/st_targets.payload_for). Chaque instance
tire sur une grille de l'horloge SYNTRAF (lib/st_clock.SYNC, heure du serveur) : créneau = décalage + k × EVERY ;
décalage 0 si elle est synchronisée (toutes les sondes ensemble), imposé par le serveur pour IPERF3 (OFFSET_S :
sondes réparties), sinon fixe et propre à (sonde, instance). Horloge pas encore synchronisée (connexion récente,
serveur redémarré) : la passe a lieu sur l'heure du système et son point porte ALIGNED = 0.

- Après chaque créneau, le suivant est calculé depuis l'heure courante : jamais de rattrapage (une sonde qui sort de
  veille fait une passe, pas une par créneau manqué).
- Une passe encore en cours fait sauter le créneau suivant de la même instance (compté).
- Types exclusifs (MNAT, IPERF3) : une seule passe lourde à la fois sur la sonde ; l'autre attend son créneau suivant.
- Les passes tournent dans quelques exécutants (WORKERS) : un HTTP lent ne retarde pas un ping synchronisé.
- Une instance dont l'empreinte (FP) n'a pas changé garde son rythme quand la liste est renvoyée.

Bibliothèque standard uniquement (sonde légère).
"""
import logging
import threading
import time
from queue import Queue

from lib import st_clock, st_targets, st_target_runners

log = logging.getLogger("syntraf." + __name__)

WORKERS = 4
MIN_EVERY_S = 10
IDLE_WAIT_S = 1.0
SLOT_TOLERANCE_S = 1.0   # écart toléré entre l'heure SYNTRAF au déclenchement et le créneau prévu, au moins…
MAX_DRIFT = st_clock.SYNC_SLEW   # …2 × la dérive possible sur l'intervalle (correction de l'horloge : 500 ppm, st_clock)


def clean_items(items):
    """Éléments utilisables de l'action TARGETS (venue du réseau) : les autres sont ignorés."""
    out = []
    for i in items if isinstance(items, list) else []:
        if not isinstance(i, dict) or not st_targets.UID_RE.match(str(i.get("UID", ""))) \
                or i.get("TYPE") not in st_targets.TYPES or not isinstance(i.get("PARAMS", {}), dict):
            continue
        every = i.get("EVERY_S")
        if isinstance(every, bool) or not isinstance(every, (int, float)) or not MIN_EVERY_S <= every <= 31 * 86400:
            continue
        offset = i.get("OFFSET_S")
        if offset is not None and (isinstance(offset, bool) or not isinstance(offset, (int, float))
                                   or not 0 <= offset < every):
            continue
        out.append(i)
    return out[:st_targets.MAX_PER_PROBE]


def hard_timeout(item):
    """Durée maximale d'une passe, en secondes."""
    type_name = item.get("TYPE")
    if type_name == "MNAT":
        from lib import st_target_mnat
        return st_target_mnat.pass_timeout(item.get("PARAMS"))
    if type_name == "IPERF3":
        return st_targets.pass_seconds(item) + 45.0
    p = st_target_runners._with_defaults(type_name, item.get("PARAMS"))
    count = int(p.get("COUNT") or 1)
    return count * (int(p.get("TIMEOUT_MS") or 1000) + int(p.get("SPACING_MS") or 0)) / 1000.0 + 5.0


class Scheduler:
    def __init__(self, probe, runners=None, clock=None, mono=time.monotonic, wall=time.time, workers=WORKERS):
        if clock is None:
            from lib import st_clock
            clock = st_clock.SYNC
        self.probe, self.clock, self.mono, self.wall, self.workers = probe, clock, mono, wall, workers
        self.runners = runners if runners is not None else st_target_runners.RUNNERS
        self.lock = threading.Lock()
        self.entries = {}          # uid → {"item", "slot", "due", "running", "skipped", "now"}
        self.exclusive = None      # uid de la passe exclusive en cours
        self.wake = threading.Event()
        self.thread = None

    # -------------------------------------------------------------------------------------- temps
    def _ref(self, mono_now):
        """(heure de référence, alignée sur l'horloge SYNTRAF, borne d'erreur en ms)."""
        r = self.clock.read(mono_now)
        if r is not None:
            return r[0], True, r[1]
        return self.wall(), False, None

    def _offset(self, item):
        if item.get("OFFSET_S") is not None:
            return float(item["OFFSET_S"])
        return st_targets.offset_for(self.probe, item["UID"], item["EVERY_S"], bool(item.get("SYNCHRONIZED")))

    def _plan(self, entry, mono_now):
        """Prochain créneau strictement après maintenant et après le créneau qui vient de partir, et son échéance sur
        la monotone. L'échéance est prise sur la monotone : si l'horloge SYNTRAF avance un peu moins vite, l'heure
        lue au déclenchement est juste avant le créneau ; repartir de ce créneau évite de le reviser une seconde fois
        (relecture finale I2). Un créneau ancien de plus d'un intervalle (horloge recalée en arrière) est oublié."""
        ref, _, _ = self._ref(mono_now)
        every = entry["item"]["EVERY_S"]
        last = entry.get("slot")
        start = last if last is not None and ref < last < ref + every else ref
        slot = st_targets.next_slot(start, every, self._offset(entry["item"]))
        entry["slot"], entry["due"] = slot, mono_now + (slot - ref)

    # ------------------------------------------------------------------------------------ liste
    def set_targets(self, items, mono_now=None):
        mono_now = self.mono() if mono_now is None else mono_now
        items = clean_items(items)
        with self.lock:
            fresh = {}
            for item in items:
                old = self.entries.get(item["UID"])
                if old is not None and old["item"].get("FP") == item.get("FP"):
                    fresh[item["UID"]] = old
                    continue
                entry = {"item": item, "running": old["running"] if old else False, "skipped": 0, "now": False}
                self._plan(entry, mono_now)
                fresh[item["UID"]] = entry
            self.entries = fresh
        self.wake.set()

    def run_now(self, uid):
        with self.lock:
            entry = self.entries.get(uid)
            if entry is None:
                return False
            entry["now"] = True
        self.wake.set()
        return True

    def next_slot_of(self, uid):
        with self.lock:
            entry = self.entries.get(uid)
            return entry["slot"] if entry else None

    def skipped(self, uid):
        with self.lock:
            return self.entries[uid]["skipped"] if uid in self.entries else 0

    # ---------------------------------------------------------------------------------- passes
    def due(self, mono_now):
        """Passes à lancer maintenant (les marque en cours) ; replanifie chaque instance échue."""
        jobs = []
        with self.lock:
            for uid, entry in self.entries.items():
                if not entry["now"] and entry["due"] > mono_now:
                    continue
                manual, entry["now"] = entry["now"], False
                item = entry["item"]
                exclusive = st_targets.TYPES[item["TYPE"]].exclusive
                if entry["running"]:
                    entry["skipped"] += 1
                elif exclusive and self.exclusive is not None:
                    if manual:                            # une passe lourde tourne : la demande attend sa fin
                        entry["now"] = True
                        if entry["due"] <= mono_now:      # sans quoi la boucle n'attendrait plus rien (100 % CPU)
                            self._plan(entry, mono_now)
                        continue
                else:
                    ref, aligned, bound = self._ref(mono_now)
                    # à l'heure : le créneau prévu (une petite dérive ne change pas d'étiquette) ; en retard (réveil
                    # de veille, saut d'horloge) ou à la demande : l'heure réelle, non alignée
                    on_time = abs(ref - entry["slot"]) <= max(SLOT_TOLERANCE_S, 2 * MAX_DRIFT * item["EVERY_S"])
                    slot = entry["slot"] if on_time and not manual else ref
                    aligned = aligned and on_time and not manual
                    entry["running"] = True
                    if exclusive:
                        self.exclusive = uid
                    jobs.append({"uid": uid, "item": item, "slot": slot, "aligned": aligned,
                                 "bound_ms": bound})
                if not manual or entry["due"] <= mono_now:
                    self._plan(entry, mono_now)
        return jobs

    def finish(self, uid):
        with self.lock:
            if uid in self.entries:
                self.entries[uid]["running"] = False
            if self.exclusive == uid:
                self.exclusive = None
                if any(e["now"] for e in self.entries.values()):
                    self.wake.set()                       # une demande manuelle attendait cette fin

    def execute(self, job, runners=None):
        """Exécute une passe et rend son point SYNTRAF_TARGET (jamais d'exception)."""
        runners = self.runners if runners is None else runners
        item = job["item"]
        start_mono = self.mono()
        start, _, _ = self._ref(start_mono)
        t0 = time.perf_counter()
        runner = runners.get(item["TYPE"])
        try:
            if runner is None:
                fields, detail = {"FAILED": 1}, {"error": f"{item['TYPE']} not available on this probe"}
            else:
                fields, detail = runner(dict(item.get("PARAMS") or {}), start_mono + hard_timeout(item))
        except Exception as exc:  # noqa: BLE001 - une passe ratée ne doit jamais gêner la sonde
            fields, detail = {"FAILED": 1}, {"error": f"{type(exc).__name__}: {exc}"[:300]}
        return st_targets.point(self.probe, item, fields, detail, start, job["slot"], job["aligned"],
                                job["bound_ms"], (time.perf_counter() - t0) * 1000.0)

    # ------------------------------------------------------------------------------------- fil
    def start(self, queue, enqueue):
        if self.thread is not None:
            return
        # Fils démons et non un ThreadPoolExecutor : concurrent.futures joint ses fils à la sortie de l'interpréteur,
        # et un arrêt de la sonde attendait la fin d'une passe en cours (MNAT : 10 min) jusqu'à ce que le superviseur
        # la tue sans fermeture propre (relecture finale I3).
        jobs = Queue()

        def work(job):
            try:
                enqueue(queue, self.execute(job))
            except Exception as exc:  # noqa: BLE001
                log.warning(f"TARGET {job['uid']} RESULT LOST: {type(exc).__name__}: {exc}")
            finally:
                self.finish(job["uid"])

        def worker():
            while True:
                job = jobs.get()
                try:
                    work(job)
                except BaseException as exc:  # noqa: BLE001 - un exécutant ne meurt jamais (4 morts : plus de passe)
                    log.warning(f"TARGET {job.get('uid')} PASS ABORTED: {type(exc).__name__}")

        for n in range(self.workers):
            threading.Thread(target=worker, name=f"TARGET_{n}", daemon=True).start()

        def loop():
            while True:
                try:
                    now = self.mono()
                    for job in self.due(now):
                        jobs.put(job)
                    with self.lock:
                        nxt = min((e["due"] for e in self.entries.values()), default=now + IDLE_WAIT_S)
                    self.wake.wait(max(0.0, min(nxt - self.mono(), IDLE_WAIT_S)))
                    self.wake.clear()
                except Exception as exc:  # noqa: BLE001 - le fil ne meurt jamais
                    log.warning(f"TARGET SCHEDULER: {type(exc).__name__}: {exc}")
                    time.sleep(IDLE_WAIT_S)
        self.thread = threading.Thread(target=loop, name="TARGETS", daemon=True)
        self.thread.start()


class Manager:
    """Un planificateur par sonde, créé à la première liste reçue."""

    def __init__(self):
        self.scheduler, self.lock = None, threading.Lock()

    def clear(self):
        """Serveur sans les cibles (retour à une version plus ancienne) : plus aucune passe."""
        with self.lock:
            scheduler = self.scheduler
        if scheduler is not None:
            scheduler.set_targets([])

    def sync(self, config, queue, enqueue):
        probe = (config.get("CLIENT") or {}).get("CLIENT_UID")
        items = config.get("TARGETS")
        if not probe or items is None:
            return
        with self.lock:
            if self.scheduler is None:
                self.scheduler = Scheduler(probe)
                self.scheduler.start(queue, enqueue)
            self.scheduler.probe = probe          # renommée par le serveur (SET_UID)
        self.scheduler.set_targets(items)

    def run_now(self, uid):
        return self.scheduler.run_now(uid) if self.scheduler is not None else False


MANAGER = Manager()
