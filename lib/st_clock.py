"""Horloge des sondes : écart au serveur et dérive, mesurés en continu sur le canal de contrôle.

Chaque AWAITING_COMMAND est un aller-retour : la sonde l'envoie à T1 (son horloge), le serveur le reçoit à T2 et
répond à T3 (horloge du serveur), la sonde reçoit la réponse à T4. Comme NTP :
    écart (serveur - sonde) = ((T2 - T1) + (T3 - T4)) / 2      trajet = (T4 - T1) - (T3 - T2)
La sonde rapporte T1 et T4 de l'échange précédent dans le suivant ; le serveur, qui a gardé T2 et T3, calcule.
Estimation : l'échange le moins retardé parmi les derniers (le moins faussé par l'asymétrie du trajet). Dérive : pente
de l'écart sur la dernière heure (un point par minute), en ppm ; positive, la sonde avance (gagne du temps).
Une sonde ou un serveur plus ancien n'envoie rien : la sonde n'est simplement pas mesurée.
"""
import collections
import os
import threading
import time

OFFSET_MAX_MS = 1000.0     # au-delà : courbes décalées, et iperf3 refuse l'authentification passé 10 s
DRIFT_MAX_PPM = 15.0       # ~1,3 s par jour : horloge libre (pas de NTP)
RECENT = 32                # échanges gardés pour l'estimation de l'écart
DRIFT_WINDOW_S = 3600
DRIFT_MIN_SPAN_S = 45 * 60
DRIFT_MIN_POINTS = 30


# Référence du serveur pour l'horloge SYNTRAF des sondes (latence aller simple) : son heure murale lue une fois au
# démarrage, puis sa monotone — un saut de son horloge système ne déplace pas les sondes. L'époque change à chaque
# démarrage : une sonde qui la voit changer repart de zéro (voir SyntrafClock).
_SERVER_WALL0, _SERVER_MONO0 = time.time(), time.monotonic()
SERVER_EPOCH = os.urandom(8).hex()


def server_now():
    """Heure de référence du serveur (secondes)."""
    return _SERVER_WALL0 + (time.monotonic() - _SERVER_MONO0)


def sample(t1, t2, t3, t4):
    """(écart serveur - sonde, trajet aller-retour), en secondes."""
    return ((t2 - t1) + (t3 - t4)) / 2.0, (t4 - t1) - (t3 - t2)


class ClientClock:
    """Côté sonde : horodate chaque AWAITING_COMMAND et rapporte l'échange précédent."""

    def __init__(self):
        self.prev = None

    def request(self, t1):
        payload = {"T1": t1, "SYNC": {"SYNCED": SYNC.synced(), "BOUND_MS": SYNC.bound_ms()}}
        if self.prev:
            payload["PREV_T1"], payload["PREV_T4"] = self.prev
        return payload

    def replied(self, t1, t4):
        self.prev = (t1, t4)


CLIENT = ClientClock()


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


class ClockTracker:
    """Côté serveur, une par sonde."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pending = collections.OrderedDict()   # T1 de la sonde -> (T2, T3) du serveur
        self.recent = collections.deque(maxlen=RECENT)
        self.minutes = collections.OrderedDict()   # minute -> (instant, écart, trajet) le moins retardé

    def exchange(self, payload, t2, t3):
        """Appelé une fois la réponse à AWAITING_COMMAND envoyée."""
        if not isinstance(payload, dict):
            return
        t1 = _num(payload.get("T1"))
        p1, p4 = _num(payload.get("PREV_T1")), _num(payload.get("PREV_T4"))
        with self.lock:
            if p1 is not None and p4 is not None and p1 in self.pending:
                pt2, pt3 = self.pending.pop(p1)
                offset, delay = sample(p1, pt2, pt3, p4)
                if 0 <= delay < 60:
                    self._add(pt2, offset, delay)
            if t1 is not None:
                self.pending[t1] = (t2, t3)
                while len(self.pending) > 8:
                    self.pending.popitem(last=False)

    def add(self, at, offset, delay):
        with self.lock:
            self._add(at, offset, delay)

    def _add(self, at, offset, delay):
        self.recent.append((at, offset, delay))
        minute = int(at // 60)
        best = self.minutes.get(minute)
        if best is None or delay < best[2]:
            self.minutes[minute] = (at, offset, delay)
        while self.minutes and next(iter(self.minutes)) < minute - DRIFT_WINDOW_S // 60 - 5:
            self.minutes.popitem(last=False)

    def estimate(self, now=None):
        """{"offset_ms", "delay_ms", "drift_ppm" (None sans une heure d'historique), "measured_at"} ou None."""
        with self.lock:
            if not self.recent:
                return None
            at, offset, delay = min(self.recent, key=lambda s: s[2])
            last = self.recent[-1][0]
            pts = [(t, o) for t, o, _ in self.minutes.values() if t >= (now if now is not None else last) - DRIFT_WINDOW_S]
        drift = None
        if len(pts) >= DRIFT_MIN_POINTS and pts[-1][0] - pts[0][0] >= DRIFT_MIN_SPAN_S:
            mt = sum(t for t, _ in pts) / len(pts)
            mo = sum(o for _, o in pts) / len(pts)
            var = sum((t - mt) ** 2 for t, _ in pts)
            slope = sum((t - mt) * (o - mo) for t, o in pts) / var if var else 0.0
            drift = round(-slope * 1e6, 2)  # l'écart serveur - sonde diminue quand la sonde avance
        return {"offset_ms": round(offset * 1000, 1), "delay_ms": round(delay * 1000, 1), "drift_ppm": drift,
                "measured_at": last}


_LOCK = threading.Lock()


def tracker(obj):
    """Le suivi d'horloge d'une sonde, rangé sur son objet côté serveur."""
    with _LOCK:
        t = getattr(obj, "_clock_tracker", None)
        if t is None:
            t = ClockTracker()
            setattr(obj, "_clock_tracker", t)
        return t


def estimate_of(obj):
    t = getattr(obj, "_clock_tracker", None) if obj is not None else None
    return t.estimate() if t is not None else None


def human(seconds):
    s = abs(seconds)
    return f"{s * 1000:.0f} ms" if s < 1 else f"{s:.1f} s"


# ---------------------------------------------------------------------------------------------------------------------
# Horloge SYNTRAF de la sonde (latence aller simple, lib/st_twamp.py) : monotone de la sonde + écart à la référence du
# serveur, tiré des réponses à AWAITING_COMMAND (CLOCK {T2, T3, EPOCH}). Jamais l'horloge du système : un saut de
# NTP, de w32time ou un réglage à la main ne la touche pas.
#
# Échange : t1, t4 = monotone de la sonde ; t2, t3 = référence du serveur. Écart = ((t2 - t1) + (t3 - t4)) / 2 au
# milieu de l'échange, trajet = (t4 - t1) - (t3 - t2). L'écart vrai est dans ± trajet / 2 : on retient l'échange qui
# minimise trajet / 2 + incertitude de dérive × âge (la fenêtre de 10 min écarte une file d'attente de quelques
# minutes) ; la dérive est la pente de l'enveloppe basse (l'échange le plus rapide de chaque tranche de 10 s). Une
# correction glisse d'au plus 0,5 ms par seconde (comme le « slew » de chrony) : la latence d'un sens ne saute
# jamais ; seuls la première synchronisation et un changement d'époque du serveur (redémarrage) font sauter.

SYNC_WINDOW_S = 600
SYNC_BUCKET_S = 10
SYNC_DRIFT_MIN_SPAN_S = 300
SYNC_DRIFT_UNKNOWN = 100e-6     # tant qu'elle n'est pas mesurée (QPC de Windows non discipliné : 50-100 ppm)
SYNC_DRIFT_MEASURED = 2e-6      # incertitude restante une fois la pente mesurée
SYNC_SLEW = 0.0005              # secondes de correction par seconde
SYNC_FLOOR_S = 0.00005          # résolution, ordonnancement
SYNC_EPOCH_HOLD_S = 30
SYNC_STALE_S = 600
SYNC_MAX_TRIP_S = 60
SYNC_JUMP_MARGIN_S = 0.050      # échange incompatible avec l'estimation au-delà des deux demi-trajets + cette marge
SYNC_DRIFT_MAX = 100e-6         # au-delà : pas une dérive de quartz (estimation rejetée)
SYNC_SUSPEND_S = 1.0            # écart du temps mural et de la monotone depuis le dernier échange : veille de la sonde
SYNC_INSTANT_MAX = 2 ** 32 - 2208988800   # fin de l'ère NTP (2036) : au-delà l'écho ne peut plus porter l'instant


def _finite(*values):
    import math
    return all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) for v in values)


class SyntrafClock:
    """Côté sonde. Les instants « mono » sont ceux de time.monotonic() (passés explicitement par les tests)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.samples = collections.deque()   # (instant, écart, trajet)
        self.epoch = None
        self.hold_until = None               # « non synchronisée » jusqu'à cet instant (changement d'époque)
        self.retained = None                 # (instant, écart, trajet)
        self.drift, self.uncertainty = 0.0, SYNC_DRIFT_UNKNOWN
        self.applied, self.applied_at = None, None
        self.wall_gap = None                 # temps mural - monotone au dernier échange

    @staticmethod
    def _mono(mono):
        return time.monotonic() if mono is None else mono

    def add(self, t1, t2, t3, t4, epoch):
        if not _finite(t1, t2, t3, t4) or not isinstance(epoch, str) or len(epoch) > 64:
            return
        trip = (t4 - t1) - (t3 - t2)
        if not 0 <= trip <= SYNC_MAX_TRIP_S or t4 < t1 or not (0 < t2 < SYNC_INSTANT_MAX and 0 < t3 < SYNC_INSTANT_MAX):
            return
        at, offset = (t1 + t4) / 2.0, ((t2 - t1) + (t3 - t4)) / 2.0
        with self.lock:
            if self.applied is not None:  # glissement jusqu'ici vers l'ancienne cible : pas de crédit accumulé
                self._glide(at)
            if self.epoch is not None and epoch != self.epoch:   # serveur redémarré : nouvelle référence
                self._restart(at)
            elif self.retained is not None:
                gap = abs(offset - self._target(at))
                if gap > trip / 2.0 + self.retained[2] / 2.0 + SYNC_JUMP_MARGIN_S:
                    # incompatible avec tout ce qui précède (veille de la sonde, pause d'une VM) : recalage franc
                    # plutôt qu'un glissement de plusieurs heures
                    self._restart(at)
                elif gap > trip / 2.0 + self.retained[2] / 2.0 + self.uncertainty * abs(at - self.retained[0]) \
                        + 2 * SYNC_FLOOR_S:
                    # hors de ce que la borne admet (petit saut, dérive qui change) : l'estimation repart de cet
                    # échange, la correction glisse et la borne la compte ; un ancien échange plus rapide la gardait
                    # sinon jusqu'à 10 min sur l'écart d'avant (erreur 20 ms, borne 0,2 ms)
                    self.samples.clear()
                    self.retained = None
            self.epoch = epoch
            self.wall_gap = time.time() - time.monotonic()
            self.samples.append((at, offset, trip))
            while self.samples and self.samples[0][0] < at - SYNC_WINDOW_S:
                self.samples.popleft()
            self._estimate()
            if self.applied is None:   # première synchronisation (ou nouvelle époque) : saut permis
                self.applied, self.applied_at = self._target(at), at

    def _restart(self, at):
        self.samples.clear()
        self.retained = None
        self.applied = None
        self.hold_until = at + SYNC_EPOCH_HOLD_S

    def epoch_tag(self):
        """Étiquette 32 bits de l'époque du serveur (repère d'horloge de l'écho), ou None."""
        import zlib
        with self.lock:
            return None if self.epoch is None else zlib.crc32(self.epoch.encode("utf-8")) & 0xFFFFFFFF

    def _estimate(self):
        # Enveloppe basse, des seuls échanges de trajet comparable au plus rapide : un chemin devenu asymétrique en
        # cours de fenêtre (route, file d'attente durable) décale l'écart de ses échanges, plus lents, et une droite
        # tirée à travers ce changement donnait une fausse dérive (lab : 16 ppm, erreur 2,7 ms pour une borne de 1,2)
        fastest = min(s[2] for s in self.samples)
        limit = max(1.5 * fastest, fastest + 0.0005)
        buckets = {}
        for s in self.samples:
            k = int(s[0] // SYNC_BUCKET_S)
            if s[2] <= limit and (k not in buckets or s[2] < buckets[k][2]):
                buckets[k] = s
        env = sorted(buckets.values())
        self.drift, self.uncertainty = 0.0, SYNC_DRIFT_UNKNOWN
        if len(env) >= 10 and env[-1][0] - env[0][0] >= SYNC_DRIFT_MIN_SPAN_S:
            mt = sum(s[0] for s in env) / len(env)
            mo = sum(s[1] for s in env) / len(env)
            var = sum((s[0] - mt) ** 2 for s in env)
            if var > 0:
                slope = sum((s[0] - mt) * (s[1] - mo) for s in env) / var
                # incertitude : la dispersion réelle autour de la droite (3 écarts-types de la pente), jamais moins
                # de 2 ppm ; trop dispersée ou trop raide, la pente n'est pas une dérive de quartz
                residual = sum((s[1] - mo - slope * (s[0] - mt)) ** 2 for s in env) / max(len(env) - 2, 1)
                uncertainty = max(SYNC_DRIFT_MEASURED, 3.0 * (residual / var) ** 0.5)
                if abs(slope) <= SYNC_DRIFT_MAX and uncertainty < SYNC_DRIFT_UNKNOWN:
                    self.drift, self.uncertainty = slope, uncertainty
        # trajet / 2 + incertitude × (m - instant) : le classement ne dépend pas de m
        self.retained = min(self.samples, key=lambda s: s[2] / 2.0 - self.uncertainty * s[0])

    def _target(self, mono):
        at, offset, _ = self.retained
        return offset + self.drift * (mono - at)

    def _glide(self, mono):
        if mono > self.applied_at:
            step = SYNC_SLEW * (mono - self.applied_at)
            delta = self._target(mono) - self.applied
            self.applied += max(-step, min(step, delta))
            self.applied_at = mono

    def now(self, mono=None):
        """Heure SYNTRAF (référence du serveur), ou None avant la première synchronisation."""
        mono = self._mono(mono)
        with self.lock:
            if self.applied is None:
                return None
            self._glide(mono)
            return mono + self.applied

    def bound_ms(self, mono=None):
        """Borne de l'erreur de now(), en ms (None avant la première synchronisation)."""
        mono = self._mono(mono)
        with self.lock:
            if self.applied is None:
                return None
            self._glide(mono)
            return self._bound_ms(mono)

    def _bound_ms(self, mono):
        at, _, trip = self.retained
        err = trip / 2.0 + self.uncertainty * max(mono - at, 0.0) + SYNC_FLOOR_S \
            + abs(self._target(mono) - self.applied)
        return round(err * 1000.0, 3)

    def synced(self, mono=None):
        mono = self._mono(mono)
        with self.lock:
            return self._synced(mono)

    def _synced(self, mono):
        if self.applied is None or not self.samples:
            return False
        if self.hold_until is not None and mono < self.hold_until:
            return False
        # sous Linux la monotone s'arrête pendant la veille : au réveil l'horloge a tout ce temps de retard, sans
        # que l'âge de l'échange le montre ; non synchronisée jusqu'au prochain échange (qui la recale)
        if self.wall_gap is not None and abs(time.time() - time.monotonic() - self.wall_gap) > SYNC_SUSPEND_S:
            return False
        return mono - self.samples[-1][0] <= SYNC_STALE_S

    def read(self, mono=None):
        """(heure SYNTRAF, borne en ms, étiquette d'époque) lues d'un seul tenant, ou None si non synchronisée : un
        échange reçu entre deux lectures séparées (changement d'époque) mêlerait deux états de l'horloge."""
        import zlib
        mono = self._mono(mono)
        with self.lock:
            if not self._synced(mono):
                return None
            self._glide(mono)
            return mono + self.applied, self._bound_ms(mono), zlib.crc32(self.epoch.encode("utf-8")) & 0xFFFFFFFF


SYNC = SyntrafClock()


def keep_sync_state(obj, payload):
    """Côté serveur : l'état de l'horloge SYNTRAF rapporté par la sonde (page d'état)."""
    sync = payload.get("SYNC") if isinstance(payload, dict) else None
    sync = sync if isinstance(sync, dict) else {}
    synced = sync.get("SYNCED") if isinstance(sync.get("SYNCED"), bool) else None
    bound = float(sync["BOUND_MS"]) if _finite(sync.get("BOUND_MS")) and sync["BOUND_MS"] >= 0 else None
    setattr(obj, "_syntraf_sync", {"syntraf_clock_synced": synced, "syntraf_clock_bound_ms": bound})


def sync_state_of(obj):
    state = getattr(obj, "_syntraf_sync", None) if obj is not None else None
    return dict(state) if state else {"syntraf_clock_synced": None, "syntraf_clock_bound_ms": None}
