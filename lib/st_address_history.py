"""Adresse « vue en dernier » de chaque sonde et historique de ses changements, gardés sur disque.

À chaque connexion authentifiée, le serveur note l'adresse d'où vient la sonde (seen) : celle qu'il voit, donc celle
du NAT ou du VPN par lequel elle passe, pas forcément son adresse publique. À la déconnexion, il note l'heure (left).
Une même adresse prolonge l'entrée en cours ; une autre en ouvre une nouvelle. La liste Clients et la fiche d'une sonde
le montrent, même après un redémarrage du serveur (lib/st_addresses.LEARNED, lui, n'est qu'en mémoire).

<données>/client_addresses.json : {uid: {"changes": [{"address", "first_seen", "last_seen"}, ...]}}, du plus ancien
au plus récent ; KEEP entrées et DAYS jours au plus par sonde. Une sonde plus vue depuis DAYS jours et qui n'est plus
déclarée (retirée en éditant le fichier de configuration) disparaît du fichier ; une sonde déclarée garde toujours sa
dernière adresse, quel que soit son âge (un saut d'horloge n'efface rien).

Écritures : jamais sur le fil d'authentification (seen et left ne touchent que la mémoire), et jamais sous le verrou
qu'il prend. La boucle du serveur appelle tick() : l'adresse des sondes connectées est vue jusqu'à maintenant, et le
fichier est réécrit au plus toutes les FLUSH_S secondes après un changement, REFRESH_S quand seules les heures des
connectées avancent ; à l'arrêt du serveur, flush() (atexit). Une écriture ratée est journalisée, jamais levée. Un
fichier illisible est mis de côté (.bad-<heure>) avant d'être remplacé. Affichage seulement : le choix des adresses des flux
(lib/st_addresses) ne le lit pas.
"""
import atexit
import json
import logging
import os
import threading
import time

from lib import st_files

log = logging.getLogger(__name__)

KEEP = 50
DAYS = 365
FLUSH_S = 60
REFRESH_S = 300  # seules les heures des sondes connectées ont avancé : un plantage en perd au plus 5 min


def _entry(c):
    if not isinstance(c, dict) or not isinstance(c.get("address"), str) or not c["address"]:
        return None
    first, last = c.get("first_seen"), c.get("last_seen")
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (first, last)):
        return None
    return {"address": c["address"], "first_seen": first, "last_seen": last}


class AddressHistory:
    def __init__(self, path, keep=KEEP, days=DAYS):
        self.path, self.keep, self.max_age = str(path), keep, days * 86400
        self.lock = threading.Lock()          # l'état en mémoire (fil d'authentification compris)
        self._write_lock = threading.Lock()   # l'écriture du fichier, hors de self.lock
        self._by_uid, self._dirty, self._refreshed, self._written = {}, False, False, None
        self._seq = self._written_seq = 0
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                raise ValueError("not an object")
            for uid, rec in raw.items():
                changes = [e for e in map(_entry, (rec or {}).get("changes") or [] if isinstance(rec, dict) else [])
                           if e is not None]
                if changes:
                    self._by_uid[str(uid)] = changes
            if raw and not self._by_uid:
                raise ValueError("no usable entry")
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            self._by_uid = {}
            bad = f"{self.path}.bad-{int(time.time())}"  # daté : un second démarrage raté n'écrase pas le premier
            log.warning(f"ADDRESS HISTORY {self.path} UNREADABLE, STARTING EMPTY (KEPT AS {bad}): "
                        f"{type(exc).__name__}: {exc}")
            try:
                os.replace(self.path, bad)
            except OSError:
                pass

    def _payload(self, now=None):
        """Sous self.lock : ce qu'il faut écrire, numéroté (une écriture plus ancienne ne remplace pas une récente)."""
        self._seq += 1
        self._dirty = self._refreshed = False
        self._written = time.time() if now is None else now
        return self._seq, json.dumps({uid: {"changes": changes} for uid, changes in self._by_uid.items()})

    def _write(self, payload):
        """Hors de self.lock : le fil d'authentification n'attend jamais le disque."""
        seq, text = payload
        with self._write_lock:
            if seq <= self._written_seq:
                return
            try:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                st_files.write_private_atomic(self.path, text)
                self._written_seq = seq
            except Exception as exc:  # noqa: BLE001 - affichage seulement : jamais d'erreur pour la connexion
                log.warning(f"ADDRESS HISTORY NOT SAVED: {type(exc).__name__}: {exc}")
                with self.lock:
                    self._dirty = True  # réessayé au tick suivant

    def flush(self):
        """Écrit ce qui a changé (arrêt du serveur)."""
        with self.lock:
            payload = self._payload() if self._dirty or self._refreshed else None
        if payload:
            self._write(payload)

    def tick(self, connected, now=None, declared=None):
        """Boucle du serveur : les sondes connectées (uids) sont vues jusqu'à maintenant. Une sonde qui n'est plus
        déclarée (declared : uids de SERVER_CLIENT) et plus vue depuis DAYS jours est oubliée ; une sonde déclarée
        garde toujours sa dernière adresse. Écrit au plus toutes les FLUSH_S secondes après un changement,
        REFRESH_S quand seules les heures des connectées ont avancé."""
        now = time.time() if now is None else now
        payload = None
        with self.lock:
            for uid in connected:
                changes = self._by_uid.get(uid)
                if changes and changes[-1]["last_seen"] < now:
                    changes[-1]["last_seen"] = now
                    self._refreshed = True
            if declared is not None:
                keep = set(declared) | set(connected)
                for uid in [u for u, c in self._by_uid.items()
                            if u not in keep and c[-1]["last_seen"] < now - self.max_age]:
                    del self._by_uid[uid]
                    self._dirty = True
            since = None if self._written is None else now - self._written
            if (self._dirty and (since is None or not 0 <= since < FLUSH_S)) or \
                    (self._refreshed and (since is None or not 0 <= since < REFRESH_S)):
                payload = self._payload(now)
        if payload:
            self._write(payload)

    def seen(self, uid, address, now=None):
        """Connexion authentifiée de uid depuis address (mémoire seulement : tick() l'écrit)."""
        if not address:
            return
        now = time.time() if now is None else now
        with self.lock:
            changes = self._by_uid.setdefault(uid, [])
            if changes and changes[-1]["address"] == address:
                changes[-1]["last_seen"] = now
            else:
                changes.append({"address": address, "first_seen": now, "last_seen": now})
            floor = now - self.max_age
            kept = [c for c in changes[:-1] if c["last_seen"] >= floor][-(self.keep - 1):] if self.keep > 1 else []
            self._by_uid[uid] = kept + changes[-1:]
            self._dirty = True

    def left(self, uid, now=None):
        """Déconnexion : l'adresse en cours a été vue jusqu'à maintenant (mémoire seulement)."""
        now = time.time() if now is None else now
        with self.lock:
            changes = self._by_uid.get(uid)
            if not changes:
                return
            changes[-1]["last_seen"] = max(changes[-1]["last_seen"], now)
            self._dirty = True

    def changes(self, uid):
        """Du plus récent au plus ancien."""
        with self.lock:
            return [dict(c) for c in reversed(self._by_uid.get(uid) or [])]

    def last(self, uid):
        with self.lock:
            changes = self._by_uid.get(uid)
            return {"address": changes[-1]["address"], "at": changes[-1]["last_seen"]} if changes else None

    def rename(self, old, new):
        """Écrit tout de suite (geste de l'interface). Un historique déjà sous le nouveau nom (sonde retirée en
        éditant le fichier, ou une ancienne sonde de ce nom) n'est pas celui de cette sonde : il est remplacé."""
        with self.lock:
            if old in self._by_uid:
                if new in self._by_uid:
                    log.info(f"ADDRESS HISTORY OF {new} REPLACED BY THE ONE OF {old} (RENAMED)")
                self._by_uid[new] = self._by_uid.pop(old)
                payload = self._payload()
            else:
                payload = None
        if payload:
            self._write(payload)

    def drop(self, uid):
        with self.lock:
            payload = self._payload() if self._by_uid.pop(uid, None) is not None else None
        if payload:
            self._write(payload)


_STORE = []
_STORE_LOCK = threading.Lock()


def store():
    """Le carnet du serveur : <données>/client_addresses.json."""
    with _STORE_LOCK:
        if not _STORE:
            from lib.st_global import DefaultValues
            _STORE.append(AddressHistory(os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "client_addresses.json")))
            atexit.register(_STORE[0].flush)  # l'arrêt (signal → sys.exit) passe par atexit
        return _STORE[0]


def tick(dict_of_clients, config=None, now=None):
    """Boucle du serveur (syntraf.py) : jamais une erreur."""
    try:
        connected = [uid for uid, obj in list((dict_of_clients or {}).items())
                     if getattr(obj, "status", None) == "CONNECTED"]
        declared = None if config is None else [c.get("UID") for c in (config.get("SERVER_CLIENT") or [])
                                                 if isinstance(c, dict)]
        store().tick(connected, now, declared)
    except Exception as exc:  # noqa: BLE001
        log.warning(f"ADDRESS HISTORY NOT UPDATED: {type(exc).__name__}: {exc}")
