"""Dernière release annoncée par chaque sonde à son authentification, gardée sur disque (<données>/client_releases.json).

Après un redémarrage du serveur, une sonde pas encore revenue n'a pas de release connue en mémoire : une mise à jour
demandée pour elle était ignorée (« offline ») au lieu d'être mise en file jusqu'à sa reconnexion (B227). Ce carnet ne
dit pas ce qui tourne (seule l'authentification le dit) : il dit seulement qu'elle sait se mettre à jour à distance.
"""
import json
import logging
import os
import threading

log = logging.getLogger("syntraf." + __name__)


class ReleaseMemory:
    def __init__(self, path):
        self.path, self.lock, self.releases = str(path), threading.Lock(), {}
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            self.releases = {str(k): str(v) for k, v in data.items() if v} if isinstance(data, dict) else {}
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning(f"client releases {self.path} unreadable, starting empty: {type(exc).__name__}: {exc}")

    def remember(self, uid, release):
        """Release annoncée à l'authentification ; None (version sans mise à jour à distance) l'oublie."""
        if not uid:
            return
        with self.lock:
            if self.releases.get(uid) == (release or None):
                return
            if release:
                self.releases[uid] = str(release)
            else:
                self.releases.pop(uid, None)
            self._save()

    def forget(self, uid):
        """Sonde supprimée ou oubliée : recréée sous ce nom, elle n'a pas de release connue (B235)."""
        self.remember(uid, None)

    def rename(self, old, new):
        """Sonde renommée : sa dernière release la suit (B235)."""
        with self.lock:
            if old not in self.releases:
                return
            self.releases[new] = self.releases.pop(old)
            self._save()

    def last(self, uid):
        with self.lock:
            return self.releases.get(uid)

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.releases, f)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning(f"CLIENT RELEASES NOT SAVED: {exc}")


_STORE = []


def memory():
    """Le carnet du serveur : <données>/client_releases.json."""
    if not _STORE:
        from lib.st_global import DefaultValues
        _STORE.append(ReleaseMemory(os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "client_releases.json")))
    return _STORE[0]
