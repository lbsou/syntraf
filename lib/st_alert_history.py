"""Historique des alertes sur disque : il survit aux redémarrages du serveur.

- <données>/alerts_history.jsonl : une ligne JSON par alerte refermée (flux hors baseline et santé de SYNTRAF), dans
  l'ordre de fermeture ; gardée RETENTION_DAYS jours (purge au plus une fois par jour, par réécriture).
- <données>/alerts_open.json : alertes ouvertes de chaque carnet, réécrit à chaque ouverture ou fermeture ; au
  démarrage, elles reprennent avec leur heure d'ouverture au lieu d'être oubliées puis rouvertes.

Bibliothèque standard ; écrit hors du verrou du carnet (lib/st_baseline.AlertBook._flush). JSON en ASCII : un
substitut isolé (texte repris d'un fichier édité) ne fait jamais échouer une écriture.
"""
import json
import os
import threading
import time

RETENTION_DAYS = 90
HISTORY_FILE = "alerts_history.jsonl"
OPEN_FILE = "alerts_open.json"
PURGE_EVERY_S = 86400
STOP_AFTER = 200  # lignes de suite bien plus vieilles que la période avant d'arrêter la lecture
ORDER_SLACK_S = 86400  # une alerte d'un flux retiré se ferme à sa dernière activité, écrite après d'autres


def _reverse_lines(path, chunk=1 << 16):
    """Lignes du fichier, de la dernière à la première, sans le lire en entier."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos, rest = f.tell(), b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            lines = (f.read(step) + rest).split(b"\n")
            rest = lines.pop(0)
            for raw in reversed(lines):
                if raw.strip():
                    yield raw
        if rest.strip():
            yield rest


def _text(alert):
    return " ".join(str(alert.get(k, "")) for k in ("MESH_GROUP", "CLIENT", "SERVER", "SUBJECT", "METRIC",
                                                    "explanation")).lower()


class AlertHistory:
    def __init__(self, directory, days=RETENTION_DAYS):
        self.directory, self.days = str(directory), days
        self.path = os.path.join(self.directory, HISTORY_FILE)
        self.open_path = os.path.join(self.directory, OPEN_FILE)
        self.lock = threading.Lock()
        self._purged_at = 0.0

    # ------------------------------------------------------------------ alertes refermées

    def append(self, alert, now=None):
        now = time.time() if now is None else now
        with self.lock:
            os.makedirs(self.directory, exist_ok=True)
            with open(self.path, "a+b") as f:
                # B214 : une dernière ligne tronquée (arrêt brutal) ne doit pas absorber celle-ci
                f.seek(0, os.SEEK_END)
                cut = False
                if f.tell():
                    f.seek(-1, os.SEEK_END)
                    cut = f.read(1) != b"\n"
                f.write((b"\n" if cut else b"") + (json.dumps(alert, default=str) + "\n").encode())
            if now - self._purged_at >= PURGE_EVERY_S:
                self._purge(now)

    def _purge(self, now):
        """Retire les alertes refermées depuis plus de days jours (réécriture atomique)."""
        self._purged_at = now
        floor = now - self.days * 86400
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            return
        kept = []
        for line in lines:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            if isinstance(a, dict) and (a.get("closed_at") or 0) >= floor:
                kept.append(line if line.endswith("\n") else line + "\n")
        if len(kept) != len(lines):
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(kept)
            os.replace(tmp, self.path)

    def query(self, since=None, until=None, kind="", text="", metric="", limit=500, book=""):
        """Alertes refermées, les plus récentes d'abord. kind : "health" (SYNTRAF), "flow" (hors baseline), "target" (cibles externes) ou tout ;
        text : mots (tous requis, sans casse) dans le groupe, le flux, la sonde, la métrique ou l'explication."""
        words = (text or "").lower().split()
        out, older = [], 0
        if not os.path.exists(self.path):
            return out
        # Sans le verrou : le fichier ne fait que grandir (une purge le remplace d'un bloc, os.replace) ; un ajout
        # n'attend plus derrière la lecture d'un gros historique (B214)
        try:
            for raw in _reverse_lines(self.path):
                try:
                    a = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(a, dict):
                    continue
                closed = a.get("closed_at") or 0
                if until is not None and closed > until:
                    continue
                if since is not None and closed < since:
                    # fichier dans l'ordre de fermeture, à peu près : une alerte d'un flux retiré se ferme à sa dernière
                    # activité, écrite après d'autres (B211) ; arrêt après STOP_AFTER lignes de suite bien plus vieilles
                    older = older + 1 if closed < since - ORDER_SLACK_S else 0
                    if older >= STOP_AFTER:
                        break
                    continue
                older = 0
                if kind and (a.get("KIND") if a.get("KIND") in ("health", "target") else "flow") != kind:
                    continue
                if book and a.get("BOOK") != book:
                    continue
                if metric and a.get("METRIC") != metric:
                    continue
                if words and not all(w in _text(a) for w in words):
                    continue
                out.append(a)
                if len(out) >= limit:
                    break
        except FileNotFoundError:
            pass
        return out

    # ------------------------------------------------------------------ alertes ouvertes

    def save_open(self, name, alerts):
        with self.lock:
            state = self._read_open()
            state[name] = alerts
            os.makedirs(self.directory, exist_ok=True)
            tmp = self.open_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(state, f, default=str)
            os.replace(tmp, self.open_path)

    def load_open(self, name):
        with self.lock:
            alerts = self._read_open().get(name)
            # un carnet abîmé (null, nombre, texte) se lit vide : les autres carnets reprennent quand même
            return [a for a in alerts if isinstance(a, dict) and a.get("key")] if isinstance(alerts, list) else []

    def _read_open(self):
        try:
            with open(self.open_path, encoding="utf-8") as f:
                state = json.load(f)
            return state if isinstance(state, dict) else {}
        except (OSError, ValueError):
            return {}


_HISTORY = []


def history():
    """L'historique du serveur, dans <données>/."""
    if not _HISTORY:
        from lib.st_global import DefaultValues
        _HISTORY.append(AlertHistory(DefaultValues.SYNTRAF_DATA_DIR))
    return _HISTORY[0]
