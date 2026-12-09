"""État de la sonde, lu par l'icône de la zone de notification (packaging/templates/syntraf-tray.pyw).

La sonde écrit status.json dans SYNTRAF_DATA_DIR (<préfixe>/app sous le superviseur) au plus toutes les WRITE_EVERY_S secondes, à chaque passage du chien de
garde. Le fichier hérite des droits du dossier data (sous ProgramData, lisible des utilisateurs du poste) : il ne
contient AUCUN secret (ni jeton, ni clé, ni configuration), seulement ce qu'affiche l'icône.

États visibles :
- connecting : la sonde démarre et n'a pas encore eu de session ;
- connected : session ouverte et authentifiée ;
- disconnected : plus de session ; « depuis » compte depuis la perte de la connexion (ou le démarrage), pas depuis
  le dernier essai : la sonde retente toutes les quelques secondes ;
- refused : le serveur refuse la sonde (en attente d'approbation, jeton refusé…) ; reste affiché d'un essai à l'autre
  tant qu'aucune session ne s'ouvre, sauf si le serveur devient injoignable.
"""
import json
import os
import threading
import time

FORMAT = 1
FILE_NAME = "status.json"
WRITE_EVERY_S = 5.0
REPLACE_TRIES = 4
STATES = ("connecting", "connected", "disconnected", "refused")


def version():
    from lib.st_global import DefaultValues
    return DefaultValues.SYNTRAF_VERSION


def default_path():
    from lib.st_global import DefaultValues
    return os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "status.json")  # FILE_NAME


def refresh_s(config):
    """Rythme d'écriture : celui du chien de garde (WATCHDOG_CHECK_RATE, 10 s par défaut), au moins WRITE_EVERY_S."""
    try:
        rate = float(((config or {}).get("GLOBAL") or {}).get("WATCHDOG_CHECK_RATE", 10))
    except (TypeError, ValueError):
        rate = 10.0
    return max(rate if rate == rate else 10.0, WRITE_EVERY_S)


class ProbeStatus:
    def __init__(self, started_at=None):
        self._lock = threading.Lock()
        self.started_at = time.time() if started_at is None else started_at
        self.state, self.state_since = "connecting", self.started_at
        self._problem = None
        self.delivered_at = None
        self._written_at = None

    def problem(self, text):
        """Raison de la prochaine déconnexion (serveur injoignable, nom introuvable…)."""
        with self._lock:
            self._problem = text

    def set_state(self, state, now=None, problem=None, failed=False):
        """FAILED : la tentative de connexion elle-même a échoué (réseau) ; elle remplace un refus affiché."""
        if state not in STATES:
            raise ValueError(f"unknown probe state {state!r}")
        now = time.time() if now is None else now
        with self._lock:
            current = self.state
            if state == "connecting":
                return  # un nouvel essai ne change pas l'état visible (déconnectée ou refusée depuis…)
            if state == "connected":
                if current != "connected":
                    self.state, self.state_since = "connected", now
                self._problem = None
                return
            if state == "refused":
                if current != "refused":
                    self.state, self.state_since = "refused", now
                self._problem = problem
                return
            # disconnected
            if current == "refused" and not failed:
                return  # fin de la session refusée : le refus reste la raison affichée
            if current in ("connected", "refused"):
                self.state, self.state_since = "disconnected", now
            elif current == "connecting":
                self.state = "disconnected"  # jamais connectée : « depuis » = le démarrage

    def delivered(self, now=None):
        """Un lot de mesures confirmé par le serveur."""
        with self._lock:
            self.delivered_at = time.time() if now is None else now

    def snapshot(self):
        with self._lock:
            return {"state": self.state, "state_since": self.state_since, "problem": self._problem,
                    "delivered_at": self.delivered_at}

    def write(self, config, threads_n_processes, backlog, path=None, now=None, mono=None):
        """Écrit status.json (remplacement atomique) si WRITE_EVERY_S est écoulé ; True si écrit. Jamais d'exception :
        l'icône est un plus, la sonde ne doit pas en souffrir. Cadence sur l'horloge monotone : une horloge reculée
        n'arrête pas les écritures."""
        now = time.time() if now is None else now
        mono = time.monotonic() if mono is None else mono
        if self._written_at is not None and mono - self._written_at < WRITE_EVERY_S:
            return False
        path = str(path or default_path())
        tmp = f"{path}.tmp-{os.getpid()}"
        try:
            client = (config or {}).get("CLIENT", {}) or {}
            kinds = [getattr(t, "syntraf_instance_type", None) for t in list(threads_n_processes or [])]
            data = {"format": FORMAT, "uid": client.get("CLIENT_UID"),
                    "server": f"{client.get('SERVER')}:{client.get('SERVER_PORT')}", "version": version(),
                    "pid": os.getpid(), "started_at": self.started_at, "updated_at": now}
            data.update(self.snapshot())
            data["refresh_s"] = refresh_s(config)
            data = {k: data[k] for k in ("format", "uid", "server", "version", "pid", "started_at", "updated_at",
                                         "refresh_s", "state", "state_since", "problem")}
            data["flows"] = {"sent": kinds.count("CONNECTOR"), "received": kinds.count("LISTENER")}
            data["backlog"] = int(backlog or 0)
            data["delivered_at"] = self.delivered_at
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            # Windows : l'icône qui lit le fichier au même instant fait refuser le remplacement (PermissionError)
            for attempt in range(REPLACE_TRIES):
                try:
                    os.replace(tmp, path)
                    break
                except PermissionError:
                    if attempt == REPLACE_TRIES - 1:
                        raise
                    time.sleep(0.05)
            self._written_at = mono
            return True
        except Exception:  # noqa: BLE001 - dossier absent, disque plein, fichier ouvert par l'icône…
            try:
                os.remove(tmp)
            except OSError:
                pass
            return False


STATUS = ProbeStatus()
