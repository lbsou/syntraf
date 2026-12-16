"""Mise à jour d'un client SYNTRAF : installation d'une release à côté de la version en place, démarrage supervisé,
confirmation et retour arrière automatique.

Disposition, sous le dossier d'installation en place (« base », installé une fois à la main) :
  releases/state.json         {"current", "previous", "pending", "failed"}
  releases/<id>/              sources de la release (et venv/ si la release apporte ses paquets)

Le service (systemd, service Windows) lance toujours « python syntraf.py » de la base. syntraf.py ne fait alors que
superviser (supervise) : il démarre la version courante comme sous-processus. Une version nouvellement installée est
« en attente » tant qu'elle n'a pas confirmé (connexion au serveur réussie, config reçue) ; si elle n'y parvient pas
en MAX_ATTEMPTS démarrages ou en CONFIRM_GRACE_S secondes, on revient à la précédente.

Le superviseur de l'installation (ce module, tel qu'il est dans <base>/lib) n'est jamais remplacé par une mise à
jour à distance. Seule exception, voulue : un enfant confirmé peut le remplacer (maybe_upgrade_supervisor) quand sa
propre copie porte un SUPERVISOR_VERSION plus grand, après un essai préalable, puis le service relance le superviseur.

Interpréteur : une release à wheelhouse a son propre venv (dans son dossier) ; une release sans wheelhouse n'en a pas et
tourne avec l'interpréteur de l'installation (celui du superviseur), dont les paquets doivent couvrir ses exigences. Les
releases ne partagent jamais un environnement Python (seul le .python d'anciennes versions, sur les hôtes déjà déployés,
désigne encore le venv d'une autre : _refuse_if_in_use et _protect_pythons le ménagent).

Module sans dépendance externe (il tourne avant l'import du reste de SYNTRAF) : bibliothèque standard, et
lib/st_release.py. Le superviseur n'importe rien d'autre.
"""
import collections
import hashlib
import json
import logging
import ntpath
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from lib import st_release

log = logging.getLogger("syntraf." + __name__)

STATE_FILE = "state.json"
UPGRADE_FILE = "supervisor_upgrade.json"   # compteur de relève : hors de state.json, que le superviseur v1 réécrit à 5 champs
MAX_ATTEMPTS = 3
CONFIRM_GRACE_S = 600
KEEP_RELEASES = 3
EXIT_RESTART = 75          # code de sortie du processus SYNTRAF : « redémarre-moi (nouvelle version) »
ENV_CHILD = "SYNTRAF_SUPERVISED"
ENV_RELEASE = "SYNTRAF_RELEASE_ID"
ENV_BASE = "SYNTRAF_BASE_DIR"
ENV_STOP = "SYNTRAF_STOP_FILE"   # fichier dont l'apparition demande l'arrêt propre de l'enfant (sans console)
INSTALLING = ".installing"       # marque d'une release à wheelhouse dont le venv n'est pas fini (retirée à la fin)
ORPHAN_MIN_AGE_S = 3600          # un reste d'installation ou de téléchargement plus jeune peut être en cours
CACHE_DIRS = {"dist"}            # sous releases/ : cache d'archives du serveur (st_release.builtin), pas une release
STATE_TRIES = 5                  # lecture / remplacement de state.json : accès concurrent passager (Windows)
STATE_RETRY_S = 0.03

# Échéance de confirmation et réseau : tant que le serveur est injoignable (réseau), la release en attente ne peut pas
# se confirmer ; l'enfant avance pending.since (au plus une fois par minute), jusqu'à MAX_NETWORK_HOLD_S après le
# premier report (pending.held_since). Au-delà, l'échéance court : une sonde ne reste pas indéfiniment sur une release
# qu'elle n'a jamais pu confirmer. Les plantages comptent toujours (MAX_ATTEMPTS).
HOLD_MIN_INTERVAL_S = 60
MAX_NETWORK_HOLD_S = 86400

# Relève du superviseur. Version du superviseur que porte CE fichier ; l'installation en a une (lue par regex dans son
# texte : absente = 1, les superviseurs d'avant la relève).
# 3 : relance l'enfant après un plantage (B224). Ligne seule : des scripts la lisent telle quelle (lab/e2e).
SUPERVISOR_VERSION = 3
EXIT_SUPERVISOR_UPGRADE = 76   # code de sortie de l'enfant : « mon superviseur vient d'être remplacé, relance-le »
ENV_SUPERVISOR_PYTHON = "SYNTRAF_SUPERVISOR_PYTHON"        # posé par un superviseur v2+ : son interpréteur (0.45.46 : absent)
ENV_SUPERVISOR_VERSION = "SYNTRAF_SUPERVISOR_VERSION"      # posé par un superviseur v2+ dans l'environnement de l'enfant
ENV_RESTARTER = "SYNTRAF_SUPERVISOR_RESTARTER"             # =1 : un relanceur existe (tests, lab)
ENV_UPGRADE_AFTER = "SYNTRAF_SUPERVISOR_UPGRADE_AFTER_S"   # surcharge de SUPERVISOR_UPGRADE_AFTER_S (tests)
ENV_HANDOVER_AT = "SYNTRAF_SUPERVISOR_HANDOVER_AT"         # garde-fou contre une relance en boucle (superviseur v2+)
SUPERVISOR_UPGRADE_AFTER_S = 600     # l'enfant a confirmé et tourne depuis au moins cette durée
SUPERVISOR_UPGRADE_TRIES = 3         # tentatives par version, espacées d'au moins SUPERVISOR_UPGRADE_SPACING_S
SUPERVISOR_UPGRADE_SPACING_S = 3600
SUPERVISOR_FILES = ("st_release.py", "st_updater.py")   # dans cet ordre : st_updater dépend de st_release
SERVICE_LAUNCHER = "syntraf-service.cmd"                # Windows : action de la tâche planifiée, à côté de app/
TRIAL_TIMEOUT_S = 30
POWERSHELL_TIMEOUT_S = 30

# Plantage de l'enfant (code ≠ 0) hors essai d'une release : relancé après un délai qui double à chaque plantage
# rapproché ; un fonctionnement d'au moins CRASH_STABLE_S le ramène au minimum. La tâche planifiée Windows ne relance
# pas une tâche sortie en erreur (RestartCount ne couvre que l'échec du lancement) : sans cela, la sonde restait arrêtée.
EXIT_CONFIG = 78                # code de sortie de l'enfant : configuration refusée (EX_CONFIG), arrêt voulu
DELIBERATE_EXITS = (0, 2, EXIT_CONFIG)   # 2 : arguments refusés (argparse) ; jamais relancés comme un plantage
# Refus passager (configuration illisible ou invalide, autre instance en marche) : relancé après le délai, sans compter
# comme un plantage de la release (B233)
EXIT_RETRY_LATER = 79
CRASH_RESTART_MIN_S = 10
CRASH_RESTART_MAX_S = 300
CRASH_STABLE_S = 600
# Release confirmée qui plante CRASH_ROLLBACK_AFTER fois de suite, chaque fois avant CRASH_STABLE_S : rendue à la
# version précédente (B232) ; l'installation en place n'a rien vers quoi revenir, elle est seulement relancée
CRASH_ROLLBACK_AFTER = 5
HELPER_WAIT_SUPERVISOR_S = 180
HELPER_WAIT_TASK_S = 120
_STARTED = time.time()
_PARENT = os.getppid()   # le superviseur au démarrage : un autre parent plus tard = il est mort (orphelin recueilli)
_VERSION_RE = re.compile(rb"^SUPERVISOR_VERSION\s*=\s*(\d+)", re.MULTILINE)

Choice = collections.namedtuple("Choice", "release_id directory python")


class UpdateError(Exception):
    pass


# --------------------------------------------------------------------------------------------------------- état

def _releases(base):
    return os.path.join(base, "releases")


DIR_RETRY_BUDGET_S = 8.0        # suppression / renommage d'un dossier de release refusés passagèrement (Windows) ;
                                 # sous le délai du canal (15 s) : l'installation tourne dans le fil de session


def _retry_dir(action, budget_s=None):
    """ACTION (suppression ou renommage d'un dossier) réessayée sur PermissionError avec des attentes croissantes
    (0,25 s, 0,5 s, 1 s, 2 s, 4 s), DIR_RETRY_BUDGET_S au total ; la dernière erreur est remontée telle quelle."""
    budget = DIR_RETRY_BUDGET_S if budget_s is None else budget_s
    waited, delay = 0.0, 0.25
    while True:
        try:
            return action()
        except PermissionError:
            if waited + delay > budget:
                raise
            time.sleep(delay)
            waited += delay
            delay = min(delay * 2, 8.0)


def _retry_locked(action):
    """Windows : ouvrir ou remplacer state.json pendant qu'un autre processus l'ouvre lève PermissionError ; l'autre
    a fini en quelques millisecondes. Quelques essais rapprochés, puis l'erreur est remontée telle quelle."""
    for attempt in range(1, STATE_TRIES + 1):
        try:
            return action()
        except PermissionError:
            if attempt == STATE_TRIES:
                raise
            time.sleep(STATE_RETRY_S * attempt)


def _load_state(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _text(value):
    return value if isinstance(value, str) and value else None


def _count(value, default):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else default


def read_state(base):
    """État du superviseur, toujours complet : un champ absent ou d'un autre type reprend sa valeur par défaut. Un
    fichier vide, tronqué ou qui n'est pas un objet JSON est signalé dans le journal (on repart de la version de base)."""
    path = os.path.join(_releases(base), STATE_FILE)
    try:
        state = _retry_locked(lambda: _load_state(path))
    except FileNotFoundError:
        state = {}
    except ValueError as exc:
        log.warning(f"{path} is empty or unreadable ({exc}): starting from the installed version")
        state = {}
    if not isinstance(state, dict):
        log.warning(f"{path} does not hold a JSON object: starting from the installed version")
        state = {}
    pending = state.get("pending")
    if isinstance(pending, dict) and _text(pending.get("id")):
        pending = dict(pending, since=_count(pending.get("since"), None), attempts=int(_count(pending.get("attempts"), 0)))
    else:
        pending = None
    failed = state.get("failed")
    failed = [dict(f) for f in failed if isinstance(f, dict) and _text(f.get("id"))] if isinstance(failed, list) else []
    return {"current": _text(state.get("current")), "previous": _text(state.get("previous")), "pending": pending,
            "failed": failed, "restart": bool(state.get("restart", False))}


def _write_json(directory, name, data, prefix, before_replace=None):
    """Écrit DIRECTORY/NAME par un temporaire du même dossier, forcé sur disque, puis remplacé. BEFORE_REPLACE, s'il
    est donné, est appelé juste avant le remplacement : s'il renvoie False, rien n'est remplacé (renvoie False)."""
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())   # sur le disque avant de remplacer : une coupure ne laisse pas un fichier vide
        if before_replace is not None and not before_replace():
            os.remove(tmp)
            return False
        _retry_locked(lambda: os.replace(tmp, os.path.join(directory, name)))
        return True
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _write_state(base, state, before_replace=None):
    return _write_json(_releases(base), STATE_FILE, state, ".state-", before_replace)


def _identity(raw):
    """Ce qu'un retour arrière, un stage ou une demande de redémarrage change : si cela bouge entre la lecture et le
    remplacement de state.json, l'état lu est périmé."""
    pending = raw.get("pending")
    return json.dumps([raw.get("current"), pending.get("id") if isinstance(pending, dict) else None,
                       raw.get("failed"), raw.get("restart")], sort_keys=True)


def _update_state(base, mutate):
    """Lecture-modification-écriture de state.json sur son JSON brut : seuls les champs que MUTATE change sont
    modifiés (les champs inconnus, d'une version plus récente ou plus ancienne, sont conservés tels quels). MUTATE
    renvoie False pour ne rien écrire. Renvoie True si le fichier a été écrit ; un fichier absent ou illisible n'est
    pas créé ici. Pas de verrou (un ancien superviseur n'en connaît pas) : juste avant le remplacement le fichier est
    relu, et si current, pending.id, failed ou restart ont changé depuis la lecture (retour arrière du superviseur,
    stage), l'écriture est abandonnée, pour ne pas rendre courante une release qu'on vient d'écarter."""
    path = os.path.join(_releases(base), STATE_FILE)
    try:
        raw = _retry_locked(lambda: _load_state(path))
    except (FileNotFoundError, ValueError):
        return False
    if not isinstance(raw, dict):
        return False
    seen = _identity(raw)
    if mutate(raw) is False:
        return False

    def unchanged():
        try:
            fresh = _retry_locked(lambda: _load_state(path))
        except (OSError, ValueError):
            return False
        return isinstance(fresh, dict) and _identity(fresh) == seen

    return _write_state(base, raw, before_replace=unchanged)


def _read_upgrade(base):
    """Compteur de relève du superviseur (releases/supervisor_upgrade.json) : {"to", "attempts", "at"} ou None."""
    try:
        data = _retry_locked(lambda: _load_state(os.path.join(_releases(base), UPGRADE_FILE)))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return {"to": int(_count(data.get("to"), 0)), "attempts": int(_count(data.get("attempts"), 0)),
            "at": _count(data.get("at"), 0)}


def _write_upgrade(base, record):
    """RECORD None : compteur effacé."""
    if record is None:
        try:
            os.remove(os.path.join(_releases(base), UPGRADE_FILE))
        except FileNotFoundError:
            pass
        return
    _write_json(_releases(base), UPGRADE_FILE, record, ".supervisor-upgrade-")


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def hold_confirmation(base, release_id, now=None):
    """Côté enfant : la release RELEASE_ID attend sa confirmation et le serveur est injoignable (réseau). Son échéance
    ne doit pas courir tant qu'aucune connexion n'est possible : pending.since avance à maintenant, au plus une fois par
    HOLD_MIN_INTERVAL_S, et le premier report est noté (pending.held_since). Plus de report au-delà de
    MAX_NETWORK_HOLD_S. Efficace aussi sous un ancien superviseur : il relit pending.since à chaque passage. Renvoie
    True si l'échéance a été reportée."""
    now = time.time() if now is None else now

    def mutate(raw):
        pending = raw.get("pending")
        if not isinstance(pending, dict) or pending.get("id") != release_id:
            return False
        since, held = _number(pending.get("since")), _number(pending.get("held_since"))
        if since is None or now - since < HOLD_MIN_INTERVAL_S:
            return False   # pas démarrée (since posé par choose), ou reportée il y a moins d'une minute
        if held is not None and now - held > MAX_NETWORK_HOLD_S:
            return False
        if held is None:
            pending["held_since"] = now
        pending["since"] = now

    try:
        return _update_state(base, mutate)
    except OSError as exc:
        log.warning(f"confirmation deadline not postponed: {exc}")
        return False


def hold_possible(base, release_id, now=None):
    """Lecture seule : hold_confirmation reporterait-elle maintenant l'échéance de RELEASE_ID (en attente, dernier report
    il y a au moins HOLD_MIN_INTERVAL_S, plafond non atteint) ? Évite la sonde réseau coûteuse dans les autres cas."""
    now = time.time() if now is None else now
    try:
        with open(os.path.join(_releases(base), STATE_FILE), encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return False
    pending = raw.get("pending") if isinstance(raw, dict) else None
    if not isinstance(pending, dict) or pending.get("id") != release_id:
        return False
    since, held = _number(pending.get("since")), _number(pending.get("held_since"))
    if since is None or now - since < HOLD_MIN_INTERVAL_S:
        return False
    return held is None or now - held <= MAX_NETWORK_HOLD_S


# ---------------------------------------------------------------------------------------------- installation

def _run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def release_python(directory):
    """Interpréteur d'une release : son venv s'il en a un, sinon celui noté à l'installation."""
    for candidate in (os.path.join(directory, "venv", "Scripts", "python.exe"),
                      os.path.join(directory, "venv", "bin", "python")):
        if os.path.isfile(candidate):
            return candidate
    try:
        with open(os.path.join(directory, ".python"), encoding="utf-8") as f:
            noted = f.read().strip()
    except FileNotFoundError:
        return sys.executable
    # Le python noté peut être le venv d'une release nettoyée depuis : on retombe sur celui de la base (le
    # superviseur, qui appelle ceci pour choisir quoi démarrer, tourne avec lui)
    return noted if noted and os.path.isfile(noted) else sys.executable


def _release_of(base, path):
    """Id de la release dont le dossier contient PATH (None : le chemin est hors de releases/). Le dossier du
    fichier est résolu, pas le fichier : le python d'un venv est un lien vers l'interpréteur de base."""
    if not path:
        return None
    path = os.path.abspath(path)
    try:
        full = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
        relative = os.path.relpath(full, os.path.realpath(_releases(base)))
    except ValueError:  # Windows : autre lecteur
        return None
    first = relative.split(os.sep)[0]
    return None if first in (os.curdir, os.pardir) or os.path.isabs(relative) else first


def _noted_python(directory):
    try:
        with open(os.path.join(directory, ".python"), encoding="utf-8") as f:
            return f.read().strip() or None
    except OSError:
        return None


def stage(base, archive, expected_sha256, release_id, python, force=False):
    """Vérifie et installe une release ; elle devient la version courante, « en attente » de confirmation.
    Renvoie son dossier. La version en place n'est pas modifiée. Une release déjà présente sous le même id est
    reconstruite (jamais réutilisée), sauf si son dossier porte un interpréteur en usage (_refuse_if_in_use)."""
    _restore_aside(base)
    state = read_state(base)
    if not force and any(f["id"] == release_id for f in state["failed"]):
        raise UpdateError(f"release {release_id} already failed on this client; force it to try again")
    actual = st_release.file_sha256(archive)
    if actual != expected_sha256:
        raise UpdateError(f"checksum mismatch for {release_id} (got {actual[:12]}…): download corrupted")

    target = os.path.join(_releases(base), release_id)
    _refuse_if_in_use(base, state, release_id, python)
    _install_release(base, archive, release_id, python, target)

    if state["current"] != release_id and not (state["pending"] and state["pending"]["id"] == state["current"]):
        # Une release encore en attente n'est pas un point de retour : « previous » reste la dernière confirmée
        state["previous"] = state["current"]
    state["current"] = release_id
    state["pending"] = {"id": release_id, "since": None, "attempts": 0}
    state["failed"] = [f for f in state["failed"] if f["id"] != release_id]
    _write_state(base, state)
    _clean(base, state)
    return target


def _refuse_if_in_use(base, state, release_id, python):
    """Lève UpdateError, sans rien supprimer, si le dossier de RELEASE_ID existe et que l'interpréteur en cours
    d'exécution (celui-ci, PYTHON) ou celui qu'une release conservée (courante, précédente, en attente) note (.python)
    y vit : le supprimer casserait la release qui en dépend (Windows : fichier ouvert, release à moitié effacée ; Linux :
    le .python d'une release confirmée pointe dans le vide, et un superviseur 0.45.46 plante en boucle). Les
    installations d'aujourd'hui n'écrivent plus de .python hors de celui de leur propre venv : ceci protège les hôtes
    déjà déployés (références croisées d'anciennes versions)."""
    if not os.path.isdir(os.path.join(_releases(base), release_id)):
        return
    users = []
    for exe in (sys.executable, python):
        if _release_of(base, exe) == release_id:
            users.append("the running interpreter")
            break
    kept = {state["current"], state["previous"], (state["pending"] or {}).get("id")} - {None, release_id}
    for rid in sorted(kept):
        noted = _noted_python(os.path.join(_releases(base), rid))
        if noted and os.path.isfile(noted) and _release_of(base, noted) == release_id:
            users.append(f"release {rid}")
    if users:
        raise UpdateError(f"release {release_id} is already installed and its Python is used by {', '.join(users)}: "
                          f"not rebuilt (reinstall the client if it keeps failing)")


def _install_release(base, archive, release_id, python, target):
    """Extrait ARCHIVE dans TARGET (qui n'existe pas, ou est reconstruit : _refuse_if_in_use est passé) ; crée le venv
    d'une release à wheelhouse. Une release sans wheelhouse n'a ni venv ni .python : elle tourne avec l'interpréteur de
    l'installation, dont les paquets sont comparés à ses exigences (_check_installation_packages)."""
    tmp = target + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    if os.path.lexists(tmp):         # reste d'un essai précédent, verrouillé : ne pas extraire par-dessus
        tmp = _unique_tmp(target, "new")
    try:
        st_release.safe_extract(archive, tmp)
        manifest = st_release.read_manifest(tmp)
        if manifest.get("id") != release_id:
            raise UpdateError(f"the archive contains release {manifest.get('id')}, not {release_id}")
        if not manifest.get("has_wheelhouse"):
            _check_installation_packages(tmp, base)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    # Windows : un dossier fraîchement extrait (ou un ancien dossier cible) peut rester ouvert quelques secondes par un
    # autre processus (antivirus qui analyse les fichiers neufs, indexeur) : suppression et renommage refusés
    # (WinError 5). Réessais pendant DIR_RETRY_BUDGET_S au plus avant d'abandonner (W34650, production).
    # Une release déjà présente n'est jamais supprimée avant que la nouvelle ait pris sa place : elle est d'abord mise
    # de côté d'un bloc (un renommage refusé ne change rien ; un rmtree laisserait un dossier à moitié vide), puis
    # remise en place si la suite échoue. Le reste a un nom en « .tmp » : _clean le retire, un superviseur ancien
    # l'ignore.
    old = None
    if os.path.lexists(target):
        old = _unique_tmp(target, "old")
        try:
            _retry_dir(lambda: os.replace(target, old))
        except OSError as exc:       # un fichier ouvert : rien n'a changé, la release en place est intacte
            shutil.rmtree(tmp, ignore_errors=True)
            raise UpdateError(f"the previous installation of {release_id} cannot be set aside (a file stays open: "
                              f"antivirus?): {exc}")
        try:    # datée de maintenant : un ancien superviseur (qui retire les « .tmp » de plus d'une heure) la laisse
            os.utime(old)
        except OSError:
            pass

    def put_back():
        """La suite a échoué : l'ancienne release reprend sa place (la cible est absente ou retirée avant)."""
        if old is None:
            return
        try:
            _retry_dir(lambda: os.replace(old, target))
        except OSError as exc:
            log.error(f"release {release_id}: the previous installation could not be put back from {old}: {exc}")

    if manifest.get("has_wheelhouse") and old is not None:
        # Marque « installation en cours » : si le processus est tué avant la fin du venv, _restore_aside sait que la
        # copie en place est incomplète et remet l'ancienne (sans marque, une copie sans venv passerait pour complète).
        try:
            with open(os.path.join(tmp, INSTALLING), "w", encoding="utf-8") as f:
                f.write("installing\n")
        except OSError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            put_back()
            raise UpdateError(f"the release {release_id} cannot be prepared: {exc}")
    try:
        _retry_dir(lambda: os.replace(tmp, target))
    except OSError as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        put_back()
        raise UpdateError(f"the release {release_id} cannot be moved into place (a file stays open: antivirus?): "
                          f"{exc}")
    if manifest.get("has_wheelhouse"):
        # Le venv est créé à sa place définitive : un venv contient des chemins absolus, il ne se déplace pas.
        try:
            _run([python, "-m", "venv", os.path.join(target, "venv")])
            _run([release_python(target), "-m", "pip", "install", "--no-index", "--find-links",
                  os.path.join(target, st_release.WHEELHOUSE), "-r",
                  os.path.join(target, st_release.CLIENT_REQUIREMENTS)])
            if old is not None:
                os.remove(os.path.join(target, INSTALLING))
        except Exception as exc:
            _discard_failed_copy(target, release_id)
            put_back()
            raise UpdateError(f"installing the release's Python packages failed: {exc}")
    if old is not None:
        shutil.rmtree(old, ignore_errors=True)   # un reste verrouillé sera retiré par _clean


def _discard_failed_copy(target, release_id):
    """Copie dont le venv ou pip a échoué : écartée d'un bloc (réessais DIR_RETRY_BUDGET_S, comme la mise de côté d'une
    release), puis supprimée ; un reste verrouillé porte un nom en « .tmp », _clean le retire. Si même le renommage est
    refusé, la copie est vidée de son syntraf.py : elle n'est plus une release, et _restore_aside la remplacera."""
    gone = _unique_tmp(target, "del")
    try:
        _retry_dir(lambda: os.replace(target, gone))
    except OSError as exc:
        log.error(f"release {release_id}: the failed copy cannot be set aside: {exc}")
        try:
            os.remove(os.path.join(target, "syntraf.py"))
        except OSError:
            pass
        shutil.rmtree(target, ignore_errors=True)
        return
    shutil.rmtree(gone, ignore_errors=True)


_ASIDE = re.compile(r"^(?P<id>.+)\.old-(?P<ns>\d+)\.tmp$")


def _is_release(path):
    return os.path.isfile(os.path.join(path, "syntraf.py"))


def _complete(path):
    """Release utilisable : syntraf.py présent et installation terminée (pas de marque INSTALLING)."""
    return _is_release(path) and not os.path.lexists(os.path.join(path, INSTALLING))


def _restore_aside(base):
    """Une release mise de côté par _install_release (« <id>.old-….tmp ») puis abandonnée par un arrêt brutal (la
    fenêtre est longue : venv et pip) reprend sa place si <id> n'est plus une release complète (absente, sans
    syntraf.py, ou marquée INSTALLING). Appelée avant tout choix
    (choose), toute installation (stage) et tout nettoyage (_clean) : le superviseur garde le code de l'installation,
    l'enfant celui de la release, les deux la font. Un échec est journalisé, jamais levé ; le dossier reste alors en
    place et _clean ne le supprime pas."""
    directory = _releases(base)
    try:
        names = os.listdir(directory)
    except OSError:
        return
    newest = {}
    for d in names:
        m = _ASIDE.match(d)
        if m and _complete(os.path.join(directory, d)):  # B424 : une copie marquée INSTALLING n'est jamais remise
            if m["id"] not in newest or int(m["ns"]) > int(_ASIDE.match(newest[m["id"]])["ns"]):
                newest[m["id"]] = d
    for release_id, d in newest.items():
        target, aside = os.path.join(directory, release_id), os.path.join(directory, d)
        try:
            if os.path.lexists(target):
                if _complete(target):
                    continue
                # copie incomplète (arrêt pendant venv ou pip) ou coquille sans syntraf.py : écartée, l'ancienne revient
                _retry_dir(lambda: os.replace(target, _unique_tmp(target, "del")))
            _retry_dir(lambda: os.replace(aside, target))
            log.warning(f"release {release_id}: put back from {d} (an installation was interrupted)")
        except OSError as exc:
            log.error(f"release {release_id}: cannot be put back from {d}: {exc}")


def _unique_tmp(target, tag):
    """Nom de dossier jetable à côté de TARGET : se termine par « .tmp » (_clean le retire ; un superviseur ancien ne le
    prend pas pour une release)."""
    return f"{target}.{tag}-{time.time_ns()}.tmp"


_REQUIREMENT = re.compile(r"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?:===?\s*([^\s;,]+))?")
_PACKAGES_CODE = ("import importlib.metadata as m, re\n"
                  "for d in m.distributions():\n"
                  "    n = d.metadata['Name']\n"
                  "    if n:\n"
                  "        print(re.sub(r'[-_.]+', '-', n).lower(), d.version)\n")
PACKAGES_TIMEOUT_S = 30


def _normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


_PEP440 = re.compile(
    r"""^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?
    (?P<post>(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$""", re.IGNORECASE | re.VERBOSE)
_PRE_ALIASES = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}


def _parse_version(version):
    """Version PEP 440 normalisée (sans packaging) : (époque, segments, préversion, post, dev, local) ; None si le texte
    n'est pas une version PEP 440. Alias de préversion (alpha, beta, c, pre, preview), « -N » et « rev/r » = post,
    séparateurs « . - _ » et casse sans effet, « 0! » = pas d'époque."""
    m = _PEP440.match(version)
    if not m:
        return None
    pre = (_PRE_ALIASES.get(m["pre_l"].lower(), m["pre_l"].lower()), int(m["pre_n"] or 0)) if m["pre_l"] else None
    post = int(m["post_n1"]) if m["post_n1"] is not None else (int(m["post_n2"] or 0) if m["post_l"] else None)
    dev = int(m["dev_n"] or 0) if m["dev_l"] else None
    local = (tuple(int(p) if p.isdigit() else p for p in re.split(r"[-_.]", m["local"].lower()))
             if m["local"] else None)
    return int(m["epoch"] or 0), tuple(int(p) for p in m["release"].split(".")), pre, post, dev, local


def _version_key(version):
    """Clé d'ordre PEP 440 d'une version (même ordre que packaging) ; None si elle n'est pas lisible."""
    parsed = _parse_version(version)
    if parsed is None:
        return None
    epoch, release, pre, post, dev, local = parsed
    if pre is None and post is None and dev is not None:
        pre_key = (-1, 0)                                   # 1.0.dev1 < 1.0a1
    else:
        pre_key = (("a", "b", "rc").index(pre[0]), pre[1]) if pre else (3, 0)
    return (epoch, _trimmed(release), pre_key, (1, post) if post is not None else (0, 0),
            (0, dev) if dev is not None else (1, 0),
            (1, tuple((1, p, "") if isinstance(p, int) else (0, 0, p) for p in local)) if local else (0, ()))


_MARKER_TOKEN = re.compile(r"""\s*(?:(?P<str>'[^']*'|"[^"]*")|(?P<op>===|==|!=|<=|>=|~=|<|>)|(?P<par>[()])"""
                           r"""|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))""")
_MARKER_VERSIONS = ("python_version", "python_full_version")


def _marker_environment():
    return {"sys_platform": sys.platform, "platform_system": platform.system(), "os_name": os.name,
            "python_version": ".".join(platform.python_version_tuple()[:2]),
            "python_full_version": platform.python_version(), "platform_machine": platform.machine(),
            "implementation_name": sys.implementation.name,
            "platform_python_implementation": platform.python_implementation(),
            "platform_release": platform.release(), "platform_version": platform.version(),
            "implementation_version": "{0.major}.{0.minor}.{0.micro}".format(sys.implementation.version),
            "extra": ""}   # pas d'extra demandé : une exigence « extra == ... » ne s'applique pas (comme packaging)


def _compare_marker(left, op, right):
    """Compare deux opérandes (nom de variable ou None, valeur) ; ValueError si on ne sait pas."""
    (lname, lval), (rname, rval) = left, right
    if op == "in":
        return lval in rval
    if op == "not in":
        return lval not in rval
    if op == "===":
        return lval == rval
    if op == "~=":
        # Version compatible (PEP 440) : au moins la version donnée, et même préfixe sans son dernier segment
        if lname not in _MARKER_VERSIONS:
            raise ValueError("operator ~= needs a version variable on the left")
        spec = rval.split(".")
        if len(spec) < 2 or not all(s.isdigit() for s in spec):
            raise ValueError("unreadable ~= version")
        have, want = _version_key(lval), _version_key(rval)
        if have is None or want is None:
            raise ValueError("unreadable version")
        head = [int(s) for s in spec[:-1]]
        mine = [int(s) for s in lval.split("+")[0].split(".")[:len(head)] if s.isdigit()]
        return have >= want and mine == head
    if lname in _MARKER_VERSIONS or rname in _MARKER_VERSIONS:
        if op in ("==", "!="):
            same = _same_version(lval, rval) if lname in _MARKER_VERSIONS else _same_version(rval, lval)
            return same if op == "==" else not same
        lkey, rkey = _version_key(lval), _version_key(rval)
        if lkey is None or rkey is None:
            raise ValueError("unreadable version")
        lval, rval = lkey, rkey
    return {"==": lval == rval, "!=": lval != rval, "<": lval < rval, "<=": lval <= rval,
            ">": lval > rval, ">=": lval >= rval}[op]


class _MarkerParser:
    """Petit analyseur de marqueurs PEP 508 (« expr (and|or) expr », parenthèses, variable/texte op variable/texte) ;
    n'exécute rien. ValueError à la moindre construction inconnue."""

    def __init__(self, text, env):
        self.env, self.tokens, self.i = env, [], 0
        pos, text = 0, text.strip()
        while pos < len(text):
            m = _MARKER_TOKEN.match(text, pos)
            if not m:
                raise ValueError("unreadable marker")
            self.tokens.append((m.lastgroup, m.group(m.lastgroup)))
            pos = m.end()

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.i += 1
        return token

    def evaluate(self):
        value = self.or_expr()
        if self.i != len(self.tokens):
            raise ValueError("unexpected end of marker")
        return value

    def or_expr(self):
        value = self.and_expr()
        while self.peek() == ("word", "or"):
            self.i += 1
            value = self.and_expr() or value        # les deux côtés sont lus : une erreur de syntaxe se voit toujours
        return value

    def and_expr(self):
        value = self.atom()
        while self.peek() == ("word", "and"):
            self.i += 1
            value = self.atom() and value
        return value

    def atom(self):
        if self.peek() == ("par", "("):
            self.i += 1
            value = self.or_expr()
            if self.take() != ("par", ")"):
                raise ValueError("missing parenthesis")
            return value
        left = self.operand()
        kind, text = self.take()
        if kind == "op":
            op = text
        elif (kind, text) == ("word", "in"):
            op = "in"
        elif (kind, text) == ("word", "not") and self.take() == ("word", "in"):
            op = "not in"
        else:
            raise ValueError("unknown operator")
        return _compare_marker(left, op, self.operand())

    def operand(self):
        kind, text = self.take()
        if kind == "str":
            return None, text[1:-1]
        if kind == "word" and text in self.env:
            return text, self.env[text]
        raise ValueError("unknown operand")


def _marker_applies(marker):
    """Le marqueur d'environnement (partie après « ; ») est-il vrai ici ? packaging quand il est là ; sinon, ou s'il ne
    sait pas lire le marqueur, notre analyseur (variables sys_platform, platform_system, os_name, python_version,
    python_full_version, platform_machine, implementation_name). Marqueur inévaluable : True, l'exigence s'APPLIQUE
    (prudence : on contrôle plutôt que de laisser passer)."""
    try:
        from packaging.markers import Marker
        return bool(Marker(marker).evaluate())
    except Exception:  # noqa: BLE001 - packaging absent (cas réel) ou marqueur qu'il refuse : analyseur maison
        pass
    try:
        return bool(_MarkerParser(marker, _marker_environment()).evaluate())
    except Exception:  # noqa: BLE001 - inévaluable
        return True


INCLUDE_MAX_DEPTH = 5
_OPTION = re.compile(r"^(--[A-Za-z][\w-]*|-[A-Za-z])\s*=?\s*(.*)$")


def _unchecked(strict, line, why):
    """Une ligne dont on ne peut pas contrôler les exigences : refus (release), ou ignorée (installation elle-même : un
    fichier qu'on ne sait pas suivre ne doit pas bloquer toutes les mises à jour)."""
    if strict:
        raise UpdateError(f"requirement that cannot be checked ({line.strip()}: {why}); the release ships no wheelhouse")


def _read_requirements(path, root, found, seen, depth, strict):
    real = os.path.realpath(path)
    if real in seen:
        return                                           # boucle ou fichier déjà lu
    seen.add(real)
    try:   # utf-8-sig : une BOM ne colle pas au premier nom de paquet ; un fichier UTF-16 ou illisible se refuse proprement
        with open(path, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except (OSError, UnicodeError) as exc:
        _unchecked(strict, os.path.basename(path), f"unreadable: {type(exc).__name__}")
        return
    for line in lines:
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        if text.startswith("-"):                     # option (--hash=..., -i...) ou suite d'une ligne
            m = _OPTION.match(text)
            option, value = (m.group(1), m.group(2).strip()) if m else ("", "")
            if option in ("-r", "--requirement"):
                target = os.path.realpath(os.path.join(os.path.dirname(path), value)) if value else ""
                try:
                    inside = bool(target) and os.path.commonpath([root, target]) == root
                except ValueError:                   # autre lecteur (Windows)
                    inside = False
                if not inside or not os.path.isfile(target):
                    _unchecked(strict, text, "not a file inside the release")
                elif depth >= INCLUDE_MAX_DEPTH:
                    _unchecked(strict, text, "includes nested too deep")
                else:
                    _read_requirements(target, root, found, seen, depth + 1, strict)
            elif option in ("-c", "--constraint", "-e", "--editable"):
                _unchecked(strict, text, "constraints and editable installs are not checked")
            continue
        text, _, marker = text.partition(";")
        if marker.strip() and not _marker_applies(marker.strip()):
            continue
        text = text.strip()
        if text:
            m = _REQUIREMENT.match(text)
            found[_normalized(m.group(1)) if m else text] = m.group(2) if m else None


def _requirements(directory, strict=True):
    """Exigences de requirements_client.txt (sans commentaires, lignes vides, options « --hash »... ni lignes dont le
    marqueur d'environnement est faux) : {nom normalisé: version exigée par « == », ou None}. Les « -r fichier » du
    dossier de la release sont suivis (sans boucle, profondeur bornée) ; « -r » hors du dossier, « -c » et « -e »
    ne se contrôlent pas : UpdateError si STRICT (release), ignorés sinon (installation). Une ligne qui n'est pas
    « nom[==version] » (adresse...) garde son texte pour nom : elle ne peut pas être vérifiée, donc elle manque."""
    path = os.path.join(directory, st_release.CLIENT_REQUIREMENTS)
    if not os.path.isfile(path):
        return {}
    found = {}
    _read_requirements(path, os.path.realpath(directory), found, set(), 0, strict)
    return found


def _release_numbers(version):
    """(segments numériques, reste) d'une version ; None si elle ne commence pas par des chiffres."""
    m = re.match(r"^v?(\d+(?:\.\d+)*)(.*)$", version.strip().lower())
    return (tuple(int(p) for p in m.group(1).split(".")), m.group(2)) if m else None


def _trimmed(numbers):
    numbers = list(numbers)
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def _same_version(have, wanted):
    """La version installée HAVE satisfait-elle « ==WANTED » ? PEP 440 (packaging) quand il est là ; sinon notre
    normalisation (_parse_version : « 1.0 » = « 1.0.0 », « 0!2.0 » = « 2.0 », « 1.0rc1 » = « 1.0-rc.1 » = « 1.0c1 »,
    « 1.0.post1 » = « 1.0-1 », local sans effet si l'exigence n'en a pas) et « 7.* » = préfixe."""
    if have == wanted:
        return True
    try:
        from packaging.specifiers import SpecifierSet
        if SpecifierSet("==" + wanted).contains(have, prereleases=True):
            return True
    except Exception:  # noqa: BLE001 - packaging absent, version ou spécification illisible : calcul à la main
        pass
    h = _parse_version(have)
    if wanted.endswith(".*"):
        w = _parse_version(wanted[:-2])
        if h is None or w is None:
            return have.startswith(wanted[:-1])
        padded = h[1] + (0,) * (len(w[1]) - len(h[1]))
        return h[0] == w[0] and padded[:len(w[1])] == w[1]
    w = _parse_version(wanted)
    if h is not None and w is not None:
        return (h[0], _trimmed(h[1])) + h[2:5] == (w[0], _trimmed(w[1])) + w[2:5] and (w[5] is None or h[5] == w[5])
    h, w = _release_numbers(have), _release_numbers(wanted)   # pas des versions PEP 440 : chiffres puis reste du texte
    if h is None or w is None:
        return False
    local = h[1] if "+" in wanted else h[1].split("+", 1)[0]
    return _trimmed(h[0]) == _trimmed(w[0]) and local == w[1]


def _same_requirement(own, wanted):
    """La release redemande-t-elle la même version que l'installation (« 1.0 » = « 1.0.0 », jokers à l'identique) ?"""
    if own == wanted:
        return True
    if not own or not wanted or "*" in own or "*" in wanted:
        return False
    return _same_version(own, wanted)


def _installed_distributions(python):
    """{nom normalisé: version} des distributions installées dans l'interpréteur PYTHON. « -P » (pas de dossier courant
    dans sys.path) dans un dossier neutre : on voit ce que verra la release, y compris le site utilisateur (pip --user)
    et PYTHONPATH, que « -I » masquait. UpdateError si l'interpréteur ne répond pas ou si la liste est illisible."""
    with tempfile.TemporaryDirectory(prefix="syntraf-packages-") as neutral:
        for flags in (["-P"], []):          # Python < 3.11 ne connaît pas -P : le dossier neutre suffit alors
            try:
                result = subprocess.run([python] + flags + ["-c", _PACKAGES_CODE], capture_output=True, text=True,
                                        timeout=PACKAGES_TIMEOUT_S, cwd=neutral,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (OSError, subprocess.SubprocessError) as exc:
                raise UpdateError(f"the installation's Python ({python}) cannot list its packages: {exc}")
            if flags and result.returncode == 2 and "-P" in (result.stderr or ""):
                continue
            break
    if result.returncode != 0:
        raise UpdateError(f"the installation's Python ({python}) cannot list its packages "
                          f"(exit {result.returncode}): {(result.stderr or '').strip()[-200:]}")
    installed = {}
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2:
            installed.setdefault(parts[0], parts[1])   # la première sur sys.path est celle que Python charge
    if not installed:
        raise UpdateError(f"the installation's Python ({python}) cannot list its packages (unreadable output)")
    return installed


def _check_installation_packages(directory, base):
    """Sans wheelhouse, la release tourne avec l'interpréteur de l'installation (celui du superviseur : _base_python) :
    ses exigences doivent y être, dans la version demandée par « == ». Sans exigence, rien à comparer. Le refus laisse la
    sonde sur sa release actuelle (stage n'a rien modifié) et remonte au serveur (FAILED). Contrôle impossible
    (interpréteur introuvable ou muet) : règle de 0.45.46, comparaison aux exigences de l'installation."""
    required = _requirements(directory)
    if not required:
        return
    advice = "build the server's release with its wheelhouse"
    # Exigences de l'installation elle-même : une version installée différente n'est un problème que si la release
    # CHANGE cette exigence (un paquet mis à jour à part sur l'hôte ne doit pas bloquer toutes les mises à jour)
    own = _requirements(base, strict=False)
    python = _base_python(base)
    try:
        if not python:
            raise UpdateError("the installation's Python cannot be found")
        installed = _installed_distributions(python)
    except UpdateError as exc:
        log.warning(f"contrôle des paquets impossible : comparaison aux exigences de l'installation ({exc})")
        changed = [f"{name}=={wanted}" if wanted else name for name, wanted in sorted(required.items())
                   if name not in own or (wanted and not _same_requirement(own[name], wanted))]
        if changed:
            raise UpdateError(f"the release adds or changes Python requirements ({', '.join(changed)}), ships no "
                              f"wheelhouse and the installation's packages cannot be checked ({exc}): {advice}")
        return
    problems = []
    for name, wanted in sorted(required.items()):
        have = installed.get(name)
        if have is None:
            problems.append(f"{name}=={wanted}" if wanted else name)
        elif wanted and not _same_version(have, wanted) and not _same_requirement(own.get(name), wanted):
            problems.append(f"{name}=={wanted} (installed: {have})")
    if problems:
        raise UpdateError(f"the release needs Python packages that the installation lacks or has in another version "
                          f"({', '.join(problems)}) and ships no wheelhouse: {advice}")


def _clean(base, state):
    """Garde les KEEP_RELEASES releases les plus récentes, et toujours la courante et la précédente ; retire les
    restes d'opérations interrompues (le cache releases/dist du serveur reste)."""
    _restore_aside(base)
    directory = _releases(base)
    now = time.time()
    entries, folders = [], []
    for d in os.listdir(directory):
        path = os.path.join(directory, d)
        if d in CACHE_DIRS:
            continue
        m = _ASIDE.match(d)
        if m and os.path.isdir(path) and _is_release(path) and not _complete(os.path.join(directory, m["id"])):
            continue    # release mise de côté dont la cible manque encore (remise en place impossible) : à garder
        if os.path.isdir(path) and not d.endswith(".tmp"):
            folders.append(d)
            if os.path.isfile(os.path.join(path, "syntraf.py")):
                entries.append(d)    # sans syntraf.py : reste d'une suppression interrompue, pas une release
        elif d.endswith(".tmp") or (d.startswith("download-") and d.endswith(".tar.gz")):
            # Restes d'une installation, d'un téléchargement ou d'une écriture d'état interrompus (arrêt brutal) ;
            # un reste récent peut appartenir à une opération en cours. Un dossier retiré par _remove_release
            # (« .del-….tmp ») n'appartient plus à personne : repris tout de suite.
            try:
                if ".del-" in d and os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                elif now - os.path.getmtime(path) < ORPHAN_MIN_AGE_S:
                    continue
                else:
                    shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)
            except OSError:
                pass
    entries.sort(key=lambda d: os.path.getmtime(os.path.join(directory, d)), reverse=True)
    pending = (state.get("pending") or {}).get("id")
    # La release en cours d'exécution (désignée par le superviseur) n'est jamais retirée : on y lit encore (bundle iperf3)
    protected = {state["current"], state["previous"], pending, os.environ.get(ENV_RELEASE)} - {None, ""}
    keep = set(entries[:KEEP_RELEASES]) | protected
    _protect_pythons(base, folders, keep)
    for d in folders:
        if d not in keep:
            _remove_release(os.path.join(directory, d))


def _remove_release(path):
    """Retire un dossier de release : d'abord renommé d'un bloc en « .del-….tmp » (Windows : refusé en entier si un
    fichier y est ouvert, la release reste alors intacte et sera retentée au nettoyage suivant), puis supprimé. Ce qu'un
    verrou empêche encore de supprimer porte un nom en « .tmp » : jamais compté comme release, retiré plus tard."""
    gone = _unique_tmp(path, "del")
    try:
        os.replace(path, gone)
    except OSError as exc:
        log.warning(f"release folder {path} cannot be removed now (a file stays open?): {exc}")
        return
    shutil.rmtree(gone, ignore_errors=True)


def _protect_pythons(base, entries, keep):
    """Hôtes déjà déployés : une release conservée peut noter (.python) le venv d'une autre (versions d'avant la règle
    « pas de venv partagé ») ; celle-ci reste tant qu'elle est notée (un superviseur 0.45.4x lance le python noté sans
    vérifier qu'il existe). Un .python qui pointe dans le vide est retiré : le superviseur retombe alors sur son
    interpréteur, celui de l'installation."""
    directory = _releases(base)
    for d in [d for d in keep if d in entries]:
        folder = os.path.join(directory, d)
        noted = _noted_python(folder)
        if not noted:
            continue
        if os.path.isfile(noted):
            owner = _release_of(base, noted)
            if owner in entries:
                keep.add(owner)
            continue
        try:
            os.remove(os.path.join(folder, ".python"))
            log.warning(f"{folder}: .python pointed to a missing {noted}; repaired (the installed python is used)")
        except OSError as exc:
            log.warning(f"{folder}: .python points to a missing {noted} and cannot be repaired: {exc}")


# ------------------------------------------------------------------------------------ choix, confirmation, retour

def choose(base, now=None):
    """Version à démarrer. Une version en attente a MAX_ATTEMPTS démarrages pour confirmer, sinon retour arrière."""
    now = time.time() if now is None else now
    _restore_aside(base)
    state = read_state(base)
    pending = state["pending"]
    if pending and pending["id"] == state["current"]:
        if pending["attempts"] >= MAX_ATTEMPTS:
            rollback(base, reason=f"not confirmed after {MAX_ATTEMPTS} starts")
            return choose(base, now)
        pending["attempts"] += 1
        if pending["since"] is None:
            pending["since"] = now
        _write_state(base, state)
    if state["current"]:
        directory = os.path.join(_releases(base), state["current"])
        if os.path.isfile(os.path.join(directory, "syntraf.py")):
            return Choice(state["current"], directory, release_python(directory))
        rollback(base, reason="release directory missing")
        return choose(base, now)
    return Choice(None, base, sys.executable)


def overdue(base, now=None):
    now = time.time() if now is None else now
    pending = read_state(base)["pending"]
    return bool(pending and pending.get("since") is not None and now - pending["since"] > CONFIRM_GRACE_S)


def confirm(base, release_id):
    """Appelé par la version démarrée quand elle a rejoint le serveur : elle devient définitive."""
    state = read_state(base)
    if state["pending"] and state["pending"]["id"] == release_id:
        state["pending"] = None
        _write_state(base, state)
        return True
    return False


def rollback(base, reason):
    state = read_state(base)
    failed_id = state["current"]
    state["failed"] = (state["failed"] + [{"id": failed_id, "reason": reason, "at": time.time()}])[-10:]
    state["current"], state["previous"], state["pending"] = state["previous"], None, None
    _write_state(base, state)
    return failed_id


# ------------------------------------------------------------------------------- relève du superviseur de la base

def supervisor_version_of(path):
    """SUPERVISOR_VERSION lu dans le texte d'un fichier st_updater.py, sans l'importer. Absent : 1 (les superviseurs
    d'avant la relève n'en portent pas) ; fichier illisible : None."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    found = _VERSION_RE.search(data)
    return int(found.group(1)) if found else 1


def _powershell(script, timeout=POWERSHELL_TIMEOUT_S, env=None):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                           "-Command", script], capture_output=True, text=True, timeout=timeout, env=env,
                          creationflags=flags)


_TASKS_SCRIPT = ("Get-ScheduledTask | ForEach-Object { $n = $_.TaskName; foreach ($a in $_.Actions) "
                 "{ [pscustomobject]@{Name=$n; Execute=[string]$a.Execute} } } | ConvertTo-Json -Compress")


def _task_matching(listing, launcher):
    """Nom de la tâche planifiée dont l'action est LAUNCHER, dans la sortie JSON de _TASKS_SCRIPT (un objet, ou une
    liste d'objets) ; None si aucune."""
    try:
        tasks = json.loads(listing) if listing and listing.strip() else []
    except ValueError:
        return None
    tasks = [tasks] if isinstance(tasks, dict) else tasks
    wanted = ntpath.normcase(ntpath.normpath(launcher))   # chemins Windows, quel que soit le système qui les lit
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict) or not isinstance(task.get("Execute"), str):
            continue
        if ntpath.normcase(ntpath.normpath(task["Execute"].strip().strip('"'))) == wanted and task.get("Name"):
            return str(task["Name"])
    return None


_task_lookup_failed = False   # le dernier scheduled_task_for n'a pas obtenu la liste des tâches (échec passager possible)


def scheduled_task_for(base):
    """Windows : nom de la tâche planifiée qui lance <dirname(base)>\\syntraf-service.cmd (installation par
    install.ps1), ou None. Borné (POWERSHELL_TIMEOUT_S)."""
    global _task_lookup_failed
    _task_lookup_failed = True   # tant que la liste n'est pas obtenue : « pas de tâche » n'est pas une réponse sûre
    launcher = os.path.join(os.path.dirname(os.path.abspath(base)), SERVICE_LAUNCHER)
    try:
        result = _powershell(_TASKS_SCRIPT)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning(f"scheduled tasks not listed: {exc}")
        return None
    if result.returncode != 0:
        log.warning(f"scheduled tasks not listed: PowerShell exited with {result.returncode}")
        return None
    try:
        if result.stdout and result.stdout.strip():
            json.loads(result.stdout)
    except ValueError as exc:
        log.warning(f"scheduled tasks not listed: unreadable output ({exc})")
        return None
    _task_lookup_failed = False
    return _task_matching(result.stdout, launcher)


UNDETERMINED = ("undetermined", None)   # détection impossible pour l'instant (PowerShell en échec passager)
RESTARTER_RETRY_S = 3600


def _detect_restarter(base, environ=None):
    """Qui relancera le superviseur quand il sortira ? ("env", None) : SYNTRAF_SUPERVISOR_RESTARTER=1 (tests, lab) ;
    ("systemd", None), ("launchd", étiquette), ("task", nom) (tâche planifiée Windows) ; None : personne (lancé à la
    main, conteneur...) : le remplacer le laisserait arrêté ; UNDETERMINED : la liste des tâches planifiées n'a pas pu
    être obtenue (délai dépassé, code de sortie non nul) : on ne sait pas, on ne conclut pas à « personne »."""
    env = os.environ if environ is None else environ
    if env.get(ENV_RESTARTER) == "1":
        return ("env", None)
    if os.name == "nt":
        global _task_lookup_failed
        _task_lookup_failed = False
        name = scheduled_task_for(base)
        if name:
            return ("task", name)
        return UNDETERMINED if _task_lookup_failed else None
    if sys.platform == "darwin":
        label = env.get("XPC_SERVICE_NAME", "")
        # « 0 » ou « application.… » : une session interactive, pas un service launchd (KeepAlive)
        return ("launchd", label) if label and label != "0" and not label.startswith("application.") else None
    return ("systemd", None) if _systemd_supervised(base, env) else None


_RESTARTERS = {}   # base -> résultat SÛR de _detect_restarter : la détection (PowerShell sous Windows) n'a lieu qu'une fois
_RESTARTER_RETRY = {}   # base -> instant avant lequel une détection en échec passager n'est pas retentée
_RESTARTER_FAILURES = {}   # base -> échecs consécutifs de la détection
_POWERSHELL_GAVE_UP = set()   # bases dont « pas de relanceur » vient d'un PowerShell hors service, pas d'une tâche absente
RESTARTER_MAX_FAILURES = 24   # un jour d'essais horaires : au-delà, PowerShell est considéré hors service (AppLocker...)


def _restarter_of(base, env, now=None):
    """Relanceur du superviseur (_detect_restarter), mémorisé pour la vie du processus s'il est sûr (trouvé, ou liste
    obtenue sans correspondance) ; un échec passager (UNDETERMINED) est retenté au plus une fois par RESTARTER_RETRY_S."""
    now = time.time() if now is None else now
    key = os.path.abspath(base)
    if key in _RESTARTERS:
        return _RESTARTERS[key]
    if now < _RESTARTER_RETRY.get(key, 0):
        return UNDETERMINED
    found = _detect_restarter(base, env)
    if found == UNDETERMINED:
        failures = _RESTARTER_FAILURES[key] = _RESTARTER_FAILURES.get(key, 0) + 1
        if failures >= RESTARTER_MAX_FAILURES:
            log.warning(f"relève impossible : PowerShell ne répond pas ({failures} essais consécutifs en échec, "
                        f"plus aucun avant le redémarrage du processus)")
            _RESTARTER_RETRY.pop(key, None)
            _RESTARTERS[key] = None
            _POWERSHELL_GAVE_UP.add(key)
            return None
        _RESTARTER_RETRY[key] = now + RESTARTER_RETRY_S
        return UNDETERMINED
    _RESTARTER_RETRY.pop(key, None)
    _RESTARTER_FAILURES.pop(key, None)
    _RESTARTERS[key] = found
    return found


def _read_cgroup(pid):
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


SERVICE_UNIT_PREFIX = "syntraf"   # unités créées par packaging/templates/install.sh : syntraf-probe.service, syntraf-server.service


def _manager_cgroup_path(text):
    """Chemin de cgroup du gestionnaire de services dans le contenu de /proc/PID/cgroup : la ligne « 0::chemin » (v2) ou,
    à défaut, la ligne du contrôleur « name=systemd » (v1, hybride : elle fait foi). Les autres lignes (memory, cpu...)
    ne disent rien du service. None : absente."""
    unified = None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        if "name=systemd" in parts[1].split(","):
            return parts[2]
        if parts[0] == "0" and parts[1] == "":
            unified = parts[2]
    return unified


def _system_service_cgroup(text):
    """Le cgroup désigne-t-il l'unité de service SYNTRAF (« syntraf*.service ») du gestionnaire système (pas de
    user@N.service, de session ni de terminal, ni d'un autre service : cron, sshd...) ? Format v2
    « 0::/system.slice/syntraf-probe.service », v1 « 1:name=systemd:/system.slice/syntraf-probe.service »."""
    path = _manager_cgroup_path(text)
    parts = [p for p in (path or "").split("/") if p]
    if any(p == "user.slice" or p.startswith(("user@", "user-")) for p in parts):
        return False
    return any(p.endswith(".service") and p.lower().startswith(SERVICE_UNIT_PREFIX) for p in parts)


def _parent_pid(pid):
    try:
        import psutil
        return psutil.Process(pid).ppid()
    except Exception:  # noqa: BLE001 - psutil absent, processus disparu, accès refusé : pas de preuve
        return None


def _systemd_supervised(base, env):
    """Linux : le superviseur est-il lancé par le gestionnaire système (qui le relancera) ? Il faut que son parent soit le
    PID 1 (le service exécute run-syntraf, qui fait « exec » : le superviseur est le processus principal de l'unité) ET
    que son cgroup désigne l'unité de service SYNTRAF (aussi sans INVOCATION_ID : systemd 219, CentOS 7). Si le cgroup est
    illisible, INVOCATION_ID (posé par systemd pour chaque unité) tient lieu de preuve."""
    pid = _supervisor_pid(base)
    if _parent_pid(pid) != 1:
        return False
    cgroup = _read_cgroup(pid)
    if cgroup:
        return _system_service_cgroup(cgroup)
    return bool(env.get("INVOCATION_ID"))


def _supervisor_process(base):
    """Le superviseur : premier ancêtre de ce processus qui est un python hors de releases/. Sous Windows le python.exe
    d'un venv est un lanceur : le parent direct de l'enfant est ce lanceur (sous releases/), le superviseur est
    au-dessus. None : introuvable (psutil absent, processus disparu, accès refusé)."""
    try:
        import psutil
        process = psutil.Process(os.getppid())
        for _ in range(8):
            exe = process.exe()
            if (exe and os.path.basename(exe).lower().startswith("python") and os.path.isfile(exe)
                    and not _release_of(base, exe)):
                return process
            process = process.parent()
            if process is None:
                return None
    except Exception:  # noqa: BLE001
        return None
    return None


def _supervisor_pid(base):
    """PID du superviseur. Hors d'un venv de release, c'est le parent direct."""
    if not _release_of(base, sys.executable):
        return os.getppid()
    process = _supervisor_process(base)
    return process.pid if process else os.getppid()


def _base_python(base):
    """Interpréteur du superviseur de la base : celui de cet enfant, sauf s'il vit sous releases/ (venv d'une release,
    supprimé un jour) : alors l'exécutable du superviseur (_supervisor_process). None : introuvable, on renonce."""
    exported = os.environ.get(ENV_SUPERVISOR_PYTHON)   # superviseur v2+ : son propre interpréteur
    if exported and os.path.isfile(exported) and not _release_of(base, exported):
        return exported
    exe = sys.executable
    if exe and os.path.isfile(exe) and not _release_of(base, exe):
        return exe
    process = _supervisor_process(base)
    if not process:
        return None
    return _launched_python(process) or _exe_of(process)


def _exe_of(process):
    try:
        return process.exe()
    except Exception:  # noqa: BLE001
        return None


def _launched_python(process):
    """Interpréteur tel que le superviseur l'a lancé (cmdline()[0] : venv/bin/python) : pour une installation en venv,
    exe() renvoie le Python système résolu, dont les paquets ne sont pas ceux de l'installation. Un chemin relatif se
    résout par rapport au dossier courant du superviseur ; un nom nu (« python », trouvé par le PATH) est ignoré.
    None : cmdline illisible ou pas un fichier existant (repli sur exe())."""
    try:
        first = (process.cmdline() or [""])[0]
        if not first:
            return None
        if not os.path.isabs(first):
            if os.sep not in first and not (os.altsep and os.altsep in first):
                return None
            first = os.path.normpath(os.path.join(process.cwd(), first))
        if os.path.isfile(first) and os.path.basename(first).lower().startswith("python"):
            return first
    except Exception:  # noqa: BLE001
        pass
    return None


_TRIAL_CODE = ("import sys; sys.path.insert(0, sys.argv[1]); from lib import st_updater as u; u.read_state(sys.argv[2]); "
               "print('SUPERVISOR_VERSION=%d' % u.SUPERVISOR_VERSION)")


def _trial(python, source_dir, base, expected, timeout=TRIAL_TIMEOUT_S):
    """Essai préalable : les deux fichiers copiés dans un dossier temporaire (tmp/lib/), importés par l'interpréteur de
    l'installation, qui lit le state.json de la base. Ne modifie rien dans la base. Lève UpdateError en cas d'échec."""
    with tempfile.TemporaryDirectory(prefix="syntraf-supervisor-trial-") as tmp:
        folder = os.path.join(tmp, "lib")
        os.makedirs(folder)
        with open(os.path.join(folder, "__init__.py"), "w"):
            pass
        for name in SUPERVISOR_FILES:
            shutil.copyfile(os.path.join(source_dir, name), os.path.join(folder, name))
        try:
            result = subprocess.run([python, "-I", "-c", _TRIAL_CODE, tmp, base], cwd=tmp, capture_output=True,
                                    text=True, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise UpdateError(f"trial of the new supervisor timed out after {timeout} s")
        except OSError as exc:
            raise UpdateError(f"trial of the new supervisor not started: {exc}")
        if result.returncode != 0 or f"SUPERVISOR_VERSION={expected}" not in result.stdout.split():
            tail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise UpdateError(f"trial of the new supervisor failed (exit {result.returncode}): {' | '.join(tail)}")


def _write_file_atomic(data, dst):
    """Écrit DST par un temporaire du même dossier, forcé sur disque, puis remplacé ; droits de DST conservés."""
    directory = os.path.dirname(dst)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".syntraf-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(dst):
            shutil.copymode(dst, tmp)
        else:
            os.chmod(tmp, 0o644)
        _retry_locked(lambda: os.replace(tmp, dst))
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _install_supervisor_files(base, source_dir):
    """Remplace <base>/lib/st_release.py puis st_updater.py par ceux de SOURCE_DIR. Copies de secours (.bak) d'abord ;
    chaque fichier est relu et sa SHA-256 vérifiée. Au moindre échec, les deux fichiers retrouvent leur contenu
    d'origine et UpdateError est levée."""
    folder = os.path.join(base, "lib")
    originals = {}
    try:
        for name in SUPERVISOR_FILES:
            with open(os.path.join(folder, name), "rb") as f:
                originals[name] = f.read()
            _write_file_atomic(originals[name], os.path.join(folder, name + ".bak"))
        for name in SUPERVISOR_FILES:
            with open(os.path.join(source_dir, name), "rb") as f:
                data = f.read()
            target = os.path.join(folder, name)
            _write_file_atomic(data, target)
            if st_release.file_sha256(target) != hashlib.sha256(data).hexdigest():
                raise UpdateError(f"{target} does not hold what was written")
            _drop_bytecode(folder, name)
    except Exception as exc:
        for name, data in originals.items():
            try:
                _write_file_atomic(data, os.path.join(folder, name))
            except OSError as again:
                log.error(f"{name} could not be restored from memory: {again} (copy kept as {name}.bak)")
        raise exc if isinstance(exc, UpdateError) else UpdateError(f"supervisor files not replaced: {exc}")


def _drop_bytecode(folder, name):
    """Le bytecode d'un module remplacé est jeté : un horodatage et une taille identiques le feraient réutiliser."""
    cache = os.path.join(folder, "__pycache__")
    try:
        for entry in os.listdir(cache):
            if entry.startswith(name[:-3] + "."):
                os.remove(os.path.join(cache, entry))
    except OSError:
        pass


_HELPER_SCRIPT = r'''param([int]$SupervisorPid, [string]$TaskName, [string]$Log, [int]$WaitSupervisorS = 180, [int]$WaitTaskS = 120)
# Assistant de relève du superviseur (SYNTRAF) : attend la fin du superviseur, puis que la tâche ne soit plus
# « Running », puis la relance. Lancé détaché par SYNTRAF ; rien d'interactif.
$ErrorActionPreference = 'Stop'
function Say($m) { try { Add-Content -Path $Log -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $m) } catch { } }
try {
    Say "helper started: supervisor pid $SupervisorPid, task '$TaskName'"
    $p = Get-Process -Id $SupervisorPid -ErrorAction SilentlyContinue   # absent : déjà fini
    if ($p -and -not $p.WaitForExit($WaitSupervisorS * 1000)) { Say "supervisor still running after $WaitSupervisorS s: nothing done"; exit 1 }
    $deadline = (Get-Date).AddSeconds($WaitTaskS)
    while ((Get-ScheduledTask -TaskName $TaskName).State -eq 'Running' -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    if ((Get-ScheduledTask -TaskName $TaskName).State -eq 'Running') { Say "task is running (restarted by the scheduler): nothing to do"; exit 0 }
    Start-ScheduledTask -TaskName $TaskName
    Say "task started"
} catch { Say "ERROR: $_"; exit 2 }
'''
_SPAWN_SCRIPT = ("$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
                 "-Arguments @{CommandLine=$env:SYNTRAF_HELPER_COMMAND}; if ($r.ReturnValue -ne 0) { exit 3 }")


def _helper_command(script, task, supervisor_pid, log_file):
    return subprocess.list2cmdline(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                    "-WindowStyle", "Hidden", "-File", script, "-SupervisorPid", str(supervisor_pid),
                                    "-TaskName", task, "-Log", log_file, "-WaitSupervisorS",
                                    str(HELPER_WAIT_SUPERVISOR_S), "-WaitTaskS", str(HELPER_WAIT_TASK_S)])


def _spawn_windows_helper(task, supervisor_pid, log_dir=None):
    """Windows : lance l'assistant qui relancera la tâche planifiée TASK quand le superviseur SUPERVISOR_PID aura
    fini. Il doit survivre à la sortie de ce processus, sans console : SYNTRAF (job object à fermeture) comme la tâche
    (qui reste « Running » tant qu'un de ses processus vit) l'en empêcheraient ; il est donc créé par WMI
    (Win32_Process.Create), hors de leurs jobs, repli : création détachée avec rupture de job. Son journal est dans
    LOG_DIR. Renvoie True si lancé."""
    folder = log_dir if log_dir and os.path.isdir(log_dir) else tempfile.gettempdir()
    script = os.path.join(folder, "supervisor-upgrade-helper.ps1")
    log_file = os.path.join(folder, "supervisor-upgrade-helper.log")
    try:
        with open(script, "w", encoding="utf-8-sig") as f:   # BOM : PowerShell 5.1 lit sinon en ANSI
            f.write(_HELPER_SCRIPT)
    except OSError as exc:
        log.error(f"supervisor upgrade helper script not written: {exc}")
        return False
    command = _helper_command(script, task, supervisor_pid, log_file)
    try:
        result = _powershell(_SPAWN_SCRIPT, env=dict(os.environ, SYNTRAF_HELPER_COMMAND=command))
        if result.returncode == 0:
            return True
        log.warning(f"WMI could not start the supervisor upgrade helper (exit {result.returncode}): "
                    f"{(result.stderr or result.stdout).strip()[-200:]}")
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning(f"WMI could not start the supervisor upgrade helper: {exc}")
    flags = (getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) |
             getattr(subprocess, "CREATE_NO_WINDOW", 0))
    for extra in (getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0), 0):
        try:
            subprocess.Popen(command, creationflags=flags | extra, close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if not extra:
                log.warning("supervisor upgrade helper started without leaving its job: it may not survive")
            return True
        except OSError as exc:
            log.warning(f"supervisor upgrade helper not started (flags {flags | extra:#x}): {exc}")
    return False


_UPGRADE_NOTES = set()


def _once(key, level, message):
    if key not in _UPGRADE_NOTES:
        _UPGRADE_NOTES.add(key)
        log.log(level, message)


def _upgrade_after(env):
    try:
        return float(env.get(ENV_UPGRADE_AFTER) or SUPERVISOR_UPGRADE_AFTER_S)
    except ValueError:
        return SUPERVISOR_UPGRADE_AFTER_S


def maybe_upgrade_supervisor(log_dir=None, *, base=None, now=None, started=None, source_dir=None, environ=None):
    """Côté enfant (sonde ou serveur) : remplace le superviseur de l'installation par celui de cette release quand il
    est plus ancien. Renvoie True quand l'appelant doit s'arrêter proprement et sortir avec EXIT_SUPERVISOR_UPGRADE
    (le service relance alors le nouveau superviseur) ; False dans tous les autres cas, sans rien modifier.

    Conditions : supervisé ; release en cours confirmée (pas de pending) depuis SUPERVISOR_UPGRADE_AFTER_S ; superviseur
    de la base (ou en marche) plus ancien ; un relanceur détecté ; au plus SUPERVISOR_UPGRADE_TRIES tentatives par
    version, espacées d'une heure (releases/supervisor_upgrade.json)."""
    env = os.environ if environ is None else environ
    release = env.get(ENV_RELEASE)
    base = base or env.get(ENV_BASE)
    if not env.get(ENV_CHILD) or not release or not base:
        return False
    now = time.time() if now is None else now
    if now - (_STARTED if started is None else started) < _upgrade_after(env):
        return False
    try:
        running = int(env.get(ENV_SUPERVISOR_VERSION) or 1)   # un superviseur v1 ne le pose pas
    except ValueError:
        running = 1
    installed = supervisor_version_of(os.path.join(base, "lib", "st_updater.py"))
    source_dir = source_dir or os.path.dirname(os.path.abspath(__file__))
    mine = supervisor_version_of(os.path.join(source_dir, "st_updater.py"))
    if installed is None or mine is None or running >= mine:
        return False
    state = read_state(base)
    if state["pending"] or state["current"] != release:
        return False
    done = _read_upgrade(base)
    if done and done["to"] == mine:
        if done["attempts"] >= SUPERVISOR_UPGRADE_TRIES:
            _once(("gave-up", mine), logging.WARNING,
                  f"SUPERVISOR UPGRADE TO {mine} GIVEN UP AFTER {done['attempts']} ATTEMPTS: REINSTALLATION NEEDED")
            return False
        if now - done["at"] < SUPERVISOR_UPGRADE_SPACING_S:
            return False
    restarter = _restarter_of(base, env, now)   # après les tentatives ; sûr : une fois par processus (PowerShell est lent)
    if restarter == UNDETERMINED:
        _once(("undetermined", mine), logging.INFO,
              "supervisor upgrade postponed: the scheduled tasks could not be listed (retried within the hour)")
        return False
    if restarter is None:
        cause = ("POWERSHELL DOES NOT ANSWER, SO THE SCHEDULED TASK THAT WOULD RESTART IT CANNOT BE FOUND"
                 if os.path.abspath(base) in _POWERSHELL_GAVE_UP else "NOTHING WOULD RESTART IT")
        _once(("no-restarter", mine), logging.WARNING,
              f"SUPERVISOR {installed} IS OLDER THAN THIS RELEASE'S ({mine}) BUT {cause}: "
              f"REINSTALLATION NEEDED TO UPDATE THE SUPERVISOR")
        return False
    attempts = done["attempts"] + 1 if done and done["to"] == mine else 1
    try:   # avant d'agir : une tentative qui plante en route compte
        _write_upgrade(base, {"to": mine, "attempts": attempts, "at": now})
    except OSError as exc:
        log.warning(f"supervisor upgrade not started ({UPGRADE_FILE} not written): {exc}")
        return False
    log.warning(f"SUPERVISOR UPGRADE {installed} -> {mine}, ATTEMPT {attempts}/{SUPERVISOR_UPGRADE_TRIES}")
    replaced = False
    try:
        if installed < mine:
            python = _base_python(base)
            if not python:
                raise UpdateError("the installation's python cannot be found")
            _trial(python, source_dir, base, mine)
            _install_supervisor_files(base, source_dir)
            replaced = True
        if not _settled(base, release):
            return _defer(base, done)
        if restarter[0] == "task" and not _spawn_windows_helper(restarter[1], _supervisor_pid(base), log_dir):
            raise UpdateError("the helper that restarts the scheduled task cannot be started")
    except UpdateError as exc:
        log.warning(f"SUPERVISOR NOT UPGRADED: {exc}")
        if replaced:
            _restore_backups(base)
        return False
    if not _settled(base, release):   # juste avant la sortie : un stage a pu arriver pendant la relève
        return _defer(base, done)
    log.warning(f"SUPERVISOR FILES REPLACED, EXITING WITH {EXIT_SUPERVISOR_UPGRADE} SO THAT IT RESTARTS")
    return True


def _settled(base, release):
    """La release de cet enfant est toujours la courante, confirmée (aucun stage, aucun retour arrière en cours) ?"""
    try:
        state = read_state(base)
    except OSError:
        return False
    return state["current"] == release and not state["pending"]


def _defer(base, previous):
    """Une release vient d'être installée (ou un retour arrière a eu lieu) pendant la relève : l'enfant ne sort pas
    (un superviseur v1 relancerait l'enfant, pas le nouveau code). Les fichiers du superviseur, déjà remplacés,
    sont compatibles et restent ; la tentative n'est pas comptée : le tick suivant réessaie."""
    log.warning("SUPERVISOR UPGRADE POSTPONED: THE RELEASE CHANGED DURING THE UPGRADE")
    try:
        _write_upgrade(base, previous)
    except OSError as exc:
        log.warning(f"{UPGRADE_FILE} not restored: {exc}")
    return False


def _restore_backups(base):
    folder = os.path.join(base, "lib")
    for name in SUPERVISOR_FILES:
        try:
            with open(os.path.join(folder, name + ".bak"), "rb") as f:
                _write_file_atomic(f.read(), os.path.join(folder, name))
            _drop_bytecode(folder, name)
        except OSError as exc:
            log.error(f"{name} not restored from its backup: {exc}")


LAUNCHER_MARKER = "rem SYNTRAF B407: relance du superviseur sauf arret voulu (0, 2, 78)"
LAUNCHER_RESET_MARKER = "rem SYNTRAF B414: remise de l'attente a 10 s (boucle ajoutee a un lanceur B407)"


# PowerShell (une seule ligne, sans guillemets doubles) : heure de démarrage, en secondes d'epoch moins 1700000000, du
# cmd.exe qui exécute le lanceur = le deuxième cmd.exe parmi les ancêtres (le premier est le « cmd /c » de la boucle for /f).
# CreationDate est une heure locale : à l'heure répétée d'un changement d'heure, une heure ambiguë se lit comme normale
# (jusqu'à une heure trop tard, ToUniversalTime n'y change rien) ; l'heure semée est alors écartée (la comparaison
# « geq » du lanceur échoue), c'est-à-dire le comportement d'avant : jamais une heure fausse prise pour bonne.
CMD_START_PS = ("powershell -NoProfile -NonInteractive -Command \"$p=$PID; $n=0; for($i=0;$i -lt 8;$i++){ "
                "$r=Get-CimInstance Win32_Process -Filter ('ProcessId='+$p); if(-not $r){break}; "
                "if($i -gt 0 -and $r.Name -eq 'cmd.exe'){ $n++; if($n -eq 2){ "
                "[DateTimeOffset]::new($r.CreationDate).ToUnixTimeSeconds() - 1700000000; break } }; "
                "$p=$r.ParentProcessId }\"")


def launcher_tail(prefix, command_line, retrofit=False, started=None):
    """Boucle de syntraf-service.cmd après la ligne qui lance SYNTRAF (B407) : même texte qu'install.ps1. Relance le
    superviseur qui meurt, sauf arrêt voulu (DELIBERATE_EXITS) ; avant, arrête les orphelins du préfixe (python, iperf3) ;
    attente de 10 s doublée jusqu'à 300 s, remise à 10 s si le superviseur a tourné au moins SYNTRAF_STABLE_S (600 s)
    avant de mourir. RETROFIT : version ajoutée en fin de fichier à un lanceur B407 (0.45.453 à 0.45.461) qui tourne : le
    « goto check » de son ancienne boucle cherche l'étiquette vers l'avant d'abord et tombe sur celle-ci (même nom) ; la
    nouvelle boucle se rebouclera sur :check2 (seule du fichier), l'ancienne ne servant plus.
    STARTED (epoch, RETROFIT seulement) : heure de démarrage du superviseur qui tourne ; l'ancienne boucle n'ayant jamais
    défini SYNTRAF_START, la première mort après l'ajout comptait SYNTRAF_RAN=0 et attendait encore (jusqu'à 300 s) un
    superviseur pourtant stable : SYNTRAF_START reçoit cette heure, une seule fois (SYNTRAF_SEEDED). Sans heure connue :
    comportement d'avant."""
    q = prefix.replace("'", "''")
    lines = [":check"] + ([":check2"] if retrofit else [])
    lines += ["set code=%ERRORLEVEL%", LAUNCHER_MARKER] + ([LAUNCHER_RESET_MARKER] if retrofit else [])
    lines += [f"if %code%=={c} exit /b {c}" for c in DELIBERATE_EXITS]
    lines += ["if not defined SYNTRAF_WAIT set SYNTRAF_WAIT=10",
              "if not defined SYNTRAF_STABLE_S set SYNTRAF_STABLE_S=600",
              'powershell -NoProfile -NonInteractive -Command "Get-Process python, iperf3* -ErrorAction SilentlyContinue'
              f" | Where-Object {{ $_.Path -like '{q}\\*' }} | Stop-Process -Force -ErrorAction SilentlyContinue\"",
              "set SYNTRAF_NOW=",
              "for /f %%t in ('powershell -NoProfile -NonInteractive -Command "
              '"[DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 1700000000"\') do set SYNTRAF_NOW=%%t',
              "set SYNTRAF_RAN=0"]
    if retrofit and started is not None:
        # l'heure semée ne vaut que si le superviseur est postérieur au cmd.exe qui exécute ce lanceur : après un
        # redémarrage de Windows, un nouveau cmd.exe (SYNTRAF_SEEDED non défini) ne doit pas reprendre l'heure d'avant
        seed = int(started) - 1700000000
        lines += ["if not defined SYNTRAF_SEEDED if not defined SYNTRAF_START for /f \"usebackq\" %%t in (`" + CMD_START_PS + "`) "
                  "do set SYNTRAF_CMDSTART=%%t",
                  f"if not defined SYNTRAF_SEEDED if not defined SYNTRAF_START if defined SYNTRAF_CMDSTART "
                  f"if {seed} geq %SYNTRAF_CMDSTART% set SYNTRAF_START={seed}",
                  "set SYNTRAF_CMDSTART=",
                  "set SYNTRAF_SEEDED=1"]
    lines += [
              "if defined SYNTRAF_NOW if defined SYNTRAF_START set /a SYNTRAF_RAN=SYNTRAF_NOW-SYNTRAF_START",
              "if %SYNTRAF_RAN% geq %SYNTRAF_STABLE_S% set SYNTRAF_WAIT=10",
              "set /a SYNTRAF_PINGS=SYNTRAF_WAIT+1",
              'ping -n %SYNTRAF_PINGS% 127.0.0.1 >nul || powershell -NoProfile -NonInteractive -Command '
              '"Start-Sleep %SYNTRAF_WAIT%"',
              "set SYNTRAF_START=",
              "if defined SYNTRAF_NOW set /a SYNTRAF_START=SYNTRAF_NOW+SYNTRAF_WAIT",
              "set /a SYNTRAF_WAIT=SYNTRAF_WAIT*2",
              "if %SYNTRAF_WAIT% gtr 300 set SYNTRAF_WAIT=300",
              command_line, "goto check2" if retrofit else "goto check"]
    return "\r\n".join(lines) + "\r\n"


def _supervisor_started():
    """Heure de démarrage (epoch) du superviseur que le lanceur a démarré : ce processus, ou son parent si c'est un autre
    python (l'enfant du superviseur fait aussi la mise à niveau). None si inconnue : le lanceur garde alors son
    comportement d'avant (SYNTRAF_RAN=0 à la première mort).
    Seul un superviseur lancé par la boucle B407 (relance) peut être celui dont la mort ira à la nouvelle boucle ; celui
    de la première ligne du lanceur meurt dans l'ancienne boucle, qui relance un autre superviseur dont l'heure est
    inconnue. L'ancienne boucle définit SYNTRAF_WAIT avant de relancer, la première ligne non : sans SYNTRAF_WAIT dans
    l'environnement, l'heure est inconnue (comportement d'avant)."""
    if not os.environ.get("SYNTRAF_WAIT"):
        return None
    try:
        import psutil
        me = psutil.Process()
        born = me.create_time()
        parent = me.parent()
        if parent is not None and parent.name().lower().startswith("python") and parent.create_time() < born:
            born = parent.create_time()
        return born if 0 < born <= time.time() else None
    except Exception:  # noqa: BLE001 - heure inconnue : comportement d'avant, jamais une raison de ne pas mettre à niveau
        return None


def upgrade_service_launcher(base, windows=None):
    """Windows : ajoute la boucle de relance (B407) au syntraf-service.cmd d'une installation d'avant 0.45.453, que seul
    install.ps1 écrit (une mise à jour à distance ne le touchait pas : un superviseur tué y laissait la sonde arrêtée
    jusqu'au redémarrage de Windows). Ajout en fin de fichier seulement : cmd.exe, qui exécute ce fichier en ce moment
    et le lit au fil de l'eau, reprend après la ligne qui lance SYNTRAF et trouve la boucle quand le superviseur sort.
    Un lanceur B407 (boucle sans SYNTRAF_STABLE_S : 0.45.453 à 0.45.461) reçoit de même, une seule fois (marqueur), la
    boucle qui remet l'attente à 10 s (B414) : un lanceur neuf, qui l'a déjà, n'est pas modifié.
    Ne touche qu'un lanceur reconnu (dernière ligne : la commande qui lance syntraf.py). True si modifié."""
    windows = os.name == "nt" if windows is None else windows
    if not windows or not base:
        return False
    prefix = ntpath.dirname(ntpath.abspath(base))
    path = ntpath.join(prefix, SERVICE_LAUNCHER)
    try:
        with open(path, "rb") as f:
            text = f.read().decode("ascii")
    except (OSError, UnicodeDecodeError):
        return False
    lines = [line for line in text.splitlines() if line.strip()]
    retrofit = LAUNCHER_MARKER in text   # B407 : la boucle existe, sans la remise de l'attente
    if retrofit and len(lines) >= 2 and lines[-1].strip().lower() == "goto check":
        lines = lines[:-1]               # la dernière ligne est alors celle de la boucle ; la commande est la précédente
    elif retrofit:
        return False
    if (LAUNCHER_RESET_MARKER in text or "SYNTRAF_STABLE_S" in text or not lines or not lines[-1].startswith('"')
            or "syntraf.py" not in lines[-1].lower()):
        return False
    tail = ("" if text.endswith("\n") else "\r\n") + launcher_tail(prefix, lines[-1], retrofit,
                                                                       _supervisor_started() if retrofit else None)
    try:
        data = tail.encode("ascii")
    except UnicodeEncodeError:   # préfixe accentué, lanceur d'avant W1b où « é » est devenu « ? » : illisible, on n'y touche pas
        log.warning(f"{path}: not ASCII-only, restart loop not added (reinstall the probe)")
        return False
    with open(path, "ab") as f:
        f.write(data)
    log.info(f"{path}: {'wait reset' if retrofit else 'restart'} loop added (a killed supervisor is now restarted)")
    return True


_TICK = {"next": 0.0}


def supervisor_upgrade_tick(log_dir=None, every_s=60.0):
    """Appelé par la surveillance de SYNTRAF (sonde et serveur, jamais par un fil de connexion) : au plus une fois par
    EVERY_S, tente la relève du superviseur ; si elle est faite, arrête SYNTRAF proprement (sys.exit : atexit ferme les
    fils et les iperf3) avec EXIT_SUPERVISOR_UPGRADE. Ne lève jamais d'autre exception."""
    now = time.time()
    if not os.environ.get(ENV_CHILD) or now - _STARTED < _upgrade_after(os.environ) or now < _TICK["next"]:
        return
    _TICK["next"] = now + every_s
    try:
        if not _TICK.get("launcher"):   # une fois par processus
            _TICK["launcher"] = True
            upgrade_service_launcher(os.environ.get(ENV_BASE))
        if os.getppid() == _PARENT and maybe_upgrade_supervisor(log_dir):   # superviseur mort : personne à relancer
            sys.exit(EXIT_SUPERVISOR_UPGRADE)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"supervisor upgrade check not done: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------------------------- supervision

def request_restart(base):
    """Demande au superviseur d'arrêter la version en cours et de démarrer la version courante (après stage)."""
    state = read_state(base)
    state["restart"] = True
    _write_state(base, state)


def _parent_streams():
    """Sortie et erreurs du superviseur, passées telles quelles à l'enfant. Sous Windows, avec CREATE_NO_WINDOW, un
    enfant lancé sans flux explicite reçoit une console cachée à lui : sa sortie serait perdue (syntraf.py -h dans un
    terminal n'affichait plus rien). Sous pythonw.exe, ce sont les flux du lanceur (console.log)."""
    out = {}
    for name in ("stdout", "stderr"):
        try:
            out[name] = getattr(sys, name).fileno()
        except (AttributeError, OSError, ValueError):
            pass
    return out


def _start(cmd, env):
    # Groupe de processus à part : l'arrêt atteint aussi les iperf3 lancés par SYNTRAF. Windows : sans console
    # (sonde en mode utilisateur, superviseur sous pythonw.exe : sinon une fenêtre s'ouvrirait), avec les flux du
    # superviseur ; arrêt par le fichier d'arrêt (_stop)
    if os.name == "nt":
        return subprocess.Popen(cmd, env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
                                | getattr(subprocess, "CREATE_NO_WINDOW", 0), **_parent_streams())
    return subprocess.Popen(cmd, env=env, start_new_session=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def start_stop_watcher(poll_s=0.5):
    """Côté enfant : l'apparition du fichier désigné par SYNTRAF_STOP_FILE demande l'arrêt propre, comme un signal.
    Sans console (service Windows, tâche planifiée), le superviseur ne peut pas envoyer CTRL_BREAK."""
    path = os.environ.get(ENV_STOP)
    if not path:
        return None

    def watch():
        while not os.path.exists(path):
            time.sleep(poll_s)
        # Windows : SIGINT seul réveille le fil principal endormi (time.sleep) ; les gestionnaires de SYNTRAF
        # (lib/st_clean_close.py) font tous le même arrêt propre
        signal.raise_signal(signal.SIGINT if os.name == "nt" else signal.SIGTERM)

    thread = threading.Thread(target=watch, name="SUPERVISOR_STOP_WATCH", daemon=True)
    thread.start()
    return thread


def _stop(child, timeout=30, stop_file=None):
    """Arrêt propre (SIGTERM ; Windows : le fichier d'arrêt, sinon CTRL_BREAK : SYNTRAF arrête ses iperf3), puis
    forcé sur tout l'arbre de processus."""
    if child.poll() is not None:
        return
    try:
        if os.name == "nt":
            # L'enfant est lancé sans console (_start) : CTRL_BREAK ne l'atteindrait pas, même quand le superviseur a
            # une console ; il surveille le fichier d'arrêt
            if stop_file:
                with open(stop_file, "w"):
                    pass
            else:
                child.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(child.pid, signal.SIGTERM)
        child.wait(timeout)
    except (subprocess.TimeoutExpired, OSError):
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"], capture_output=True, timeout=30,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (subprocess.TimeoutExpired, OSError) as exc:
                log.warning(f"taskkill of {child.pid} failed ({exc}): killing the process itself")
                child.kill()
        else:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            log.error(f"process {child.pid} does not stop")


def _clear_restart(base):
    """Un drapeau « restart » resté levé (l'enfant l'a posé avant de sortir) ne doit pas viser le prochain enfant."""
    try:
        state = read_state(base)
        if state["restart"]:
            state["restart"] = False
            _write_state(base, state)
    except OSError as exc:
        log.warning(f"restart flag not cleared: {exc}")


def _handover(base, argv, windows=None):
    """Le superviseur de la base vient d'être remplacé par l'enfant : le démarrer. POSIX : exec de son interpréteur sur
    <base>/syntraf.py avec les mêmes arguments (même processus : le service ne voit rien). Windows : l'assistant
    détaché relance la tâche planifiée quand ce processus aura fini (la valeur renvoyée est alors le code de sortie).
    Renvoie None si la relance est impossible ou si une précédente date de moins d'une minute (boucle) : le
    superviseur en marche continue."""
    windows = os.name == "nt" if windows is None else windows
    try:
        recent = time.time() - float(os.environ.get(ENV_HANDOVER_AT, "0")) < 60
    except ValueError:
        recent = False
    if recent:
        log.error("supervisor restarted less than a minute ago: not restarting it again")
        return None
    os.environ[ENV_HANDOVER_AT] = str(time.time())
    if windows:
        task = scheduled_task_for(base)
        if task and _spawn_windows_helper(task, os.getpid(), _log_dir_of(argv)):
            return EXIT_SUPERVISOR_UPGRADE
        log.error("the supervisor cannot be restarted (no scheduled task, or its helper did not start)")
        return None
    command = [sys.executable, os.path.join(base, "syntraf.py")] + list(argv)
    try:
        os.execv(sys.executable, command)
    except OSError as exc:
        log.error(f"the supervisor cannot restart itself ({exc})")
    return None


def _log_dir_of(argv):
    """Valeur de -l / --log-dir dans les arguments du service (journal de l'assistant Windows), ou None."""
    for i, arg in enumerate(argv):
        if arg in ("-l", "--log-dir") and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--log-dir="):
            return arg.split("=", 1)[1]
    return None


def crash_restart_delay(previous, ran_s):
    """Délai avant de relancer un enfant planté : CRASH_RESTART_MIN_S au premier plantage ou après un fonctionnement
    stable, puis doublé à chaque plantage rapproché, jusqu'à CRASH_RESTART_MAX_S."""
    if previous is None or ran_s >= CRASH_STABLE_S:
        return CRASH_RESTART_MIN_S
    return min(max(previous, 1) * 2, CRASH_RESTART_MAX_S)


SUPERVISOR_LOG = "supervisor.log"   # à côté du journal de SYNTRAF (-l) : stderr n'est lu par personne sous Windows


def _supervisor_log_handler(log_dir):
    """Journal propre au superviseur (B230), ou None sans dossier de journal ou s'il n'est pas utilisable."""
    if not log_dir:
        return None
    import logging.handlers
    try:
        os.makedirs(log_dir, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(os.path.join(log_dir, SUPERVISOR_LOG), maxBytes=1024 * 1024,
                                                       backupCount=2, encoding="utf-8")
    except OSError as exc:
        log.warning(f"supervisor log not opened in {log_dir}: {exc}")
        return None
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    log.addHandler(handler)
    return handler


def supervise(base, argv, poll_s=5.0):
    """Boucle du processus lancé par le service : démarre la version courante, la surveille, la remplace."""
    handler = _supervisor_log_handler(_log_dir_of(argv))
    try:
        log.warning(f"SUPERVISOR {SUPERVISOR_VERSION} STARTED (PID {os.getpid()}) FOR {base}")
        return _supervise(base, argv, poll_s)
    finally:
        if handler is not None:
            log.removeHandler(handler)
            handler.close()


def _supervise(base, argv, poll_s):
    child = None
    crash_delay = None
    crashes = [None, 0]   # release, plantages rapprochés de suite (B232)

    stop_file = None

    def stop(signum, _frame):
        if child is not None:
            _stop(child, stop_file=stop_file)
        sys.exit(128 + signum)

    for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)

    while True:
        try:
            choice = choose(base)
            stop_file = os.path.join(_releases(base), f".stop-{uuid.uuid4().hex}.tmp")
            env = dict(os.environ, **{ENV_CHILD: "1", ENV_BASE: base, ENV_RELEASE: choice.release_id or "",
                                      ENV_STOP: stop_file, ENV_SUPERVISOR_VERSION: str(SUPERVISOR_VERSION),
                                      ENV_SUPERVISOR_PYTHON: sys.executable})
            _clear_restart(base)
            started = time.monotonic()
            # Dossier courant hérité : les chemins relatifs passés en arguments (-c config.toml) restent valides
            try:
                child = _start([choice.python, os.path.join(choice.directory, "syntraf.py")] + list(argv), env)
            except (OSError, ValueError) as exc:
                child = None
                log.error(f"cannot start {choice.release_id or 'the installed version'} ({choice.python}): {exc}")
                if not choice.release_id:
                    return 1
                if not read_state(base)["pending"]:
                    rollback(base, reason=f"cannot be started: {exc}")
                continue  # en attente : choose() a compté la tentative, et revient en arrière après MAX_ATTEMPTS
            restart = False
            while child.poll() is None:
                time.sleep(poll_s)
                try:
                    state = read_state(base)
                    if state.get("restart"):
                        state["restart"] = False
                        _write_state(base, state)
                        restart = True
                        _stop(child, stop_file=stop_file)
                    elif overdue(base):
                        restart = True
                        _stop(child, stop_file=stop_file)
                        rollback(base, reason=f"not confirmed within {CONFIRM_GRACE_S} s")
                except OSError as exc:  # état momentanément illisible : le sondage suivant le relit
                    log.warning(f"state not read, retrying at the next poll: {exc}")
            try:
                os.remove(stop_file)
            except OSError:
                pass
            if restart:
                continue
            code = child.returncode
            if code == EXIT_RESTART:
                continue  # nouvelle version installée : on la démarre
            if code == EXIT_SUPERVISOR_UPGRADE:
                # L'enfant a remplacé les fichiers du superviseur (maybe_upgrade_supervisor) : relancer le nouveau code
                result = _handover(base, argv)
                if result is not None:
                    return result
                continue  # impossible (journalisé) : on continue avec le superviseur en marche
            if read_state(base)["pending"] and choice.release_id:
                continue  # la nouvelle version s'est arrêtée avant de confirmer : on retente (choose compte)
            if code not in DELIBERATE_EXITS:  # plantage (exception, processus tué) : personne d'autre ne la relancerait (B224)
                ran_s = time.monotonic() - started
                crash_delay = crash_restart_delay(crash_delay, ran_s)
                if code == EXIT_RETRY_LATER:
                    pass  # refus passager : pas la faute de la release (B233)
                elif ran_s >= CRASH_STABLE_S or crashes[0] != choice.release_id:
                    crashes[:] = [choice.release_id, 1]
                else:
                    crashes[1] += 1
                if choice.release_id and crashes == [choice.release_id, CRASH_ROLLBACK_AFTER]:
                    crashes[:] = [None, 0]
                    rollback(base, reason=f"crashed {CRASH_ROLLBACK_AFTER} times in a row (last exit code {code})")
                    log.error(f"{choice.release_id} crashed {CRASH_ROLLBACK_AFTER} times in a row: rolled back, "
                              f"restarting the previous version in {crash_delay} s")
                else:
                    log.error(f"{choice.release_id or 'the installed version'} stopped with code {code} after "
                              f"{ran_s:.0f} s: restarted in {crash_delay} s")
                time.sleep(crash_delay)
                continue
            return code
        except OSError as exc:  # état illisible ou non écrit (disque plein, antivirus) : on réessaie (B231)
            if child is not None and child.poll() is None:   # jamais deux versions en marche
                try:
                    _stop(child, stop_file=stop_file)
                except OSError:
                    pass
            crash_delay = crash_restart_delay(crash_delay, 0)
            log.error(f"supervision interrupted by {type(exc).__name__}: {exc}: retrying in {crash_delay} s")
            time.sleep(crash_delay)
