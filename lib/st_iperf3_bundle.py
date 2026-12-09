"""Paquets iperf3v par plateforme (« bundles ») livrés avec la mise à jour à distance.

Côté serveur : un dossier iperf3v/ (dans la release en service, sinon dans le code de l'installation) contient les
archives iperf3v-<version>-<plateforme>.tar.gz et un index.json :
    {"version": "3.22.1-v4", "bundles": {"linux-x86_64": {"file": …, "sha256": …, "size": …}, …}}
Le serveur annonce à chaque sonde le bundle de sa plateforme (signé par sa clé) et le sert par morceaux.

Côté sonde : le bundle est rangé dans le dossier de sa release, releases/<id>/iperf3v/<sha256[:12]>/, désigné par
releases/<id>/iperf3v/current.json. Rien n'est jamais renommé ni supprimé dans un dossier dont un iperf3 tourne
(Windows verrouille l'exe et ses DLL) : un nouveau bundle prend un nouveau sous-dossier, puis le pointeur change.
Le binaire livré ne remplace que le binaire « géré », celui que l'installateur a posé (<préfixe>/bin/iperf3v, à côté
de <préfixe>/app) ; un iperf3 du système ou un chemin choisi à la main ne change jamais.

Bibliothèque standard seulement (serveur et sonde).
"""
import hashlib
import json
import os
import platform as _platform
import re
import shutil
import subprocess
import tarfile
import threading
import time
from pathlib import Path

PLATFORMS = ("linux-x86_64", "windows-x86_64", "macos-arm64")
INDEX = "index.json"
POINTER = "current.json"
FAILED = "failed.json"
# Options sans lesquelles la configuration d'une sonde est refusée (st_conf_validation) : un binaire livré qui ne les
# a pas arrêterait la sonde au démarrage (iperf3 construit sans OpenSSL, par exemple)
REQUIRED_OPTIONS = ("--timestamps", "--rsa-private-key-path")
FOLDER = "iperf3v"
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_EXTRACTED_BYTES = 64 * 1024 * 1024
_VERSION_RE = re.compile(r"iperf\s+(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)")
_SAFE_VERSION = re.compile(r"[A-Za-z0-9.+-]{1,40}")
_SHA = re.compile(r"[0-9a-f]{64}")
_SYSTEMS = {"linux": "linux", "windows": "windows", "darwin": "macos"}
_MACHINES = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}


class BundleError(Exception):
    pass


def platform_name(system=None, machine=None):
    """Nom de plateforme d'un bundle (linux-x86_64, windows-x86_64, macos-arm64), ou None (pas de bundle)."""
    system = _SYSTEMS.get(str(system or _platform.system()).lower())
    machine = _MACHINES.get(str(machine or _platform.machine()).lower())
    name = f"{system}-{machine}" if system and machine else None
    return name if name in PLATFORMS else None


def parse_version(text):
    m = _VERSION_RE.search(text or "")
    return m.group(1) if m else None


def binary_version(binary, timeout=10):
    """Version annoncée par « binary --version », ou None (absent, plante, mauvaise architecture, muet)."""
    try:
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        out = subprocess.run([str(binary), "--version"], capture_output=True, timeout=timeout, creationflags=flags)
        return parse_version(out.stdout.decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def supports_help(text):
    return bool(text) and all(option in text for option in REQUIRED_OPTIONS)


def binary_supports(binary, timeout=10):
    """Le binaire annonce-t-il, dans son aide, les options dont SYNTRAF a besoin ?"""
    try:
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        out = subprocess.run([str(binary), "-h"], capture_output=True, timeout=timeout, creationflags=flags)
        return supports_help((out.stdout + out.stderr).decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def message_name(version, platform):
    """Nom signé avec l'empreinte et la taille (st_identity.sign_release) : version et plateforme comprises."""
    return f"iperf3v-{version}-{platform}"


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


_DIGESTS = {}
_DIGESTS_LOCK = threading.Lock()


def _cached_sha256(path):
    """Empreinte d'un fichier, recalculée seulement s'il a changé (l'index est relu à chaque connexion de sonde)."""
    st = os.stat(path)
    key = (str(path), st.st_size, st.st_mtime_ns)
    with _DIGESTS_LOCK:
        if key in _DIGESTS:
            return _DIGESTS[key]
    digest = file_sha256(path)
    with _DIGESTS_LOCK:
        _DIGESTS[key] = digest
    return digest


def read_index(directory):
    """Index du dossier, réduit aux bundles présents et conformes (taille, empreinte) ; None s'il n'en reste aucun."""
    try:
        with open(os.path.join(directory, INDEX), encoding="utf-8") as f:
            raw = json.load(f)
        version = raw["version"]
        listed = raw["bundles"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(version, str) or not _SAFE_VERSION.fullmatch(version) or not isinstance(listed, dict):
        return None
    bundles = {}
    for plat, entry in listed.items():
        try:
            name, sha, size = entry["file"], entry["sha256"], int(entry["size"])
        except (KeyError, TypeError, ValueError):
            continue
        if plat not in PLATFORMS or not isinstance(name, str) or os.path.basename(name) != name or name in ("", ".", ".."):
            continue
        path = os.path.join(directory, name)
        try:
            if not (0 < size <= MAX_BUNDLE_BYTES) or os.path.getsize(path) != size or _cached_sha256(path) != sha:
                continue
        except OSError:
            continue
        bundles[plat] = {"file": name, "sha256": sha, "size": size}
    return {"version": version, "bundles": bundles} if bundles else None


def server_index(root_dir, install_dir):
    """(dossier, index) des bundles du serveur : release en service d'abord, sinon code de l'installation."""
    for base in (root_dir, install_dir):
        if base is None:
            continue
        directory = os.path.join(str(base), FOLDER)
        index = read_index(directory)
        if index:
            return directory, index
    return None, None


def _binary_name(system=None):
    return "iperf3v.exe" if str(system or _platform.system()).lower() == "windows" else "iperf3v"


def managed_path(install_dir, system=None):
    """Binaire posé par l'installateur : <préfixe>/bin/iperf3v[.exe], <préfixe> étant le parent du code (app/)."""
    return Path(install_dir).resolve().parent / "bin" / _binary_name(system)


def _same(a, b):
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


def is_managed(configured, install_dir):
    if not configured or str(configured).strip() in ("", "DISABLE"):
        return False
    try:
        return _same(configured, managed_path(install_dir))
    except (OSError, ValueError):
        return False


def _folder(release_dir):
    return os.path.join(str(release_dir), FOLDER)


def _find_binary(directory):
    for name in ("iperf3v.exe", "iperf3v"):
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            return path
    return None


def current(release_dir):
    """{"sha256", "version", "dir", "binary"} du bundle installé dans cette release, ou None."""
    try:
        with open(os.path.join(_folder(release_dir), POINTER), encoding="utf-8") as f:
            cur = json.load(f)
        sha, version, sub = cur["sha256"], cur["version"], cur["dir"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not (isinstance(sha, str) and _SHA.fullmatch(sha) and isinstance(sub, str) and sub == sha[:12]):
        return None
    binary = _find_binary(os.path.join(_folder(release_dir), sub))
    if binary is None:
        return None
    return {"sha256": sha, "version": version, "dir": sub, "binary": binary}


def effective_binary(configured, install_dir, release_dir):
    """Binaire à lancer : celui de la release si le binaire configuré est le binaire géré et qu'un bundle y est
    installé ; sinon le binaire configuré, tel quel."""
    if release_dir is None or not is_managed(configured, install_dir):
        return configured
    cur = current(release_dir)
    return cur["binary"] if cur else configured


def _write_pointer(release_dir, sha256, version):
    folder = _folder(release_dir)
    tmp = os.path.join(folder, f"{POINTER}.tmp-{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"sha256": sha256, "version": version, "dir": sha256[:12]}, f)
    os.replace(tmp, os.path.join(folder, POINTER))


def _extract(archive_path, dest):
    """Fichiers ordinaires seulement, à plat (ni dossier, ni lien, ni chemin), taille bornée."""
    total = 0
    try:
        with tarfile.open(archive_path, "r:gz") as tar:
            members = tar.getmembers()
            for m in members:
                if m.isdir():
                    continue
                if not m.isfile() or os.path.basename(m.name) != m.name or m.name in ("", ".", "..") \
                        or "\\" in m.name or os.path.isabs(m.name):
                    raise BundleError(f"unexpected entry in the iperf3v bundle: {m.name!r}")
                total += m.size
                if total > MAX_EXTRACTED_BYTES:
                    raise BundleError("the iperf3v bundle is too large once extracted")
            os.makedirs(dest, exist_ok=True)
            for m in members:
                if not m.isfile():
                    continue
                target = os.path.join(dest, m.name)
                with tar.extractfile(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(target, 0o755)
    except (tarfile.TarError, EOFError) as exc:
        raise BundleError(f"unreadable iperf3v bundle: {exc}") from exc


# Windows : un dossier fraîchement extrait reste parfois ouvert quelques secondes (antivirus qui analyse le binaire
# neuf, indexeur) ; suppression et renommage refusés (WinError 5). Même parade que les releases (st_updater._retry_dir).
RETRY_BUDGET_S = 15.0


def _retry(action):
    """ACTION réessayée sur PermissionError (0,25 s, 0,5 s, 1 s… RETRY_BUDGET_S au total) ; la dernière erreur remonte."""
    waited, delay = 0.0, 0.25
    while True:
        try:
            return action()
        except PermissionError:
            if waited + delay > RETRY_BUDGET_S:
                raise
            time.sleep(delay)
            waited += delay
            delay = min(delay * 2, 4.0)


def install(archive_path, release_dir, sha256, version):
    """Installe le bundle dans la release (sous-dossier <sha12>, puis pointeur) ; renvoie le chemin du binaire.
    Lève BundleError (empreinte, contenu, version annoncée par le binaire) sans rien changer au bundle en place."""
    if not (isinstance(sha256, str) and _SHA.fullmatch(sha256)):
        raise BundleError("invalid iperf3v bundle digest")
    if file_sha256(archive_path) != sha256:
        raise BundleError("the iperf3v bundle does not match its digest")
    cur = current(release_dir)
    if cur and cur["sha256"] == sha256:
        return cur["binary"]
    folder = _folder(release_dir)
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, sha256[:12])
    tmp = f"{target}.tmp-{os.getpid()}"
    try:
        shutil.rmtree(tmp, ignore_errors=True)
        _extract(archive_path, tmp)
        binary = _find_binary(tmp)
        if binary is None:
            raise BundleError("no iperf3v binary in the bundle")
        found = binary_version(binary)
        if found != version:
            raise BundleError(f"the bundled iperf3v reports version {found or 'nothing'}, expected {version}")
        if not binary_supports(binary):
            raise BundleError(f"the bundled iperf3v lacks options SYNTRAF needs ({', '.join(REQUIRED_OPTIONS)})")
        if os.path.exists(target):  # reste d'un essai : jamais le sous-dossier en service (pointeur vérifié plus haut)
            try:
                _retry(lambda: shutil.rmtree(target))
            except OSError as exc:
                raise BundleError(f"cannot replace {target}: {exc}") from exc
        try:
            _retry(lambda: os.replace(tmp, target))
        except PermissionError as exc:
            raise BundleError(f"the iperf3v bundle cannot be moved into place (a file stays open: antivirus?): {exc}") from exc
        _write_pointer(release_dir, sha256, version)
        return os.path.join(target, os.path.basename(binary))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def copy_from(src_release_dir, dst_release_dir, sha256):
    """Même bundle déjà installé dans la release en service : copie dans la nouvelle release (aucun partage)."""
    cur = current(src_release_dir)
    if not cur or cur["sha256"] != sha256:
        return False
    folder = _folder(dst_release_dir)
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, cur["dir"])
    tmp = f"{target}.tmp-{os.getpid()}"
    try:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(os.path.join(_folder(src_release_dir), cur["dir"]), tmp)
        if os.path.exists(target):
            _retry(lambda: shutil.rmtree(target))
        _retry(lambda: os.replace(tmp, target))
        _write_pointer(dst_release_dir, sha256, cur["version"])
        return True
    except OSError:
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def running_release_dir(install_dir, release_id):
    """Dossier de la release désignée par le superviseur (SYNTRAF_RELEASE_ID), ou None."""
    if not release_id or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}", str(release_id)) or ".." in str(release_id):
        return None
    directory = os.path.join(str(install_dir), "releases", str(release_id))
    return directory if os.path.isdir(directory) else None


def release_binaries(install_dir):
    """Binaires iperf3v livrés dans toutes les releases de l'installation (iperf3 orphelins à reconnaître)."""
    root = Path(install_dir) / "releases"
    out = []
    for pattern in (f"*/{FOLDER}/*/iperf3v", f"*/{FOLDER}/*/iperf3v.exe"):
        out += [str(p) for p in root.glob(pattern) if p.is_file()]
    return sorted(out)


def mark_failed(release_dir, sha256, reason=""):
    """Ce bundle a échoué dans cette release : le rattrapage ne le retéléchargera pas à chaque connexion."""
    folder = _folder(release_dir)
    try:
        os.makedirs(folder, exist_ok=True)
        tmp = os.path.join(folder, f"{FAILED}.tmp-{os.getpid()}")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"sha256": sha256, "reason": str(reason)[:200]}, f)
        os.replace(tmp, os.path.join(folder, FAILED))
    except OSError:
        pass


def is_failed(release_dir, sha256):
    try:
        with open(os.path.join(_folder(release_dir), FAILED), encoding="utf-8") as f:
            return json.load(f).get("sha256") == sha256
    except (OSError, ValueError, AttributeError):
        return False


def cleanup(release_dir):
    """Supprime les autres sous-dossiers de bundles de la release ; un refus (fichier en usage) est ignoré."""
    cur = current(release_dir)
    folder = _folder(release_dir)
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        path = os.path.join(folder, name)
        if (cur and name == cur["dir"]) or not os.path.isdir(path):
            continue
        try:
            shutil.rmtree(path)
        except OSError:
            pass
