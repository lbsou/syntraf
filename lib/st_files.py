"""Fichiers secrets (clés privées, configuration avec jetons, versions, identifiants iperf3) : lisibles par le seul
propriétaire (0600), y compris quand le fichier existait déjà avec des droits plus larges.
Bibliothèque standard uniquement."""
import os
import tempfile
import threading


def open_private(path, mode="w", encoding="utf-8"):
    """Comme open(path, mode) en écriture, avec les droits 0600 (sans effet de droits sous Windows)."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if "a" in mode else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        os.chmod(path, 0o600)  # O_CREAT ne change pas les droits d'un fichier existant
    except OSError:
        pass
    if "b" in mode:
        return os.fdopen(fd, mode)
    return os.fdopen(fd, mode, encoding=encoding)


# SDDL : héritage coupé (P), accès complet aux administrateurs, à SYSTEM et au propriétaire seulement (comme
# install.ps1 : icacls /inheritance:r). Les utilisateurs ordinaires du dossier n'y ont aucun accès.
_PRIVATE_SDDL = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;OW)"
_ERROR_NOT_SUPPORTED_ACL = (1, 50)  # ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED : volume sans ACL (FAT, partage)


def _win_restrict_to_owner(path):
    """Windows : remplace la liste d'accès du fichier par celle d'un fichier secret (voir _PRIVATE_SDDL), sans
    héritage du dossier parent. Sans effet sur un volume qui ne gère pas les ACL."""
    import ctypes
    from ctypes import wintypes
    advapi, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    sd = ctypes.c_void_p()
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    advapi.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
                                                 ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    advapi.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(_PRIVATE_SDDL, 1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        if not advapi.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION ; SE_FILE_OBJECT = 1
        err = advapi.SetNamedSecurityInfoW(path, 1, 0x00000004 | 0x80000000, None, None, dacl, None)
        if err and err not in _ERROR_NOT_SUPPORTED_ACL:
            raise ctypes.WinError(err)
    finally:
        kernel.LocalFree(sd)


def _win_replace_file(tmp, path):
    """Windows : ReplaceFileW garde le descripteur de sécurité, les attributs et l'identité du fichier remplacé (os.replace
    donnerait au fichier les droits hérités du dossier, p. ex. la lecture pour les utilisateurs)."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.ReplaceFileW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                    ctypes.c_void_p, ctypes.c_void_p]
    kernel.ReplaceFileW.restype = wintypes.BOOL
    if not kernel.ReplaceFileW(path, tmp, None, 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())


def _win_dacl_is_protected(path):
    """Windows : la liste d'accès du fichier a-t-elle l'héritage coupé (SE_DACL_PROTECTED) ? Un fichier restreint par
    l'installeur (icacls /inheritance:r) ou par restrict_to_owner l'est ; un fichier créé par une version plus ancienne
    avec les droits hérités du dossier ne l'est pas. Un volume sans ACL compte comme protégé (rien à restreindre)."""
    import ctypes
    from ctypes import wintypes
    advapi, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                                                    ctypes.POINTER(wintypes.DWORD)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    sd = ctypes.c_void_p()
    err = advapi.GetNamedSecurityInfoW(path, 1, 0x00000004, None, None, None, None, ctypes.byref(sd))  # DACL
    if err in _ERROR_NOT_SUPPORTED_ACL:
        return True
    if err:
        raise ctypes.WinError(err)
    try:
        control, revision = wintypes.WORD(), wintypes.DWORD()
        if not advapi.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(revision)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(control.value & 0x1000)  # SE_DACL_PROTECTED
    finally:
        kernel.LocalFree(sd)


# Codes de ReplaceFileW après lesquels le fichier remplacé peut avoir disparu de son nom : le temporaire, lui, existe
# encore et contient la nouvelle version (ERROR_UNABLE_TO_MOVE_REPLACEMENT, ERROR_UNABLE_TO_MOVE_REPLACEMENT_2).
_REPLACEMENT_NOT_MOVED = (1176, 1177)


class ReplacementLeftBehind(OSError):
    """Le remplacement a échoué et le fichier d'origine a peut-être disparu : le temporaire est la seule copie de la
    nouvelle version et ne doit pas être supprimé (keep_temp)."""
    keep_temp = True


def restrict_to_owner(path):
    """Droits d'un fichier secret : 0600 ; sous Windows, administrateurs, SYSTEM et propriétaire seulement."""
    if os.name == "nt":
        _win_restrict_to_owner(os.fspath(path))
    else:
        os.chmod(path, 0o600)


_REPLACE_LOCK = threading.Lock()


def replace_file(tmp, path):
    """Remplace path par tmp. Sous Windows, un fichier existant garde ses droits (ReplaceFileW) ; sinon os.replace.
    Deux remplacements simultanés de la même cible échouent sous Windows (accès refusé) : ils se suivent."""
    tmp, path = os.fspath(tmp), os.fspath(path)
    if os.path.islink(path):
        path = os.path.realpath(path)  # le lien reste un lien : c'est sa cible qu'on remplace
    with _REPLACE_LOCK:
        if os.name == "nt" and os.path.exists(path):
            tmp, path = os.path.abspath(tmp), os.path.abspath(path)
            if not _win_dacl_is_protected(path):
                # ReplaceFileW garde les droits du fichier remplacé : un secret créé avec les droits hérités du dossier
                # (version antérieure) les garderait. Un fichier déjà restreint (installeur) garde exactement les siens.
                _win_restrict_to_owner(path)
            try:
                _win_replace_file(tmp, path)
            except OSError as exc:
                if getattr(exc, "winerror", None) not in _REPLACEMENT_NOT_MOVED:
                    raise
                # Le fichier remplacé a peut-être disparu : le temporaire prend sa place, sinon il est conservé.
                try:
                    os.replace(tmp, path)
                except OSError as second:
                    raise ReplacementLeftBehind(
                        exc.errno, f"{exc.strerror} ; {second} (nouvelle version conservée dans {tmp})") from second
                restrict_to_owner(path)
        else:
            os.replace(tmp, path)


def private_temp(path, prefix=None):
    """Crée à côté de path un fichier temporaire de nom unique (écritures simultanées du même fichier) aux droits
    restreints ; renvoie (descripteur, chemin). Le temporaire est supprimé si la restriction échoue."""
    directory = os.path.dirname(os.path.abspath(os.fspath(path)))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=prefix or f".{os.path.basename(os.fspath(path))}.",
                               suffix=".tmp")
    try:
        restrict_to_owner(tmp)
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    return fd, tmp


def write_private_atomic(path, data, encoding="utf-8"):
    """Écrit data (octets ou texte) dans path en 0600 de façon atomique : temporaire du même dossier, forcé sur
    disque, puis remplacement (droits du fichier existant conservés sous Windows). Un échec (disque plein, arrêt)
    laisse l'ancien fichier intact et supprime le temporaire."""
    path = os.fspath(path)
    fd, tmp = private_temp(path)
    try:
        if isinstance(data, (bytes, bytearray)):
            f = os.fdopen(fd, "wb")
        else:
            f = os.fdopen(fd, "w", encoding=encoding)
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        replace_file(tmp, path)
    except BaseException as exc:
        if not getattr(exc, "keep_temp", False):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def private_paths(config, config_file_path):
    """Fichiers secrets connus d'une installation : configuration, ses versions, clés privées, identifiants."""
    paths = [config_file_path, config_file_path + ".access.json", config_file_path + ".secret_key",
             config_file_path + ".pending.json"]
    history = config_file_path + ".history"
    if os.path.isdir(history):
        paths += [os.path.join(history, n) for n in os.listdir(history)]
    for section, key in (("SERVER", "SERVER_X509_PRIVATE_KEY"), ("CLIENT", "CLIENT_X509_PRIVATE_KEY")):
        value = (config.get(section) or {}).get(key)
        if isinstance(value, str):
            paths.append(value)
    rsa_dir = (config.get("GLOBAL") or {}).get("IPERF3_RSA_KEY_DIRECTORY")
    if isinstance(rsa_dir, str) and os.path.isdir(rsa_dir):
        paths += [os.path.join(rsa_dir, n) for n in os.listdir(rsa_dir) if n.startswith("private") or
                  n.endswith((".csv", ".json"))]
    return paths


def tighten(paths):
    """Ramène à 0600 les fichiers existants (installations antérieures) ; renvoie ceux qui ont changé."""
    changed = []
    for path in paths:
        try:
            if os.path.isfile(path) and os.stat(path).st_mode & 0o077:
                os.chmod(path, 0o600)
                changed.append(path)
        except OSError:
            pass
    return changed
