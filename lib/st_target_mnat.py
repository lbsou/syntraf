"""MNAT : le Microsoft Teams Network Assessment Tool, lancé par une sonde Windows (cible externe de type MNAT).

L'outil n'est jamais livré par SYNTRAF : il s'installe à part (téléchargement Microsoft). La sonde le cherche
(GLOBAL.MNAT_PATH de sa configuration, puis les dossiers d'installation habituels, puis la copie livrée par AMPR-NG
dans C:\\ampr-ng\\_internal\\Outils) et n'annonce le type MNAT au serveur que si elle le trouve. Une passe lance
« NetworkAssessmentTool.exe /qualitycheck » : l'outil fait passer un flux de type audio par un relais Teams (allocation
TURN avec ses propres identifiants, que SYNTRAF ne touche pas) pendant environ 5 min et écrit un fichier
<horodatage>_quality_check_results.csv par passe (une ligne toutes les ~8 s : Timestamp-UTC, LossRate-%, AverageLatency-Ms, AverageJitter-Ms, Protocol, LocalIP, RemoteIP, ProxyUsed, ReflexiveIP),
dans %LOCALAPPDATA%\\Microsoft Teams Network Assessment Tool du compte qui le lance (vérifié le 2026-12-07 sur un poste
réel, compte utilisateur ; SYSTEM : config\\systemprofile, sous System32 ou SysWOW64 pour un exécutable 32 bits).
Le fichier <outil>.config règle la durée du flux (MediaDuration, en secondes ; 300 chez Microsoft, 25 ou 60 dans la
copie d'AMPR-NG) et peut déplacer et renommer les résultats (FullPathForResultsFiles, relatif au dossier de travail ;
ResultsFileName, préfixé d'un horodatage). L'outil n'a pas d'option de ligne de commande pour la durée.

Copie privée : la sonde ne lance pas l'outil trouvé, mais une copie de son dossier dans <données SYNTRAF>/mnat/
<version>-<empreinte>/, dont elle écrit la configuration avant chaque passe (durée DURATION_S de la cible, sinon
celle de l'outil d'origine ; résultats dans <données SYNTRAF>/mnat/results). Elle ne modifie donc jamais l'installation
Microsoft ni celle d'AMPR-NG, qui réécrit lui-même sa configuration entre ses tests. Quand l'outil d'origine change
(mise à jour d'AMPR-NG ou de Microsoft : autre version ou autre exécutable), une nouvelle copie remplace l'ancienne.
Entre plusieurs installations, la plus récente gagne (version de NetworkAssessmentMediaLibApi.dll, seul fichier
numéroté : l'exécutable porte 0.0.0.0) ; à version égale, l'ordre de recherche.

Sécurité (relecture du 2026-12-17) : C:\\ampr-ng hérite des droits de C:\\ (« Utilisateurs authentifiés » :
modification) ; n'importe quel compte du poste peut y remplacer l'outil, que la sonde lance souvent sous SYSTEM. D'où :
chaque .exe et .dll de la copie privée (dossier de SYNTRAF) doit porter une signature Authenticode valide de Microsoft,
sinon la copie est refusée et la source suivante essayée ; la configuration de la copie est écrite par SYNTRAF à partir
des seuls réglages connus de l'outil (ni codeBase, ni probing, ni chemin d'écriture venus d'ailleurs). Une source ne
se lance telle quelle, sans copie, que si elle est protégée (Program Files) ou choisie par l'administrateur
(GLOBAL.MNAT_PATH) : jamais C:\\ampr-ng.
La lecture repère les colonnes par mots-clés (CSV ou TSV) et ne prend que les lignes ajoutées pendant la passe ; un
taux (« rate », « ratio ») ≤ 1 sans « % » dans l'en-tête est converti en pourcentage.

Bibliothèque standard uniquement.
"""
import functools
import glob
import hashlib
import json
import logging
import os
import shutil
import statistics
import subprocess
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr

from lib import st_target_runners

log = logging.getLogger("syntraf." + __name__)

TOOL_NAME = "NetworkAssessmentTool.exe"
INSTALL_DIR = "Microsoft Teams Network Assessment Tool"
AMPR_NG_SUBDIR = ("ampr-ng", "_internal", "Outils")   # sous %SystemDrive% (install.bat d'AMPR-NG : C:\\ampr-ng)
RESULTS_GLOBS = ("*quality_check_results*.csv", "performance_results*.tsv")   # outil actuel, puis format ancien
KILL_MARGIN_S = 2.0
MEDIA_LIB = "NetworkAssessmentMediaLibApi.dll"   # seul fichier de l'outil qui porte un vrai numéro de version
DEFAULT_MEDIA_S = 300                            # MediaDuration de l'installation Microsoft
MARGIN_S = 180                                   # au-delà du flux : relais, ECS, écriture ; plafond = flux + marge
MIN_TIMEOUT_S = 600.0                            # plafond d'avant le paramètre DURATION_S, gardé comme minimum
WORK_DIR = None                                  # dossier des copies privées (None : <données SYNTRAF>/mnat)
COPY_MARK = ".syntraf_copy"                      # écrit en dernier : sans lui, la copie est incomplète
RESULTS_NAME = "quality_check_results.csv"
MAX_COPY_BYTES = 300 * 1024 * 1024               # au-delà, pas de copie (MNAT_PATH dans un gros dossier) ; ~40 Mo
KEEP_RESULTS = 50                                # fichiers de résultats gardés dans <données SYNTRAF>/mnat/results
COPY_IGNORE = shutil.ignore_patterns("Rapport*", "*.csv", "*.tsv", "*.log", "*.config*", COPY_MARK,
                                     "*.manifest", "*.local")   # redirection des DLL (manifeste, DotLocal)
ASM = "{urn:schemas-microsoft-com:asm.v1}"
# Réglages de l'outil repris de sa configuration d'origine (valeurs seulement) ; les autres sont écartés
KEEP_SETTINGS = ("Relay.FQDN", "Relay.IP", "Relay.EnableUDP", "Relay.EnableTCP", "Relay.UDPPort", "Relay.TCPPort",
                 "QoSUDPMarking", "MinimumSourcePort", "MaximumSourcePort", "httpstack.urls", "httpstack.ecsconfigs",
                 "Debug.media_logs_enabled", "TelemetryEnabled", "TenantId")
SIGNER = "Microsoft Corporation"                 # organisation (O=) exigée sur chaque .exe/.dll de la copie
DETECTED_MEDIA_S = None                          # durée de l'outil trouvé (register), pour le plafond d'une passe

# (champ, mots-clés tous présents dans l'en-tête en minuscules, sans espaces)
COLUMNS = (("LOSS_PCT", ("loss",)), ("RTT_MS", ("latency",)), ("RTT_MS", ("roundtrip",)),
           ("JITTER_MS", ("jitter",)), ("REORDER_PCT", ("reorder",)), ("PACKETS_SENT", ("sent",)),
           ("PACKETS_RECEIVED", ("received",)), ("relay", ("fqdn",)), ("relay", ("relay",)),
           ("relay", ("remoteip",)), ("public_ip", ("reflexive",)))
TEXT_FIELDS = ("relay", "public_ip")


def candidates():
    """Installations présentes, dans l'ordre de recherche : Microsoft (32 puis 64 bits), puis AMPR-NG."""
    bases = [os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
             os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, *AMPR_NG_SUBDIR)]
    found = {}
    for base in bases:
        if base:
            path = os.path.join(base, INSTALL_DIR, TOOL_NAME)
            if os.path.isfile(path):
                found.setdefault(os.path.normcase(os.path.normpath(path)), path)
    return list(found.values())


def _file_version(path):
    """Version (a, b, c, d) d'un fichier Windows, ou () si illisible."""
    if os.name != "nt" or not os.path.isfile(path):
        return ()
    try:
        import ctypes
        from ctypes import wintypes
        api = ctypes.WinDLL("version")
        api.GetFileVersionInfoSizeW.argtypes = (wintypes.LPCWSTR, wintypes.LPDWORD)
        api.GetFileVersionInfoW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
        api.VerQueryValueW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
                                       ctypes.POINTER(wintypes.UINT))
        size = api.GetFileVersionInfoSizeW(path, None)
        if not size:
            return ()
        buf = ctypes.create_string_buffer(size)
        if not api.GetFileVersionInfoW(path, 0, size, buf):
            return ()
        ptr, length = ctypes.c_void_p(), wintypes.UINT()
        if not api.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)) or length.value < 52:
            return ()
        info = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32 * 13)).contents   # VS_FIXEDFILEINFO
        if info[0] != 0xFEEF04BD:
            return ()
        return info[2] >> 16, info[2] & 0xFFFF, info[3] >> 16, info[3] & 0xFFFF
    except (OSError, AttributeError, ValueError):
        return ()


def tool_version(tool):
    """Version de l'outil : celle de sa bibliothèque média (l'exécutable porte 0.0.0.0), ou () si inconnue."""
    return _file_version(os.path.join(os.path.dirname(tool), MEDIA_LIB))


def _protected(path):
    """Dans Program Files (écriture réservée aux administrateurs) ?"""
    here = os.path.normcase(os.path.abspath(path))
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(var)
        if base and here.startswith(os.path.normcase(os.path.join(os.path.abspath(base), ""))):
            return True
    return False


def sources(configured=None):
    """[(outil, lancement direct permis)] dans l'ordre d'essai : MNAT_PATH seul s'il existe (choix de
    l'administrateur) ; sinon les installations trouvées (Windows), la plus récente d'abord (à version égale, l'ordre
    de candidates()). Lancement direct, sans copie vérifiée : seulement MNAT_PATH et Program Files."""
    if configured and os.path.isfile(configured):
        return [(configured, True)]
    if os.name != "nt":
        return []
    found = sorted(candidates(), key=tool_version, reverse=True)   # tri stable : ex aequo dans l'ordre de recherche
    return [(path, _protected(path)) for path in found]


def find_tool(configured=None):
    """Outil essayé en premier (voir sources()), ou None."""
    plan = sources(configured)
    return plan[0][0] if plan else None


def tool_settings(tool):
    """Réglages (appSettings) de <outil>.config ; {} si le fichier manque ou est illisible."""
    try:
        root = ET.parse(tool + ".config").getroot()
    except (OSError, ET.ParseError):
        return {}
    return {e.get("key"): (e.get("value") or "").strip() for e in root.iter("add") if e.get("key")}


def media_seconds(params, settings):
    """Durée du flux d'une passe : DURATION_S de la cible, sinon MediaDuration de l'outil, sinon 300 s."""
    for value in ((params or {}).get("DURATION_S"), settings.get("MediaDuration")):
        try:
            seconds = int(float(str(value).strip()))
        except (TypeError, ValueError):
            continue
        if seconds > 0:
            return seconds
    return DEFAULT_MEDIA_S


def work_dir():
    if WORK_DIR:
        return WORK_DIR
    from lib.st_global import DefaultValues
    return os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "mnat")


def _sha12(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:12]


def _signed_by_microsoft(subject):
    """Le sujet du certificat a-t-il exactement O=Microsoft Corporation (pas dans un autre champ) ?"""
    parts, current, quoted = [], "", False
    for char in subject:                          # virgules entre guillemets : dans la valeur, pas un séparateur
        if char == '"':
            quoted = not quoted
        if char == "," and not quoted:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return any(part.strip() == f"O={SIGNER}" for part in parts)


def _verify_signatures_impl(folder):
    """Lève OSError si un .exe ou .dll du dossier (ou le dossier sans exécutable) n'a pas de signature Authenticode
    valide de Microsoft. Windows seulement (ailleurs, l'outil n'existe pas)."""
    if os.name != "nt":
        return
    pe = [os.path.join(root, f) for root, _dirs, files in os.walk(folder) for f in files
          if f.lower().endswith((".exe", ".dll"))]
    if not pe:
        raise OSError("no executable to verify")
    script = ("Get-ChildItem -LiteralPath $env:SYNTRAF_MNAT_DIR -Recurse -File | "
              "Where-Object { $_.Extension -in '.exe','.dll' } | Get-AuthenticodeSignature | "
              "ForEach-Object { '{0}|{1}|{2}' -f $_.Status, $_.SignerCertificate.Subject, $_.Path }")
    shell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                         "powershell.exe")
    # PSModulePath d'un PowerShell 7 (pwsh) empêche Windows PowerShell de charger Microsoft.PowerShell.Security
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["SYNTRAF_MNAT_DIR"] = folder
    try:
        r = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                           timeout=180, env=env,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired as exc:
        raise OSError("signature check timed out") from exc
    lines = [line for line in r.stdout.decode("mbcs" if os.name == "nt" else "utf-8", "replace").splitlines()
             if line.strip()]
    if r.returncode != 0 or len(lines) != len(pe):
        raise OSError(f"signature check failed ({len(lines)}/{len(pe)} files, exit {r.returncode})")
    for line in lines:
        status, subject, path = (line.split("|", 2) + ["", ""])[:3]
        if status != "Valid" or not _signed_by_microsoft(subject):
            raise OSError(f"{os.path.basename(path)}: {status or 'unknown'}, not signed by Microsoft")


verify_signatures = _verify_signatures_impl


def prepare_copy(source):
    """Copie privée et vérifiée du dossier de l'outil (refaite si l'outil d'origine change, ou si la copie est
    abîmée) ; chemin de l'outil copié. Lève OSError si la copie est impossible ou refusée (signatures)."""
    digest = _sha12(source)
    version = ".".join(str(n) for n in tool_version(source)) or "0"
    base = work_dir()
    name = f"{version}-{digest}"
    target = os.path.join(base, name)
    tool = os.path.join(target, os.path.basename(source))
    try:
        intact = os.path.isfile(os.path.join(target, COPY_MARK)) and _sha12(tool) == digest
    except OSError:
        intact = False
    if not intact:
        total = 0
        for root, _dirs, files in os.walk(os.path.dirname(source), followlinks=True):
            total += sum(os.path.getsize(os.path.join(root, f)) for f in files)
            if total > MAX_COPY_BYTES:
                raise OSError(f"tool folder over {MAX_COPY_BYTES // 2**20} MB, not copied")
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(os.path.dirname(source), target, ignore=COPY_IGNORE)
        try:
            if _sha12(tool) != digest:
                raise OSError("tool changed during the copy")
            verify_signatures(target)
        except OSError:
            shutil.rmtree(target, ignore_errors=True)
            raise
        with open(os.path.join(target, COPY_MARK), "w", encoding="utf-8") as f:
            json.dump({"source": source, "version": version, "sha256": digest}, f)
        log.info("MNAT: private copy %s of %s", name, source)
    for entry in os.listdir(base):   # anciennes copies, interrompues ou non ; une copie en usage : la fois suivante
        path = os.path.join(base, entry)
        if entry not in (name, "results") and os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
    return tool


def _attrs(element, names):
    return "".join(f' {n}={quoteattr(element.get(n))}' for n in names if element.get(n) is not None)


def write_config(source, tool, seconds, results_dir):
    """Écrit <outil>.config de la copie : réglages connus de la configuration actuelle de l'outil d'origine (relais,
    protocoles, ports...), redirections d'assemblages (sans codeBase ni probing), durée du flux et dossiers imposés.
    Écrite par SYNTRAF et non réécrite : ElementTree change le xmlns d'assemblyBinding en ns0:, que .NET refuse, et
    un fichier d'origine modifiable par tous ne doit rien apporter d'autre que des valeurs."""
    try:
        root = ET.parse(source + ".config").getroot()   # encodage déclaré respecté (lecture en octets)
    except (OSError, ET.ParseError):
        root = ET.fromstring("<configuration/>")
    out = ['<?xml version="1.0" encoding="utf-8" ?>', "<configuration>"]
    runtime = root.find("startup/supportedRuntime")
    if runtime is not None:
        out.append(f"\t<startup>\n\t\t<supportedRuntime{_attrs(runtime, ('version', 'sku'))} />\n\t</startup>")
    redirects = []
    for dep in root.iterfind(f"runtime/{ASM}assemblyBinding/{ASM}dependentAssembly"):
        ident, redirect = dep.find(f"{ASM}assemblyIdentity"), dep.find(f"{ASM}bindingRedirect")
        if ident is not None and redirect is not None and ident.get("name"):
            redirects.append(f"\t\t\t<dependentAssembly>\n"
                             f"\t\t\t\t<assemblyIdentity{_attrs(ident, ('name', 'publicKeyToken', 'culture'))} />\n"
                             f"\t\t\t\t<bindingRedirect{_attrs(redirect, ('oldVersion', 'newVersion'))} />\n"
                             f"\t\t\t</dependentAssembly>")
    if redirects:
        out.append('\t<runtime>\n\t\t<assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">\n'
                   + "\n".join(redirects) + "\n\t\t</assemblyBinding>\n\t</runtime>")
    settings = {e.get("key"): e.get("value") or "" for e in root.iterfind("appSettings/add")
                if e.get("key") in KEEP_SETTINGS}
    settings.update({"MediaDuration": str(int(seconds)), "FullPathForResultsFiles": os.path.join(results_dir, ""),
                     "ResultsFileName": RESULTS_NAME, "OutputFileName": "service_connectivity_check_results.txt",
                     "httpstack.logpath": "connectivity.log"})   # chemins : ceux de la copie, jamais d'ailleurs
    out.append("\t<appSettings>")
    out += [f"\t\t<add key={quoteattr(k)} value={quoteattr(v)} />" for k, v in settings.items()]
    out += ["\t</appSettings>", "</configuration>", ""]
    tmp = tool + ".config.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    os.replace(tmp, tool + ".config")


def results_location(tool):
    """(dossier, motif) des résultats imposés par <outil>.config (FullPathForResultsFiles, ResultsFileName) ;
    None pour un réglage absent ou vide, ou si le fichier manque ou est illisible."""
    settings = tool_settings(tool)
    folder = settings.get("FullPathForResultsFiles")
    if folder:   # relatif : résolu par l'outil depuis son dossier de travail, celui de l'outil (run_mnat)
        folder = os.path.join(os.path.dirname(tool), os.path.expandvars(folder.replace("\\", os.sep)))
    name = settings.get("ResultsFileName")
    return folder or None, ("*" + glob.escape(name)) if name else None


def default_results_dirs(tool):
    """Dossiers où l'outil peut écrire ses résultats, selon le compte qui le lance."""
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    dirs = [os.path.join(os.environ.get("LOCALAPPDATA", ""), INSTALL_DIR)] if os.environ.get("LOCALAPPDATA") else []
    for sysdir in ("System32", "SysWOW64"):
        dirs.append(os.path.join(windir, sysdir, "config", "systemprofile", "AppData", "Local", INSTALL_DIR))
    dirs.append(os.path.dirname(tool))
    folder, _pattern = results_location(tool)
    if folder:
        dirs.append(folder)
    unique = {}
    for d in dirs:   # SYSTEM : « system32 » (LOCALAPPDATA) et « System32 » sont le même dossier sous Windows
        unique.setdefault(os.path.normcase(os.path.normpath(d)), d)
    return list(unique.values())


def _key(header):
    return "".join(header.lower().split())


def _number(text):
    try:
        return float(str(text).strip().rstrip("%").replace(",", "."))
    except ValueError:
        return None


def parse_results(text, header=None):
    """Lignes de résultats (une par passe de l'outil) : {LOSS_PCT, RTT_MS, JITTER_MS, REORDER_PCT, PACKETS_SENT,
    PACKETS_RECEIVED, relay}. header : ligne d'en-tête quand text ne contient que des lignes ajoutées."""
    lines = [line for line in text.splitlines() if line.strip()]
    if header is None:
        if not lines:
            return []
        header, lines = lines[0], lines[1:]
    sep = "\t" if "\t" in header else ","
    names = [_key(h) for h in header.split(sep)]
    mapping = {}
    for i, name in enumerate(names):
        for field, words in COLUMNS:
            if field not in mapping.values() and all(w in name for w in words):
                mapping[i] = field
                break
    rows = []
    for line in lines:
        cells = line.split(sep)
        row = {}
        for i, field in mapping.items():
            if i >= len(cells):
                continue
            if field in TEXT_FIELDS:
                row[field] = cells[i].strip()
                continue
            value = _number(cells[i])
            if value is None:
                continue
            if field in ("LOSS_PCT", "REORDER_PCT") and "%" not in names[i] and "pct" not in names[i] \
                    and "percent" not in names[i] and value <= 1:
                value *= 100.0                              # taux ou ratio : 0.002 = 0,2 %
            row[field] = round(value, 3)
        if any(k not in TEXT_FIELDS for k in row):
            rows.append(row)
    return rows


def _snapshot(dirs, patterns=RESULTS_GLOBS):
    """{fichier de résultats: taille} avant la passe."""
    out = {}
    for d in dirs:
        for path in (p for pattern in patterns for p in glob.glob(os.path.join(glob.escape(d), pattern))):
            try:
                out[path] = os.path.getsize(path)
            except OSError:
                pass
    return out


def _new_rows(dirs, before, patterns=RESULTS_GLOBS):
    rows = []
    for path, size in _snapshot(dirs, patterns).items():
        start = before.get(path, 0)
        if size <= start:
            continue
        try:
            with open(path, "rb") as f:
                header = f.readline().decode("utf-8-sig", "replace").rstrip("\r\n")
                f.seek(max(start, f.tell()))
                added = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        rows += parse_results(added, header=header)
    return rows


def _prune(folder):
    """Ne garde que les KEEP_RESULTS fichiers les plus récents du dossier de résultats de la copie."""
    try:
        files = [os.path.join(folder, n) for n in os.listdir(folder)]
        files = sorted((f for f in files if os.path.isfile(f)), key=os.path.getmtime, reverse=True)
    except OSError:
        return
    for path in files[KEEP_RESULTS:]:
        try:
            os.remove(path)
        except OSError:
            pass


def _choose(plan, params):
    """(outil à lancer, durée, dossier de résultats propre ou None, erreur) : la première source dont la copie
    réussit ; sinon la première source protégée, lancée telle quelle avec sa propre durée."""
    own = os.path.join(work_dir(), "results")
    errors = []
    for source, _direct in plan:
        try:
            run = prepare_copy(source)
            seconds = media_seconds(params, tool_settings(source))
            write_config(source, run, seconds, own)
            return run, seconds, own, None
        except (OSError, ValueError) as exc:
            log.warning("MNAT: private copy of %s refused: %s", source, exc)
            errors.append(str(exc))
    for source, direct in plan:
        if direct:
            return source, media_seconds({}, tool_settings(source)), None, None
    return None, None, None, f"MNAT copy refused: {errors[0]}"[:300]


def run_mnat(params, deadline_s, tool=None, results_dirs=None, sources=None):
    """Une passe /qualitycheck ; moyenne des lignes ajoutées (paquets : somme). sources : [(outil, lancement direct
    permis)] (register) ; tool : un outil seul, lancé tel quel si sa copie échoue."""
    try:
        plan = sources if sources is not None else ([(tool, True)] if tool else globals()["sources"]())
        if not plan:
            return {"FAILED": 1}, {"error": "MNAT not installed"}
        run, seconds, own, error = _choose(plan, params)
        if error:
            return {"FAILED": 1}, {"error": error}
        if results_dirs is not None:
            dirs = list(results_dirs)
        else:   # copie : son seul dossier (un MNAT lancé à la main en même temps n'est pas mélangé)
            dirs = [own] if own else default_results_dirs(run)
        folder, pattern = results_location(run)    # relus à chaque passe : AMPR-NG réécrit sa configuration
        if folder and folder not in dirs:
            dirs.append(folder)
        patterns = RESULTS_GLOBS + ((pattern,) if pattern and pattern not in RESULTS_GLOBS else ())
        before = _snapshot(dirs, patterns)
        try:
            code, out, _err = st_target_runners.run_killable(
                [run, "/qualitycheck"], max(deadline_s - time.monotonic() - KILL_MARGIN_S, 1.0),
                cwd=os.path.dirname(run) or None)
        except subprocess.TimeoutExpired:
            return {"FAILED": 1}, {"error": "MNAT did not finish in time"}
        rows = _new_rows(dirs, before, patterns)
        if own:
            _prune(own)
        if not rows:
            tail = (out or b"").decode("utf-8", "replace").strip().splitlines()[-1:] or [f"exit {code}"]
            return {"FAILED": 1}, {"error": f"No MNAT result written ({tail[0][:200]})"}
        fields = {}
        for key in ("LOSS_PCT", "RTT_MS", "JITTER_MS", "REORDER_PCT"):
            values = [row[key] for row in rows if key in row]
            if values:
                fields[key] = round(statistics.fmean(values), 3)
        for key in ("PACKETS_SENT", "PACKETS_RECEIVED"):
            values = [row[key] for row in rows if key in row]
            if values:
                fields[key] = int(sum(values))
        fields["FAILED"] = 0
        detail = {"media_s": seconds}
        relays = sorted({row["relay"] for row in rows if row.get("relay")})
        if relays:
            detail["relay"] = ", ".join(relays)
        public = sorted({row["public_ip"].rsplit(":", 1)[0] for row in rows if row.get("public_ip")})
        if public:
            detail["public_ip"] = ", ".join(public)   # adresse vue par le relais (sans le port source)
        return fields, detail
    except Exception as exc:  # noqa: BLE001 - une passe ratée ne doit jamais gêner la sonde
        return {"FAILED": 1}, {"error": f"{type(exc).__name__}: {exc}"[:300]}


def pass_timeout(params):
    """Plafond d'une passe, en secondes : durée du flux (cible, sinon outil détecté) + marge, 600 s au moins."""
    seconds = media_seconds(params, {"MediaDuration": DETECTED_MEDIA_S} if DETECTED_MEDIA_S else {})
    return max(MIN_TIMEOUT_S, float(seconds + MARGIN_S))


def register(configured=None):
    """Ajoute MNAT aux exécutants de la sonde si l'outil est présent (sinon le retire). True s'il est présent."""
    global DETECTED_MEDIA_S
    plan = sources(configured)
    DETECTED_MEDIA_S = media_seconds({}, tool_settings(plan[0][0])) if plan else None
    if plan:
        st_target_runners.RUNNERS["MNAT"] = functools.partial(run_mnat, sources=plan)
    else:
        st_target_runners.RUNNERS.pop("MNAT", None)
    return bool(plan)
