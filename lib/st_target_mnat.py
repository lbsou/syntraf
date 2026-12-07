"""MNAT : le Microsoft Teams Network Assessment Tool, lancé par une sonde Windows (cible externe de type MNAT).

L'outil n'est jamais livré par SYNTRAF : il s'installe à part (téléchargement Microsoft). La sonde le cherche
(GLOBAL.MNAT_PATH de sa configuration, puis les dossiers d'installation habituels) et n'annonce le type MNAT au
serveur que si elle le trouve. Une passe lance « NetworkAssessmentTool.exe /qualitycheck » : l'outil fait passer
un flux de type audio par un relais Teams (allocation TURN avec ses propres identifiants, que SYNTRAF ne touche pas)
pendant environ 5 min et écrit un fichier <horodatage>_quality_check_results.csv par passe (une ligne toutes les ~8 s :
Timestamp-UTC, LossRate-%, AverageLatency-Ms, AverageJitter-Ms, Protocol, LocalIP, RemoteIP, ProxyUsed, ReflexiveIP),
dans %LOCALAPPDATA%\\Microsoft Teams Network Assessment Tool du compte qui le lance (vérifié le 2026-12-07 sur un poste
réel, compte utilisateur ; SYSTEM : config\\systemprofile, sous System32 ou SysWOW64 pour un exécutable 32 bits).
La lecture repère les colonnes par mots-clés (CSV ou TSV) et ne prend que les lignes ajoutées pendant la passe ; un
taux (« rate », « ratio ») ≤ 1 sans « % » dans l'en-tête est converti en pourcentage.

Bibliothèque standard uniquement.
"""
import functools
import glob
import os
import statistics
import subprocess
import time

from lib import st_target_runners

TOOL_NAME = "NetworkAssessmentTool.exe"
INSTALL_DIR = "Microsoft Teams Network Assessment Tool"
RESULTS_GLOBS = ("*quality_check_results*.csv", "performance_results*.tsv")   # outil actuel, puis format ancien
KILL_MARGIN_S = 2.0

# (champ, mots-clés tous présents dans l'en-tête en minuscules, sans espaces)
COLUMNS = (("LOSS_PCT", ("loss",)), ("RTT_MS", ("latency",)), ("RTT_MS", ("roundtrip",)),
           ("JITTER_MS", ("jitter",)), ("REORDER_PCT", ("reorder",)), ("PACKETS_SENT", ("sent",)),
           ("PACKETS_RECEIVED", ("received",)), ("relay", ("fqdn",)), ("relay", ("relay",)),
           ("relay", ("remoteip",)), ("public_ip", ("reflexive",)))
TEXT_FIELDS = ("relay", "public_ip")


def find_tool(configured=None):
    """Chemin de l'outil : celui configuré s'il existe, sinon les dossiers d'installation habituels (Windows)."""
    if configured and os.path.isfile(configured):
        return configured
    if os.name != "nt":
        return None
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base:
            path = os.path.join(base, INSTALL_DIR, TOOL_NAME)
            if os.path.isfile(path):
                return path
    return None


def default_results_dirs(tool):
    """Dossiers où l'outil peut écrire ses résultats, selon le compte qui le lance."""
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    dirs = [os.path.join(os.environ.get("LOCALAPPDATA", ""), INSTALL_DIR)] if os.environ.get("LOCALAPPDATA") else []
    for sysdir in ("System32", "SysWOW64"):
        dirs.append(os.path.join(windir, sysdir, "config", "systemprofile", "AppData", "Local", INSTALL_DIR))
    dirs.append(os.path.dirname(tool))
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


def _snapshot(dirs):
    """{fichier de résultats: taille} avant la passe."""
    out = {}
    for d in dirs:
        for path in (p for pattern in RESULTS_GLOBS for p in glob.glob(os.path.join(glob.escape(d), pattern))):
            try:
                out[path] = os.path.getsize(path)
            except OSError:
                pass
    return out


def _new_rows(dirs, before):
    rows = []
    for path, size in _snapshot(dirs).items():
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


def run_mnat(params, deadline_s, tool=None, results_dirs=None):
    """Une passe /qualitycheck ; moyenne des lignes ajoutées (paquets : somme)."""
    try:
        tool = tool or find_tool()
        if not tool:
            return {"FAILED": 1}, {"error": "MNAT not installed"}
        dirs = list(results_dirs) if results_dirs is not None else default_results_dirs(tool)
        before = _snapshot(dirs)
        try:
            code, out, _err = st_target_runners.run_killable(
                [tool, "/qualitycheck"], max(deadline_s - time.monotonic() - KILL_MARGIN_S, 1.0),
                cwd=os.path.dirname(tool) or None)
        except subprocess.TimeoutExpired:
            return {"FAILED": 1}, {"error": "MNAT did not finish in time"}
        rows = _new_rows(dirs, before)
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
        detail = {}
        relays = sorted({row["relay"] for row in rows if row.get("relay")})
        if relays:
            detail["relay"] = ", ".join(relays)
        public = sorted({row["public_ip"].rsplit(":", 1)[0] for row in rows if row.get("public_ip")})
        if public:
            detail["public_ip"] = ", ".join(public)   # adresse vue par le relais (sans le port source)
        return fields, detail
    except Exception as exc:  # noqa: BLE001 - une passe ratée ne doit jamais gêner la sonde
        return {"FAILED": 1}, {"error": f"{type(exc).__name__}: {exc}"[:300]}


def register(configured=None):
    """Ajoute MNAT aux exécutants de la sonde si l'outil est présent (sinon le retire). True s'il est présent."""
    tool = find_tool(configured)
    if tool:
        st_target_runners.RUNNERS["MNAT"] = functools.partial(run_mnat, tool=tool)
    else:
        st_target_runners.RUNNERS.pop("MNAT", None)
    return tool is not None
