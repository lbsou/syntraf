#!/usr/bin/env python3
"""Construit les packages d'installation hors ligne de SYNTRAF : un pour le serveur, un pour les sondes, par plateforme.

    python packaging/build_packages.py                         # toutes les plateformes, les deux rôles
    python packaging/build_packages.py --targets linux-x86_64 --roles probe

Chaque archive (dist/syntraf-<rôle>-<version>-<plateforme>.tar.gz, .zip pour Windows) contient tout ce qu'il faut sur
une machine sans accès Internet : un Python portable (python-build-standalone), les dépendances de la plateforme en
wheels, le code (le même découpage que les releases de mise à jour : lib/st_release.py), iperf3v, et un script
d'installation qui crée le service (systemd, OpenRC, launchd, tâche planifiée Windows).

Le package serveur embarque aussi VictoriaMetrics et Grafana, déjà reliés : SYNTRAF écrit dans le VictoriaMetrics local,
qui lit aussi /metrics ; Grafana est provisionné avec la source de données et les tableaux de bord de SYNTRAF
(lib/st_grafana_dashboards.py). Mêmes versions que le lab (lab/config/lab.env).

iperf3v : les archives de la release IPERF3V_TAG du fork, vérifiées contre son SHA256SUMS. Linux : binaire statique
(musl), valable sur Debian, RHEL et Alpine ; Windows : l'exe et ses DLL ; le paquet macOS utilise l'iperf3 du système.
Le paquet du serveur porte aussi les bundles des trois plateformes (app/iperf3v/), qu'il livre à ses sondes, et la
release GitHub les joint avec leur manifeste signé (syntraf-iperf3v-<v>.json). La construction a besoin d'Internet
et de Docker (wheels musl) ; pas l'installation.

Licences des tiers : THIRD_PARTY_NOTICES.txt (à côté de README.txt, et installé avec le code dans app/) dit, pour
chaque composant, sa version, sa licence, où en est le texte (app/licenses/) et où en obtenir la source quand la
licence l'exige (Grafana : AGPL ; cygwin1.dll : LGPL ; Berkeley DB de Python : Sleepycat). Voir third_party_files().
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lib import st_release  # noqa: E402
from lib.st_global import DefaultValues  # noqa: E402

HERE = Path(__file__).resolve().parent
CACHE = HERE / "cache"
DIST = ROOT / "dist"
PY_VERSION, PY_BUILD = "3.14.11", "20261208"
IPERF3V_TAG = "v3.22.1-v6"  # v6 : notices des tiers et source de Cygwin ; v5 : deux correctifs d'ESnet ; hors d'ordre depuis v4
VM_VERSION, GRAFANA_VERSION = "v1.158.0", "13.4.0"

TARGETS = {
    "linux-x86_64": {"python": "x86_64-unknown-linux-gnu", "os": "linux", "iperf": "linux-static",
                     "vm": "linux-amd64", "grafana": "linux-amd64",
                     "platforms": ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64"],
                     # Sonde : glibc 2.17 (RHEL/CentOS 7) ; pip prend le premier tag qui convient, un wheel 2_28
                     # (cryptography) exigerait glibc 2.28. Le serveur reste en 2_28 : gevent n'a plus de wheel 2014.
                     "probe_platforms": ["manylinux2014_x86_64", "manylinux_2_17_x86_64"],
                     "glibc": {"probe": "2.17", "server": "2.28"}},
    "linux-musl-x86_64": {"python": "x86_64-unknown-linux-musl", "os": "linux", "iperf": "linux-static",
                          "vm": "linux-amd64", "grafana": "linux-amd64-musl",
                          "platforms": ["musllinux_1_2_x86_64", "musllinux_1_1_x86_64"]},
    "windows-x86_64": {"python": "x86_64-pc-windows-msvc", "os": "windows", "iperf": "windows",
                       "vm": "windows-amd64", "grafana": "windows-amd64",
                       "platforms": ["win_amd64"]},
    "macos-arm64": {"python": "aarch64-apple-darwin", "os": "macos", "iperf": None,  # "macos" avec iperf3v v3.22.1-v3
                    "vm": "darwin-arm64", "grafana": "darwin-arm64",
                    "platforms": ["macosx_11_0_arm64", "macosx_10_15_universal2", "macosx_10_9_universal2"]},
    # macOS Intel : pas de cible, cryptography (dépendance) ne publie plus de wheel x86_64 pour macOS
}
ROLES = {"server": {"profile": "full", "requirements": "requirements_server.txt"},
         "probe": {"profile": "client", "requirements": "requirements_client.txt"}}


def _move(src, dst, tries=40, delay=0.25):
    """Renommage d'un .part terminé, réessayé ~10 s : sous Windows, un antivirus qui lit les fichiers tout juste écrits
    fait refuser le renommage (WinError 5, PermissionError) quelques instants."""
    for left in range(tries - 1, -1, -1):
        try:
            return src.replace(dst) if src.is_file() else src.rename(dst)
        except PermissionError:
            if not left:
                raise
            time.sleep(delay)


def fetch(url, name):
    CACHE.mkdir(exist_ok=True)
    path = CACHE / name
    if not path.exists():
        print(f"  téléchargement : {url}")
        tmp = path.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=300) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        _move(tmp, path)
    return path


def python_archive(target):
    triple = TARGETS[target]["python"]
    name = f"cpython-{PY_VERSION}+{PY_BUILD}-{triple}-install_only_stripped.tar.gz"
    return fetch(f"https://github.com/astral-sh/python-build-standalone/releases/download/{PY_BUILD}/{name}", name)


def platforms_of(target, role):
    t = TARGETS[target]
    return t.get(f"{role}_platforms") or t["platforms"]


def _project(name):
    """Nom de projet normalisé (PEP 503) : « Flask », « influxdb_client » → « flask », « influxdb-client »."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_lines(path, seen=None):
    """Lignes utiles d'un fichier d'exigences, « -r fichier » suivis (dans le dépôt)."""
    seen = seen if seen is not None else set()
    if path in seen:
        return []
    seen.add(path)
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("-r "):
            out += _requirement_lines(path.parent / line[3:].strip(), seen)
        elif line:
            out.append(line)
    return out


def pinned(role):
    """{projet normalisé: version} des exigences « projet==version » du rôle."""
    found = {}
    for line in _requirement_lines(ROOT / ROLES[role]["requirements"]):
        name, sep, version = line.partition("==")
        if sep:
            found[_project(name.strip())] = version.split(";")[0].strip()
    return found


def missing_wheels(wheel_files, role):
    """Exigences épinglées sans leur roue (« projet==version ») : pip install --no-index les refuserait à
    l'installation. Nom de fichier d'une roue : projet-version-tags.whl."""
    have = {(_project(Path(w).name.split("-")[0]), Path(w).name.split("-")[1]) for w in wheel_files}
    return [f"{name}=={version}" for name, version in sorted(pinned(role).items()) if (name, version) not in have]


def wheels(target, role):
    """Wheels des dépendances pour la plateforme et le Python cibles (pip download, binaires seulement). Cache propre
    aux exigences : une exigence changée ne ressert pas les roues d'avant (0.45.387 : cryptography 51.0.1 exigé,
    roue 50.0.2 livrée, installation impossible)."""
    platforms = platforms_of(target, role)
    digest = hashlib.sha256("\n".join(_requirement_lines(ROOT / ROLES[role]["requirements"])).encode()).hexdigest()[:10]
    out = CACHE / "wheels" / f"{target}-{role}-{platforms[0]}-{digest}"  # plateforme ou exigences : nouveau cache
    if out.exists() and any(out.glob("*.whl")):
        return out
    out.mkdir(parents=True, exist_ok=True)
    if "musl" in target:  # pas de wheel musl publié pour tout (zope.interface) : pip wheel dans Alpine, même Python
        print(f"  wheels {target}/{role} (conteneur python:{PY_VERSION.rsplit('.', 1)[0]}-alpine)")
        script = ("set -e; apk add -q build-base libffi-dev >/dev/null; "
                  f"pip wheel --quiet --disable-pip-version-check -w /out -r /src/{ROLES[role]['requirements']}")
        subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT}:/src:ro", "-v", f"{out}:/out",
                        f"python:{PY_VERSION.rsplit('.', 1)[0]}-alpine", "sh", "-c", script], check=True,
                       env=dict(os.environ, MSYS_NO_PATHCONV="1"))
        return out
    cmd = [sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "--quiet", "--dest", str(out),
           "--only-binary=:all:", "--implementation", "cp", "--python-version", PY_VERSION.rsplit(".", 1)[0],
           "-r", str(ROOT / ROLES[role]["requirements"])]
    for p in platforms:
        cmd += ["--platform", p]
    print(f"  wheels {target}/{role}")
    subprocess.run(cmd, check=True, cwd=ROOT)
    return out


# Bundles iperf3v (un par plateforme) : livrés aux sondes par la mise à jour à distance (lib/st_iperf3_bundle.py).
# Tirés des archives de la release du fork, vérifiées contre son SHA256SUMS ; Linux aussi (statique musl construit
# par la CI du fork : plus de compilation locale). Contenu à plat : le binaire, ses DLL sous Windows, et ses notices
# de licence (BSD d'iperf3 : à reproduire avec tout binaire ; bibliothèques liées ou livrées avec lui).
BUNDLE_PLATFORMS = {"linux-x86_64": "tar.gz", "windows-x86_64": "zip", "macos-arm64": "tar.gz"}
# THIRD_PARTY_NOTICES.txt : dans les archives du fork depuis v3.22.1-v6 (OpenSSL, musl, Cygwin, zlib)
IPERF3V_NOTICES = ("LICENSE", "THIRD_PARTY_NOTICES.txt")
IPERF3V_NOTICES_REQUIRED = True  # depuis v3.22.1-v6 : une notice absente arrête la construction


def _bundle_members(platform, asset):
    """[(nom, octets)] utiles de l'archive du fork, à plat : le binaire (et les DLL sous Windows), ses notices."""
    if platform == "windows-x86_64":
        with zipfile.ZipFile(asset) as z:
            return sorted((Path(n).name, z.read(n)) for n in z.namelist()
                          if not n.endswith("/") and (n.lower().endswith((".exe", ".dll"))
                                                      or n.count("/") == 1 and Path(n).name in IPERF3V_NOTICES))
    with tarfile.open(asset) as z:
        files = [m for m in z.getmembers() if m.isfile()]
        binary = next(m for m in files if m.name.endswith("/bin/iperf3v"))
        notices = [m for m in files if m.name.count("/") == 1 and Path(m.name).name in IPERF3V_NOTICES]
        return sorted([("iperf3v", z.extractfile(binary).read())]
                      + [(Path(m.name).name, z.extractfile(m).read()) for m in notices])


def iperf3v_notices(platform):
    """[(nom, octets)] : les notices de licence du bundle iperf3v de la plateforme (LICENSE, THIRD_PARTY_NOTICES.txt)."""
    _, bundles = iperf3v_bundles()
    with tarfile.open(bundles[platform]) as t:
        return [(m.name, t.extractfile(m).read()) for m in t.getmembers() if m.name in IPERF3V_NOTICES]


def _write_bundle(path, files):
    """Archive reproductible (entrées triées, dates à 0, gzip sans date) : même empreinte à chaque construction."""
    import gzip
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid, info.uname, info.gname = len(data), 0, 0o755, 0, 0, "", ""
            tar.addfile(info, io.BytesIO(data))
    return path


def iperf3v_bundles():
    """(version iperf3v, {plateforme: chemin du bundle}) depuis la release IPERF3V_TAG du fork."""
    version = IPERF3V_TAG[1:]
    out = {}
    for platform, ext in BUNDLE_PLATFORMS.items():
        asset = iperf3v_asset(f"iperf3v-{version}-{platform}.{ext}")
        files = _bundle_members(platform, asset)
        missing = [n for n in IPERF3V_NOTICES if n not in dict(files)]
        if missing and IPERF3V_NOTICES_REQUIRED:
            sys.exit(f"{', '.join(missing)} absent de l'archive iperf3v {platform} ({IPERF3V_TAG}) : arrêt")
        if missing:
            print(f"ATTENTION : {', '.join(missing)} absent de l'archive iperf3v {platform} ({IPERF3V_TAG}) : "
                  f"notices de licence incomplètes (le fork les livre depuis v3.22.1-v6)")
        out[platform] = _write_bundle(CACHE / "bundles" / f"iperf3v-{version}-{platform}.tar.gz", files)
    return version, out


def bundle_index(version, bundles):
    return {"version": version, "bundles": {p: {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                                "size": path.stat().st_size} for p, path in sorted(bundles.items())}}


def bundle_payload():
    """[(chemin dans le paquet, octets)] : les bundles et leur index, rangés avec le code du serveur (app/iperf3v/)."""
    import json
    version, bundles = iperf3v_bundles()
    entries = [(f"payload/app/iperf3v/{path.name}", path.read_bytes()) for path in bundles.values()]
    index = json.dumps(bundle_index(version, bundles), indent=1, sort_keys=True).encode()
    return entries + [("payload/app/iperf3v/index.json", index)]


def iperf3v_linux_binary():
    """Binaire iperf3v Linux (statique) du paquet : celui du bundle linux-x86_64, le même que la sonde recevrait."""
    _, bundles = iperf3v_bundles()
    with tarfile.open(bundles["linux-x86_64"]) as t:
        return t.extractfile("iperf3v").read()


def publish_bundles(version, private_key):
    """Bundles joints à la release GitHub, avec leur manifeste signé à part (syntraf-iperf3v-<v>.json + .sig)."""
    import shutil as _shutil
    from lib import st_github_update
    iperf_version, bundles = iperf3v_bundles()
    for path in bundles.values():
        _shutil.copyfile(path, DIST / path.name)
    index = bundle_index(iperf_version, bundles)
    manifest = st_github_update.bundles_manifest_bytes({"syntraf_version": version, "iperf3v_version": iperf_version,
                                                        "bundles": index["bundles"]})
    (DIST / f"syntraf-iperf3v-{version}.json").write_bytes(manifest)
    (DIST / f"syntraf-iperf3v-{version}.json.sig").write_text(st_github_update.sign(manifest, private_key) + "\n",
                                                               encoding="ascii")


def iperf3v_asset(name):
    """Fichier de la release iperf3v, vérifié contre son SHA256SUMS (publié par le workflow de release)."""
    base = f"https://github.com/lbsou/iperf3v/releases/download/{IPERF3V_TAG}/"
    path = fetch(base + name, name)
    sums = fetch(base + "SHA256SUMS", f"iperf3v-{IPERF3V_TAG}-SHA256SUMS")
    expected = {line.split()[-1].lstrip("*"): line.split()[0]
                for line in sums.read_text(encoding="ascii").splitlines() if line.strip()}
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if expected.get(name) != actual:
        path.unlink(missing_ok=True)  # téléchargement suivant : depuis la source
        sys.exit(f"{name} : empreinte {actual[:12]}… absente de SHA256SUMS ou différente ({IPERF3V_TAG})")
    return path


def iperf3v_windows():
    return iperf3v_asset(f"iperf3v-{IPERF3V_TAG[1:]}-windows-x86_64.zip")


def iperf3v_macos():
    """Binaire macOS arm64 (OpenSSL lié statiquement, signé ad hoc), construit par la CI d'iperf3v sur macOS 15."""
    return iperf3v_asset(f"iperf3v-{IPERF3V_TAG[1:]}-macos-arm64.tar.gz")


def _verified(path, expected, source):
    """path si son empreinte est celle publiée (source) ; sinon il est retiré du cache et la construction s'arrête."""
    actual = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    if not expected or actual != expected.strip().lower():
        Path(path).unlink(missing_ok=True)  # construction suivante : retéléchargé depuis la source
        sys.exit(f"{Path(path).name} : empreinte {actual[:12]}… différente de celle publiée ({source}) : arrêt")
    return path


def victoriametrics(target):
    """Archive officielle de VictoriaMetrics (un seul binaire, statique), vérifiée contre son *_checksums.txt."""
    plat = TARGETS[target]["vm"]
    ext = "zip" if plat.startswith("windows") else "tar.gz"
    name = f"victoria-metrics-{plat}-{VM_VERSION}.{ext}"
    base = f"https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/{VM_VERSION}/"
    path = fetch(base + name, name)
    sums_name = f"victoria-metrics-{plat}-{VM_VERSION}_checksums.txt"
    sums = {line.split()[-1]: line.split()[0]
            for line in fetch(base + sums_name, sums_name).read_text(encoding="ascii").splitlines() if line.strip()}
    return _verified(path, sums.get(name), sums_name)


def grafana(target):
    """Archive officielle de Grafana OSS (un dossier grafana-<version>/ à la racine), vérifiée contre son .sha256."""
    plat = TARGETS[target]["grafana"]
    ext = "zip" if plat.startswith("windows") else "tar.gz"
    name = f"grafana-{GRAFANA_VERSION}.{plat}.{ext}"
    url = f"https://dl.grafana.com/oss/release/{name}"
    path = fetch(url, name)
    expected = fetch(url + ".sha256", name + ".sha256").read_text(encoding="ascii").split()
    return _verified(path, expected[0] if expected else None, name + ".sha256")


# ------------------------------------------------------------------------------------------- licences des tiers
PBS_RELEASE = "https://github.com/astral-sh/python-build-standalone/releases/download/{}/"
IPERF3V_PLATFORM = {"linux-static": "linux-x86_64", "windows": "windows-x86_64", "macos": "macos-arm64"}


def python_licenses(target):
    """{nom: octets} : licences de CPython et des bibliothèques liées au Python portable de la cible (OpenSSL, libffi,
    sqlite, Berkeley DB...). L'archive install_only n'a que celle de CPython ; les autres sont dans l'archive « full »
    de la même construction (debug : la plus petite, mêmes bibliothèques), vérifiée contre le SHA256SUMS de la
    release. Seul python/licenses/ en est gardé, en cache ; l'archive (40 Mio) est retirée."""
    triple = TARGETS[target]["python"]
    out = CACHE / "python-licenses" / f"{PY_VERSION}+{PY_BUILD}-{triple}"
    if not out.is_dir():
        name = f"cpython-{PY_VERSION}+{PY_BUILD}-{triple}-debug-full.tar.zst"
        base = PBS_RELEASE.format(PY_BUILD)
        path = fetch(base + name, name)
        sums = fetch(base + "SHA256SUMS", f"python-{PY_BUILD}-SHA256SUMS")
        expected = {line.split()[-1].lstrip("*"): line.split()[0]
                    for line in sums.read_text(encoding="ascii").splitlines() if line.strip()}
        _verified(path, expected.get(name), f"SHA256SUMS de python-build-standalone {PY_BUILD}")
        tmp = out.with_name(out.name + ".part")
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        for rel, data in _zst_members(path, "python/licenses/"):
            if rel and "/" not in rel:
                (tmp / rel).write_bytes(data)
        if not any(tmp.iterdir()):
            sys.exit(f"{name} : aucune licence sous python/licenses/")
        _move(tmp, out)
        path.unlink(missing_ok=True)
    return {f.name: f.read_bytes() for f in sorted(out.iterdir())}


def _zst_members(path, prefix):
    """[(chemin sous prefix, octets)] des fichiers d'une archive .tar.zst : tarfile si ce Python lit le zstd
    (compression.zstd, 3.14, selon sa construction), sinon l'outil zstd en flux."""
    def walk(t):
        return [(m.name[len(prefix):], t.extractfile(m).read()) for m in t
                if m.isfile() and m.name.startswith(prefix)]
    try:
        import compression.zstd  # noqa: F401
    except ImportError:
        if not shutil.which("zstd"):
            sys.exit(f"{Path(path).name} : ni compression.zstd dans ce Python ni l'outil zstd pour la lire")
        with subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as t:
                out = walk(t)
        if proc.returncode:
            sys.exit(f"{Path(path).name} : zstd -dc a échoué ({proc.returncode})")
        return out
    with tarfile.open(path, "r:zst") as t:
        return walk(t)


def victoriametrics_license():
    """Texte de la licence de VictoriaMetrics (Apache-2.0) : l'archive officielle n'a que l'exécutable."""
    url = f"https://raw.githubusercontent.com/VictoriaMetrics/VictoriaMetrics/{VM_VERSION}/LICENSE"
    return fetch(url, f"victoria-metrics-{VM_VERSION}-LICENSE").read_bytes()


def _wheel_names(wheel_files):
    """« Projet version » de chaque wheel (nom de fichier : projet-version-tags.whl)."""
    return sorted({" ".join(Path(w).name.split("-")[:2]) for w in wheel_files}, key=str.lower)


def third_party_files(target, role, wheel_files):
    """[(chemin relatif, octets)] : THIRD_PARTY_NOTICES.txt et les textes de licence (licenses/...) du package.

    Le texte dit, pour chaque composant tiers, sa version, sa licence, où en lire le texte, et où obtenir la source
    quand la licence le demande : Grafana (AGPL-3.0, §6 : source correspondant), cygwin1.dll (LGPL-3.0, source
    jointe à la release du fork), Berkeley DB de Python (Sleepycat, clause 3). Notices iperf3v : celles de chaque
    plateforme livrée (le paquet serveur porte les bundles des trois : licenses/iperf3v/<plateforme>/)."""
    import textwrap
    t = TARGETS[target]
    licenses = python_licenses(target)
    files = [(f"licenses/python/{n}", data) for n, data in licenses.items()]
    py = PY_VERSION.replace(".", "")
    libs = ", ".join(n[len("LICENSE."):-len(".txt")] for n in licenses if n != "LICENSE.cpython.txt")
    wrap = lambda text: textwrap.fill(text, 116, initial_indent="  ", subsequent_indent="  ",  # noqa: E731
                                 break_on_hyphens=False)
    windows = t["os"] == "windows"
    sections = [f"""Python {PY_VERSION} (python-build-standalone {PY_BUILD})
{wrap("License: Python Software Foundation License, licenses/python/LICENSE.cpython.txt. The libraries that "
      "python-build-standalone links into its builds are under their own licenses, in licenses/python/ "
      f"({libs}); not all of them are present on every platform."
      + (" Windows: vcruntime140.dll and vcruntime140_1.dll are the Microsoft Visual C++ runtime, redistributed "
         "under the Visual Studio redistribution terms; libtommath.dll (used by Tcl) is public domain." if windows
         else ""))}
  Source: CPython https://www.python.org/downloads/release/python-{py}/ ; build recipe, and the URL and digest of
  the exact source archive of every linked library (Berkeley DB included):
  https://github.com/astral-sh/python-build-standalone/blob/{PY_BUILD}/pythonbuild/downloads.py"""]
    sections.append(wrap("Python packages, installed from wheels: " + ", ".join(_wheel_names(wheel_files))
                         + ". Each package keeps its license in its *.dist-info directory under Python's "
                         "site-packages.").replace("  ", "", 1))
    platform = IPERF3V_PLATFORM.get(t["iperf"])
    platforms = list(BUNDLE_PLATFORMS) if role == "server" else [platform] if platform else []
    if platforms:
        release = f"https://github.com/lbsou/iperf3v/releases/tag/{IPERF3V_TAG}"
        notices = {plat: dict(iperf3v_notices(plat)) for plat in platforms}
        complete = all("THIRD_PARTY_NOTICES.txt" in n for n in notices.values())
        where = "licenses/iperf3v/<platform>/" if len(platforms) > 1 else f"licenses/iperf3v/{platforms[0]}/"
        text = f"""iperf3v {IPERF3V_TAG[1:]} (fork of ESnet iperf3)
  License: BSD-3-Clause (The Regents of the University of California, through Lawrence Berkeley National
  Laboratory), plus the notices of the code it includes (cJSON...): {where}LICENSE.
  Source: https://github.com/lbsou/iperf3v/tree/{IPERF3V_TAG} ; release: {release}"""
        if complete:
            text += "\n" + wrap(
                "Libraries linked into the binary or shipped with it (OpenSSL: Apache-2.0; Linux: musl, MIT; Windows: "
                f"the Cygwin DLL, LGPL-3.0, and zlib): {where}THIRD_PARTY_NOTICES.txt. Windows: the complete source "
                "code of the shipped cygwin1.dll is attached to the release above.")
        if role == "server":
            text += "\n" + wrap("The server also carries the iperf3v bundles it delivers to the probes (app/iperf3v/); "
                                "each bundle contains the notices of its platform.")
        sections.append(text)
        for plat, entries in notices.items():
            files += [(f"licenses/iperf3v/{plat}/{name}", data) for name, data in entries.items()]
    if role == "server":
        files.append(("licenses/victoriametrics/LICENSE", victoriametrics_license()))
        sections.append(f"""VictoriaMetrics {VM_VERSION} (single-node)
  License: Apache-2.0, licenses/victoriametrics/LICENSE. The Go modules compiled into the binary keep their
  licenses in the vendor/ directory of the source at that tag.
  Source: https://github.com/VictoriaMetrics/VictoriaMetrics/tree/{VM_VERSION}""")
        sections.append(f"""Grafana OSS {GRAFANA_VERSION}
  License: GNU Affero General Public License v3.0 (AGPL-3.0). The official archive is installed unmodified, with
  its LICENSE and NOTICE.md, in <prefix>/grafana/. SYNTRAF only provisions its configuration (a data source and
  dashboards) and talks to it over HTTP: it is a separate program.
  Corresponding Source: https://github.com/grafana/grafana/tree/v{GRAFANA_VERSION}
  (archive: https://github.com/grafana/grafana/archive/refs/tags/v{GRAFANA_VERSION}.tar.gz).
  Grafana is a trademark of Grafana Labs; SYNTRAF is not affiliated with Grafana Labs.""")
        sections.append("""Web interface libraries (Bootstrap, Bootswatch, jQuery, bootstrap-table, Cytoscape.js, Font Awesome
  Free...): MIT, CC BY 4.0 and SIL OFL 1.1. Versions, copyrights and license texts are in
  app/lib/webui/static/THIRD_PARTY_LICENSES.txt; each file also keeps its own license header.""")
    changes = (" except the Bootswatch theme of the web interface, whose Google Fonts import is removed (no "
               "external request)" if role == "server" else "")
    sections.append(textwrap.fill(
        "This notice describes the package as built. A remote update installs newer SYNTRAF code (and its Python "
        "packages) under <prefix>/releases/; the iperf3v bundles it delivers carry their own notices.", 116))
    head = f"""SYNTRAF {DefaultValues.SYNTRAF_VERSION} ({role}, {target}) - third-party software
{"=" * 80}

""" + textwrap.fill(
        "This package includes the third-party software listed below, redistributed under the terms of its license, "
        f"as published by its authors or distributors; SYNTRAF changes none of it{changes}. License texts are in the "
        "licenses/ directory (in this package: payload/app/licenses/; once installed: <prefix>/app/licenses/). "
        "Where a license requires it, the place to obtain the complete source code is given.", 116,
        break_on_hyphens=False) + "\n\n"
    notice = head + "\n\n".join(sections) + "\n"
    return [("THIRD_PARTY_NOTICES.txt", notice.encode("utf-8"))] + sorted(files)


# ------------------------------------------------------------------------------------------- versions embarquées
# Vérifiées à chaque construction (avertissement) ; la CI hebdomadaire (.github/workflows/bundle-versions.yml) monte
# celles dont la montée est automatique (--bump), construit et installe un package de test, puis ouvre une PR.
# Montée automatique : VictoriaMetrics (v1.x), Grafana dans la même version majeure, Python dans la même 3.x.
# Signalées seulement : une nouvelle majeure de Grafana (provisionnement des tableaux de bord à revalider) et
# iperf3v (notre fork : le binaire macOS dépend de sa release).

def _api(url):
    headers = {"User-Agent": "syntraf-build", "Accept": "application/vnd.github+json"}
    if os.environ.get("GH_TOKEN") and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"  # CI : limite d'appels plus large
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return json.loads(r.read())


def _semver(text):
    return tuple(int(n) for n in re.findall(r"\d+", str(text))[:3])


def _release_tags(api, repo):
    return [r["tag_name"] for r in api(f"https://api.github.com/repos/{repo}/releases?per_page=100")
            if not r.get("prerelease") and not r.get("draft")]


def latest_versions(api=_api):
    """{composant: {pinned, latest, auto, behind}} ; auto : la CI peut monter la version seule."""
    def entry(pinned, latest, auto, behind=None):
        return {"pinned": pinned, "latest": latest, "auto": auto,
                "behind": (_semver(latest) > _semver(pinned)) if behind is None else behind}

    out = {}
    vm = [t for t in _release_tags(api, "VictoriaMetrics/VictoriaMetrics") if re.fullmatch(r"v1\.\d+\.\d+", t)]
    out["victoriametrics"] = entry(VM_VERSION, max(vm, key=_semver), True)

    grafana_versions = [t[1:] for t in _release_tags(api, "grafana/grafana") if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    major = _semver(GRAFANA_VERSION)[0]
    same_major = [v for v in grafana_versions if _semver(v)[0] == major] or [GRAFANA_VERSION]
    out["grafana"] = entry(GRAFANA_VERSION, max(same_major, key=_semver), True)
    newest = max(grafana_versions, key=_semver)
    if _semver(newest)[0] > major:
        out["grafana-major"] = entry(GRAFANA_VERSION, newest, False)

    pbs = api("https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest")
    minor = PY_VERSION.rsplit(".", 1)[0]
    patches = {m.group(1) for a in pbs.get("assets", [])
               for m in [re.match(rf"cpython-({re.escape(minor)}\.\d+)\+", a["name"])] if m}
    if patches:
        best = max(patches, key=_semver)
        newer = (_semver(best), pbs["tag_name"]) > (_semver(PY_VERSION), PY_BUILD)
        out["python"] = entry(f"{PY_VERSION}+{PY_BUILD}", f"{best}+{pbs['tag_name']}", True, newer)

    tag = api("https://api.github.com/repos/lbsou/iperf3v/releases/latest")["tag_name"]
    out["iperf3v"] = entry(IPERF3V_TAG, tag, False, tag != IPERF3V_TAG and _semver(tag) >= _semver(IPERF3V_TAG))

    # Bibliothèque de l'interface (carte en direct) : version lue dans le fichier livré ; signalée seulement, une
    # nouvelle version change l'interface et se valide à la main (rendu de la carte)
    shipped = CYTOSCAPE.read_text(encoding="utf-8", errors="replace") if CYTOSCAPE.exists() else ""
    found = re.search(r'"(3\.\d+\.\d+)"', shipped)
    if found:
        out["cytoscape"] = entry(found.group(1), api("https://registry.npmjs.org/cytoscape/latest")["version"], False)
    return out


NAMES = {"victoriametrics": "VictoriaMetrics", "grafana": "Grafana", "grafana-major": "Grafana (majeure)",
         "python": "Python", "iperf3v": "iperf3v", "cytoscape": "Cytoscape (carte)"}
CYTOSCAPE = ROOT / "lib" / "webui" / "static" / "cytoscape-js" / "cytoscape.min.js"


def bump_text(text, versions):
    """(texte de build_packages.py avec les versions automatiques montées, [changements])"""
    changes = []
    vm, gr, py = versions.get("victoriametrics"), versions.get("grafana"), versions.get("python")
    new_vm = vm["latest"] if vm and vm["auto"] and vm["behind"] else VM_VERSION_IN(text)[0]
    new_gr = gr["latest"] if gr and gr["auto"] and gr["behind"] else VM_VERSION_IN(text)[1]
    for key, item in (("victoriametrics", vm), ("grafana", gr), ("python", py)):
        if item and item["auto"] and item["behind"]:
            changes.append(f"{NAMES[key]} {item['pinned']} → {item['latest']}")
    text = re.sub(r'^VM_VERSION, GRAFANA_VERSION = "[^"]*", "[^"]*"',
                  f'VM_VERSION, GRAFANA_VERSION = "{new_vm}", "{new_gr}"', text, count=1, flags=re.M)
    if py and py["auto"] and py["behind"]:
        version, build = py["latest"].split("+", 1)
        text = re.sub(r'^PY_VERSION, PY_BUILD = "[^"]*", "[^"]*"', f'PY_VERSION, PY_BUILD = "{version}", "{build}"',
                      text, count=1, flags=re.M)
    return text, changes


def VM_VERSION_IN(text):  # noqa: N802 - (VM_VERSION, GRAFANA_VERSION) tels qu'écrits dans text
    m = re.search(r'^VM_VERSION, GRAFANA_VERSION = "([^"]*)", "([^"]*)"', text, flags=re.M)
    return m.groups() if m else (VM_VERSION, GRAFANA_VERSION)


def report_versions(versions):
    """Lignes à afficher : un composant par ligne, « à jour » ou ce qui est disponible."""
    lines = []
    for key, v in versions.items():
        state = "à jour" if not v["behind"] else (
            f"{v['latest']} disponible" + ("" if v["auto"] else " (à valider à la main)"))
        lines.append(f"  {NAMES[key]:<18} {v['pinned']:<20} {state}")
    return lines


def dashboards():
    """[(nom de fichier, JSON)] : les tableaux de bord de SYNTRAF, tels que les génère le serveur."""
    from lib import st_grafana_dashboards
    return [(n, st_grafana_dashboards.file_bytes(d)) for n, d in st_grafana_dashboards.all_dashboards()]


def _commit_time():
    """Date des fichiers de l'archive : celle du dernier commit (reproductible), pas 1970 (tar s'en plaint)."""
    if os.environ.get("SOURCE_DATE_EPOCH"):
        return int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        return int(subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True, text=True,
                                  check=True).stdout.strip())
    except (OSError, ValueError, subprocess.CalledProcessError):
        return int(time.time())


MTIME = _commit_time()


class Archive:
    """tar.gz (modes Unix fixés ici : la construction peut se faire sous Windows) ou zip."""

    def __init__(self, path, top):
        self.top, self.zip = top, str(path).endswith(".zip")
        self.f = zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) if self.zip else tarfile.open(path, "w:gz")

    def add_bytes(self, rel, data, mode=0o644):
        name = f"{self.top}/{rel}"
        if self.zip:
            self.f.writestr(name, data)
            return
        info = tarfile.TarInfo(name)
        info.size, info.mode, info.mtime = len(data), mode, MTIME
        self.f.addfile(info, io.BytesIO(data))

    def add_file(self, rel, path, mode=0o644):
        data = Path(path).read_bytes()
        if rel.endswith(".sh"):  # construit sous Windows : jamais de CRLF dans un script shell
            data = data.replace(bytes([13, 10]), bytes([10]))
        if rel.endswith(".cmd"):  # construit sous Linux (CI) : cmd.exe veut du CRLF
            data = data.replace(bytes([13, 10]), bytes([10])).replace(bytes([10]), bytes([13, 10]))
        if rel.endswith(".ps1") and not data.startswith(b"\xef\xbb\xbf"):
            data = b"\xef\xbb\xbf" + data  # Windows PowerShell 5.1 lit un script sans BOM en ANSI (accents brisés)
        self.add_bytes(rel, data, mode)

    def close(self):
        self.f.close()


def build(target, role, version):
    t, r = TARGETS[target], ROLES[role]
    top = f"syntraf-{role}-{version}-{target}"
    ext = ".zip" if t["os"] == "windows" else ".tar.gz"
    DIST.mkdir(exist_ok=True)
    path = DIST / (top + ext)
    print(f"{path.name}")
    a = Archive(path, top)
    templates = HERE / "templates"
    if t["os"] == "windows":
        a.add_file("install.ps1", templates / "install.ps1")
        a.add_file("uninstall.ps1", templates / "uninstall.ps1")
        a.add_file("install.cmd", templates / "install.cmd")  # sans dépendre de la stratégie d'exécution
        a.add_file("uninstall.cmd", templates / "uninstall.cmd")
        if role == "probe":  # installation sans droits admin (install.ps1 -User) : lancé par pythonw.exe
            a.add_file("payload/syntraf-user.pyw", templates / "syntraf-user.pyw")
            # icône de la zone de notification (information seulement), lancée à l'ouverture de session
            a.add_file("payload/syntraf-tray.pyw", templates / "syntraf-tray.pyw")
    else:
        a.add_file("install.sh", templates / "install.sh", 0o755)
        a.add_file("uninstall.sh", templates / "uninstall.sh", 0o755)
    a.add_file("README.txt", templates / "README.txt")
    wheel_files = sorted(wheels(target, role).glob("*.whl"))
    missing = missing_wheels(wheel_files, role)
    if missing:
        sys.exit(f"roues absentes pour {target}/{role} : {', '.join(missing)} (pip install --no-index échouerait)")
    for name, data in third_party_files(target, role, wheel_files):  # licences des tiers : avec le code installé
        if name == "THIRD_PARTY_NOTICES.txt":
            a.add_bytes("THIRD_PARTY_NOTICES.txt", data)  # à côté de README.txt, lisible avant l'installation
        a.add_bytes(f"payload/app/{name}", data)
    a.add_bytes("payload/ROLE", f"{role}\n".encode())
    a.add_bytes("payload/VERSION", f"{version}\n".encode())
    a.add_bytes("payload/TARGET", f"{target}\n".encode())
    if t.get("glibc"):  # vérifiée par install.sh avant de rien installer
        a.add_bytes("payload/GLIBC_MIN", f"{t['glibc'][role]}\n".encode())
    a.add_file("payload/python.tar.gz", python_archive(target))
    for whl in wheel_files:
        a.add_file(f"payload/wheels/{whl.name}", whl)
    a.add_file("payload/requirements.txt", ROOT / r["requirements"])
    if role == "server":  # requirements_server.txt inclut requirements_client.txt (-r)
        a.add_file("payload/requirements_client.txt", ROOT / "requirements_client.txt")
    for rel in st_release._included(str(ROOT), r["profile"]):
        a.add_file(f"payload/app/{rel}", ROOT / rel, 0o755 if rel == "syntraf.py" else 0o644)
    # (serveur : la release « full » contient aussi docs/html, la documentation servie par l'interface)
    if role == "server":  # VictoriaMetrics + Grafana, reliés à l'installation
        ext = "zip" if t["os"] == "windows" else "tar.gz"
        a.add_file(f"payload/stack/victoria-metrics.{ext}", victoriametrics(target))
        a.add_file(f"payload/stack/grafana.{ext}", grafana(target))
        for name, data in dashboards():
            a.add_bytes(f"payload/grafana-dashboards/{name}", data)
        for name, data in bundle_payload():  # bundles iperf3v que le serveur distribue à ses sondes
            a.add_bytes(name, data)
    if t["iperf"] == "linux-static":
        a.add_bytes("payload/bin/iperf3v", iperf3v_linux_binary(), 0o755)
    elif t["iperf"] == "windows":
        with zipfile.ZipFile(iperf3v_windows()) as z:
            for n in z.namelist():
                if not n.endswith("/") and n.lower().endswith((".exe", ".dll")):
                    a.add_bytes(f"payload/bin/{Path(n).name}", z.read(n))
    elif t["iperf"] == "macos":
        with tarfile.open(iperf3v_macos()) as z:
            binary = next(m for m in z.getmembers() if m.isfile() and m.name.endswith("/bin/iperf3v"))
            a.add_bytes("payload/bin/iperf3v", z.extractfile(binary).read(), 0o755)
    a.close()
    record_sum(path)
    return path


def record_sum(path):
    """Ajoute l'empreinte de l'archive à dist/SHA256SUMS, en fins de ligne Unix : joint à la release, il doit passer
    « sha256sum -c » sous Linux même quand la construction se fait sous Windows."""
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    with open(DIST / "SHA256SUMS", "a", encoding="ascii", newline="\n") as f:
        f.write(f"{digest}  {Path(path).name}\n")


def server_release(version):
    """Release du code du serveur pour la mise à jour depuis GitHub (lib/st_github_update.py) : l'archive, son
    manifeste et la signature du manifeste par la clé du projet (tools/release_key.py). Sans clé : non signée, et
    les serveurs installés ne la proposeront pas."""
    import shutil as _shutil
    from lib import st_github_update
    info = st_release.build(str(ROOT), str(CACHE / "server-release"), version, "full")
    name = f"syntraf-server-code-{version}.tar.gz"  # sans « + » : GitHub renomme ces fichiers joints
    _shutil.copyfile(info["path"], DIST / name)
    manifest = st_github_update.manifest_bytes({"version": version, "id": info["id"], "file": name,
                                                "sha256": info["sha256"], "size": info["size"], "profile": "full"})
    (DIST / f"syntraf-release-{version}.json").write_bytes(manifest)
    sys.path.insert(0, str(ROOT / "tools"))
    import release_key
    if release_key.key_path().is_file():
        sig = st_github_update.sign(manifest, release_key.load_private())
        (DIST / f"syntraf-release-{version}.json.sig").write_text(sig + "\n", encoding="ascii")
        print(f"{name} : signée")
        publish_bundles(version, release_key.load_private())
        print(f"bundles iperf3v {IPERF3V_TAG[1:]} : signés (syntraf-iperf3v-{version}.json)")
    else:
        print(f"ATTENTION : {name} NON SIGNÉE (pas de clé {release_key.key_path()}) : les serveurs ne la proposeront pas")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--targets", nargs="*", default=list(TARGETS), choices=list(TARGETS))
    ap.add_argument("--roles", nargs="*", default=list(ROLES), choices=list(ROLES))
    ap.add_argument("--check-versions", action="store_true",
                    help="compare les versions embarquées aux dernières publiées (code 1 si une montée automatique attend)")
    ap.add_argument("--bump", action="store_true",
                    help="monte dans ce fichier les versions à montée automatique, affiche les changements")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):  # console Windows (cp1252) : « → » affiché « ? » au lieu de planter
        sys.stdout.reconfigure(errors="replace")
    if args.check_versions or args.bump:
        versions = latest_versions()
        print("\n".join(report_versions(versions)))
        pending = [k for k, v in versions.items() if v["auto"] and v["behind"]]
        if args.bump:
            with open(__file__, encoding="utf-8", newline="") as f:  # fins de ligne gardées telles quelles
                text, changes = bump_text(f.read(), versions)
            if changes:
                with open(__file__, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
            print("\n".join(f"- {c}" for c in changes) if changes else "rien à monter")
            return 0
        return 1 if pending else 0
    try:  # avertissement seulement : la construction reste possible hors ligne ou si GitHub limite les appels
        behind = [line for line in report_versions(latest_versions()) if "disponible" in line]
        if behind:
            print("ATTENTION : composants embarqués en retard (python packaging/build_packages.py --bump)\n"
                  + "\n".join(behind))
    except Exception as exc:  # noqa: BLE001
        print(f"versions embarquées non vérifiées ({type(exc).__name__}: {exc})")
    version = DefaultValues.SYNTRAF_VERSION
    if (DIST / "SHA256SUMS").exists():
        (DIST / "SHA256SUMS").unlink()
    for target in args.targets:
        for role in args.roles:
            p = build(target, role, version)
            print(f"  {p.stat().st_size // (1024 * 1024)} Mio")
    if "server" in args.roles:
        server_release(version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
