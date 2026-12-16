"""Paquets de sonde Windows pour la VM du lab : celui de l'arbre de travail (en cache) et celui de la dernière release.

Paquet de l'arbre : construit par packaging/build_packages.py (build("windows-x86_64", "probe")), mais écrit dans le
cache lab/.wincache/<empreinte>/ et jamais dans dist/ (qui garde les fichiers de la dernière publication). L'empreinte
couvre le code livré (st_release.source_digest) et ce qui fabrique le paquet (build_packages.py, templates/) : un
fichier livré qui change donne un autre paquet. Construction : Internet et Docker, quelques minutes.

Paquet de la dernière release : téléchargé par gh dans lab/.wincache/releases/<tag>/, empreinte vérifiée contre le
SHA256SUMS de la release.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from lablib import docker

ROOT = docker.LAB_DIR.parent
CACHE = docker.LAB_DIR / ".wincache"
TARGET = "windows-x86_64"
PACKAGING_INPUTS = ("packaging/build_packages.py", "packaging/templates")
BUILD_SCRIPT = """
import sys
from pathlib import Path
root, out = sys.argv[1:3]
sys.path[:0] = [root, root + "/packaging"]
import build_packages as bp
bp.DIST = Path(out)
print(bp.build("windows-x86_64", "probe", bp.DefaultValues.SYNTRAF_VERSION))
"""


def _st_release(root: Path):
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from lib import st_release
    return st_release


def tree_digest(root: Path = ROOT) -> str:
    root = Path(root)
    h = hashlib.sha256(_st_release(ROOT).source_digest(str(root), "full").encode())
    for entry in PACKAGING_INPUTS:
        p = root / entry
        files = sorted(f for f in (p.rglob("*") if p.is_dir() else [p]) if f.is_file())
        for f in files:
            h.update(f.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()


def _build(root: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-c", BUILD_SCRIPT, str(root), str(out)], cwd=str(root), check=True,
                   timeout=3600)


REQUIRED = ("install.ps1", "payload/ROLE", "payload/python.tar.gz", "payload/app/syntraf.py", "payload/bin/iperf3v.exe")
KEEP_TREE_PACKAGES = 2   # ~31 Mo chacun, un par commit (le disque C: s'est déjà rempli d'archives)


def _complete(zip_path: Path) -> bool:
    """Zip lisible qui contient ce qu'une installation exige (un échec de construction en laisse un à moitié écrit)."""
    try:
        with zipfile.ZipFile(zip_path) as z:
            names = {n.split("/", 1)[1] for n in z.namelist() if "/" in n}
    except (OSError, zipfile.BadZipFile):
        return False
    return all(r in names for r in REQUIRED)


def _found(directory: Path) -> Path | None:
    hits = sorted(directory.glob(f"syntraf-probe-*-{TARGET}.zip")) if directory.is_dir() else []
    return hits[-1] if hits and _complete(hits[-1]) else None


def _prune(keep: Path) -> None:
    """Ne garde que les KEEP_TREE_PACKAGES paquets d'arbre les plus récents (keep compris) ; releases/ intact."""
    entries = sorted((p for p in CACHE.iterdir() if p.is_dir() and p.name != "releases" and p != keep),
                     key=lambda p: p.stat().st_mtime, reverse=True)
    for old in entries[KEEP_TREE_PACKAGES - 1:]:
        shutil.rmtree(old, ignore_errors=True)


def probe_zip(root: Path = ROOT, build=_build) -> Path:
    """Zip de sonde Windows du code de root, construit une fois par empreinte. Construit à côté puis renommé : une
    construction interrompue ne laisse rien que le cache prendrait pour un paquet."""
    directory = CACHE / tree_digest(root)[:16]
    hit = _found(directory)
    if hit is None:
        work = CACHE / f".build-{directory.name}-{os.getpid()}"
        shutil.rmtree(work, ignore_errors=True)
        try:
            build(Path(root), work)
            if _found(work) is None:
                raise RuntimeError(f"aucun paquet Windows complet produit dans {work}")
            shutil.rmtree(directory, ignore_errors=True)
            work.rename(directory)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        hit = _found(directory)
    os.utime(directory)   # le plus récent utilisé : gardé par _prune
    _prune(directory)
    return hit


def _gh(args: list[str], timeout: float = 600) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", check=True,
                          timeout=timeout, cwd=str(ROOT)).stdout


def latest_tag() -> str:
    return _gh(["release", "view", "--json", "tagName", "-q", ".tagName"]).strip()


def _gh_download(tag: str, names: list[str], dest: Path) -> None:
    args = ["release", "download", tag, "--dir", str(dest), "--clobber"]
    for n in names:
        args += ["--pattern", n]
    _gh(args)


def previous_release_zip(tag: str | None = None, download=_gh_download) -> Path:
    """Zip de sonde Windows de la release tag (la dernière publiée par défaut), vérifié contre son SHA256SUMS."""
    tag = tag or latest_tag()
    name = f"syntraf-probe-{tag.lstrip('v')}-{TARGET}.zip"
    dest = CACHE / "releases" / tag
    dest.mkdir(parents=True, exist_ok=True)
    zip_path, sums = dest / name, dest / "SHA256SUMS"
    if not (zip_path.is_file() and sums.is_file()):
        download(tag, [name, "SHA256SUMS"], dest)
    expected = next((line.split()[0] for line in sums.read_text().splitlines()
                     if line.split() and line.split()[-1].lstrip("*") == name), None)
    actual = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    if expected != actual:
        zip_path.unlink(missing_ok=True)
        raise RuntimeError(f"{name} : empreinte {actual[:12]}… différente de SHA256SUMS ({(expected or '-')[:12]}…)")
    return zip_path


def tree_release_id(root: Path = ROOT) -> str:
    """Identifiant de release qu'annonce une sonde installée depuis le paquet de root (profil client)."""
    import re
    text = (Path(root) / "lib" / "st_global.py").read_text(encoding="utf-8")
    version = re.search(r'SYNTRAF_VERSION\s*=\s*"([^"]+)"', text).group(1)
    return _st_release(ROOT).release_id(str(root), version, "client")
