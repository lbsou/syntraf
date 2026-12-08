# Lanceur de la sonde SYNTRAF installée sans droits admin (install.ps1 -User) : le raccourci du dossier Démarrage
# lance « pythonw.exe syntraf-user.pyw <dossier data> -c <config.toml> -l <journaux> », sans fenêtre.
# Un raccourci ne sait pas poser de variable d'environnement : ce lanceur pose SYNTRAF_BASE_DIR (comme
# syntraf-service.cmd pour la tâche planifiée), se place dans le dossier data, puis exécute app\syntraf.py.
# pythonw.exe n'a ni stdout ni stderr : ils vont dans <journaux>\console.log.
import os
import runpy
import sys


def single_instance(data):
    """Verrou du dossier data, gardé ouvert tant que la sonde tourne (fichier non hérité par les enfants) ; None s'il
    est déjà pris : le raccourci relancé à la main ne crée pas un second superviseur."""
    f = open(os.path.join(data, "syntraf-user.lock"), "a+")
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    data, args = sys.argv[1], sys.argv[2:]
    lock = single_instance(data)
    if lock is None:
        return  # une sonde tourne déjà pour ce dossier
    if os.environ.get("SYNTRAF_TEST_NO_CONSOLE"):  # tests : comme sous pythonw.exe
        sys.stdout = sys.stderr = None
    if sys.stdout is None or sys.stderr is None:
        logs = args[args.index("-l") + 1] if "-l" in args[:-1] else data
        os.makedirs(logs, exist_ok=True)
        console = open(os.path.join(logs, "console.log"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stdout or console
        sys.stderr = sys.stderr or console
    os.environ["SYNTRAF_BASE_DIR"] = data
    os.chdir(data)
    app = os.path.join(here, "app", "syntraf.py")
    sys.argv = [app, *args]
    sys.path.insert(0, os.path.dirname(app))
    runpy.run_path(app, run_name="__main__")


if __name__ == "__main__":
    main()
