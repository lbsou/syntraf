"""Une sonde installée sans droits admin tourne dans la session ouverte de l'utilisateur (pythonw.exe, sans console) :
tout processus enfant lancé sans CREATE_NO_WINDOW y ouvrirait une fenêtre de console sur le bureau (iperf3, ping...).
Chaque appel à subprocess dans le code de SYNTRAF passe donc creationflags (0 hors Windows), ou **kwargs qui le porte."""
import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
CALLS = {"Popen", "run", "call", "check_call", "check_output"}
# Appels qui ne s'exécutent jamais sous Windows : (fichier, fonction englobante) -> raison
ALLOWED = {}


def _calls_without_flags(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []

    def visit(node, func):
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            if isinstance(child, ast.Call):
                f = child.func
                if (isinstance(f, ast.Attribute) and f.attr in CALLS and isinstance(f.value, ast.Name)
                        and f.value.id == "subprocess"):
                    keywords = {k.arg: k.value for k in child.keywords}
                    flags = keywords.get("creationflags")
                    # creationflags=<expression> doit nommer CREATE_NO_WINDOW ; une variable (flags) est vérifiée là
                    # où elle est définie ; None : **kwargs
                    named = flags is not None and all(isinstance(n, (ast.Name, ast.BinOp, ast.BitOr, ast.Load))
                                                      for n in ast.walk(flags))  # flags, flags | extra
                    ok = None in keywords or named or (flags is not None and "CREATE_NO_WINDOW" in ast.unparse(flags))
                    if not ok:
                        found.append((path.relative_to(ROOT).as_posix(), func, child.lineno))
            visit(child, name)

    visit(tree, "<module>")
    return found


def test_every_child_process_starts_without_a_console_window():
    files = [ROOT / "syntraf.py", *sorted((ROOT / "lib").glob("*.py"))]
    missing = [c for p in files for c in _calls_without_flags(p) if (c[0], c[1]) not in ALLOWED]
    assert not missing, "subprocess sans creationflags (fenêtre de console sous Windows) : " + ", ".join(
        f"{f}:{line} ({func})" for f, func, line in missing)


def test_supervisor_stops_a_windowless_child_through_the_stop_file(tmp_path, monkeypatch):
    """L'enfant est lancé sans console (CREATE_NO_WINDOW) : CTRL_BREAK ne l'atteint pas, même depuis un superviseur
    qui a une console ; sous Windows, le fichier d'arrêt est donc le premier moyen, pas le repli d'un OSError."""
    from lib import st_updater

    class Child:
        pid, signals = 4242, []

        def poll(self):
            return None

        def send_signal(self, sig):
            self.signals.append(sig)  # réussit sans effet : le cas d'un enfant sans console

        def wait(self, timeout=None):
            if not stop.exists():
                raise st_updater.subprocess.TimeoutExpired("child", timeout)
            return 0

    stop = tmp_path / ".stop.tmp"
    monkeypatch.setattr(st_updater.os, "name", "nt")
    monkeypatch.setattr(st_updater.signal, "CTRL_BREAK_EVENT", 1, raising=False)
    monkeypatch.setattr(st_updater.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("taskkill")))
    child = Child()
    st_updater._stop(child, timeout=1, stop_file=str(stop))
    assert stop.exists() and child.signals == []


def _hidden_flags(path):
    """Drapeaux passés indirectement : valeur d'une clé "creationflags" d'un dict (pour **kwargs), et affectation d'une
    variable donnée en creationflags=<nom> dans la même fonction ; chacune doit nommer CREATE_NO_WINDOW."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = []
    for func in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))] + [tree]:
        names = {k.value.id for n in ast.walk(func) if isinstance(n, ast.Call) for k in n.keywords
                 if k.arg == "creationflags" and isinstance(k.value, ast.Name)}
        for n in ast.walk(func):
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value == "creationflags" and "CREATE_NO_WINDOW" not in ast.unparse(v):
                        found.append(f"{path.relative_to(ROOT).as_posix()}:{n.lineno}")
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets):
                if "CREATE_NO_WINDOW" not in ast.unparse(n.value):
                    found.append(f"{path.relative_to(ROOT).as_posix()}:{n.lineno}")
    return sorted(set(found))


def test_flags_passed_through_a_dict_or_a_variable_hide_the_console_too():
    # relecture finale : run_killable (cibles IPERF3, MNAT) passait {"creationflags": CREATE_NEW_PROCESS_GROUP}
    files = [ROOT / "syntraf.py", *sorted((ROOT / "lib").glob("*.py"))]
    missing = [c for p in files for c in _hidden_flags(p)]
    assert not missing, "creationflags sans CREATE_NO_WINDOW : " + ", ".join(missing)


def test_the_windowless_child_keeps_the_supervisor_streams(monkeypatch, tmp_path):
    """Relecture finale : avec CREATE_NO_WINDOW et sans flux explicite, l'enfant reçoit une console cachée à lui et sa
    sortie est perdue (syntraf.py -h lancé dans un terminal n'affichait plus rien). Le superviseur lui passe ses flux."""
    import subprocess
    import sys
    sys.path.insert(0, str(ROOT))
    from lib import st_updater
    seen = []
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: seen.append(kw))
    monkeypatch.setattr(st_updater.os, "name", "nt")
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x8000000, raising=False)
    out, err = open(tmp_path / "o", "w"), open(tmp_path / "e", "w")
    fds = (out.fileno(), err.fileno())
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    st_updater._start(["x"], {})
    monkeypatch.setattr(sys, "stdout", None)  # pythonw sans lanceur : rien à passer
    st_updater._start(["x"], {})
    out.close(), err.close()
    assert (seen[0]["stdout"], seen[0]["stderr"]) == fds and seen[1]["stderr"] == fds[1]
    assert seen[0]["creationflags"] & 0x8000000 and seen[0]["creationflags"] & 0x200
    assert "stdout" in seen[0] and "stderr" in seen[0]
    assert "stdout" not in seen[1] and "stderr" in seen[1]
