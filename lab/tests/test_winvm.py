"""winvm : pilotage de la VM Windows du lab par SSH (PowerShell encodé, scp, horloge, état de la sonde)."""
import base64
import json
import socket
import subprocess

import pytest

from lablib import topology, winvm


def fake_run(monkeypatch, stdout="", returncode=0, stderr=""):
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)

    monkeypatch.setattr(winvm.subprocess, "run", run)
    return calls


def test_encode_ps_roundtrip():
    script = "Write-Output 'été \"ok\"'; $x = 1"
    assert base64.b64decode(winvm.encode_ps(script)).decode("utf-16-le") == script


def test_run_builds_batch_ssh_command(monkeypatch):
    calls = fake_run(monkeypatch, stdout="ok")
    winvm.run("Get-Date")
    argv = calls[0]
    assert argv[0] == "ssh" and "BatchMode=yes" in argv and "-i" in argv
    assert f"lb@{topology.WIN_VM_IP}" in argv and "-EncodedCommand" in argv
    assert "Get-Date" in base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")


def test_ps_raises_with_stderr_on_failure(monkeypatch):
    fake_run(monkeypatch, returncode=1, stderr="Accès refusé")
    with pytest.raises(winvm.WinVMError, match="Accès refusé"):
        winvm.ps("Remove-Item C:\\x")


def test_ps_turns_a_timeout_into_winvm_error(monkeypatch):
    def run(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
    monkeypatch.setattr(winvm.subprocess, "run", run)
    with pytest.raises(winvm.WinVMError, match="délai"):
        winvm.ps("Start-Sleep 999", timeout=1)


class Clock:
    """Horloge et sommeil simulés : sleep fait avancer le temps."""

    def __init__(self):
        self.now = 0.0

    def clock(self):
        return self.now

    def sleep(self, s):
        self.now += s


def test_wait_responsive_waits_until_powershell_answers(monkeypatch):
    c, answers = Clock(), [winvm.WinVMError("délai de 30 s dépassé"), winvm.WinVMError("délai"), "ok\n"]

    def ps(script, **kw):
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    monkeypatch.setattr(winvm, "ps", ps)
    winvm.wait_responsive(600, interval_s=5, sleep=c.sleep, clock=c.clock)
    assert answers == [] and c.now == 10


def test_wait_responsive_gives_up_at_the_limit_with_the_last_error(monkeypatch):
    c = Clock()

    def ps(script, **kw):
        raise winvm.WinVMError("délai de 30 s dépassé")
    monkeypatch.setattr(winvm, "ps", ps)
    with pytest.raises(winvm.WinVMError, match="ne répond pas.*délai de 30 s"):
        winvm.wait_responsive(60, interval_s=5, sleep=c.sleep, clock=c.clock)
    assert 55 <= c.now <= 60


def test_retry_retries_a_slow_vm_but_raises_when_it_never_answers():
    waits, calls = [], []

    def slow_then_ok():
        calls.append(1)
        if len(calls) < 3:
            raise winvm.WinVMError("lent")
        return 7
    assert winvm.retry(slow_then_ok, attempts=4, delay_s=2, sleep=waits.append) == 7 and waits == [2, 2]

    def never():
        raise winvm.WinVMError("injoignable")
    waits.clear()
    with pytest.raises(winvm.WinVMError, match="injoignable"):
        winvm.retry(never, attempts=3, delay_s=2, sleep=waits.append)
    assert waits == [2, 2]


def test_retry_does_not_hide_other_errors():
    with pytest.raises(ValueError):
        winvm.retry(lambda: (_ for _ in ()).throw(ValueError("x")), attempts=3, delay_s=0, sleep=lambda s: None)


def test_wait_responsive_probes_through_ssh(monkeypatch):
    calls = fake_run(monkeypatch, stdout="ok\r\n")
    winvm.wait_responsive(10, sleep=lambda s: None)
    assert len(calls) == 1 and "-EncodedCommand" in calls[0]


def test_reachable_false_on_refused_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # port libre, donc fermé
    assert not winvm.reachable(timeout=0.5, host="127.0.0.1", port=port)


def test_clock_skew_compares_with_the_end_of_the_call(monkeypatch):
    # PowerShell lit l'heure à la toute fin de l'appel (après connexion SSH et démarrage) : le milieu de l'aller-retour
    # avançait la VM d'environ 1,5 s (VM du lab, 2026-12-16)
    fake_run(monkeypatch, stdout="101500\r\n")  # heure de la VM en ms Unix
    monkeypatch.setattr(winvm.time, "time", lambda: 102.0)   # fin de l'appel
    assert winvm.clock_skew_s() == pytest.approx(-0.5)


def test_install_state_parses_json(monkeypatch):
    state = {"mode": "admin", "base": "C:\\Program Files\\SYNTRAF\\probe", "release": "r1", "version": "0.45.440",
             "task": "Running"}
    fake_run(monkeypatch, stdout=json.dumps(state) + "\r\n")
    assert winvm.install_state() == state


def test_ensure_user_account_is_idempotent(monkeypatch):
    scripts = []
    monkeypatch.setattr(winvm, "ps", lambda script, **kw: scripts.append(script) or "True")
    monkeypatch.setattr(winvm, "run_as_user", lambda script, **kw: scripts.append("JOB:" + script) or "")
    winvm.ensure_user_account()
    script = scripts[0]
    assert "Get-LocalUser -Name 'syntraf_user'" in script          # créé une seule fois
    assert "S-1-5-32-545" in script                                # groupe Utilisateurs, quelle que soit la langue
    assert "S-1-5-32-544" not in script.split("SeBatchLogonRight")[0]  # jamais administrateur
    assert "SeBatchLogonRight" in script                           # session « batch » : la tâche de run_as_user démarre
    assert not any(s.startswith("JOB:") for s in scripts)          # compte existant, profil présent : rien à ouvrir


def test_run_as_user_cleans_up_task_and_password(monkeypatch):
    scripts = []
    monkeypatch.setattr(winvm, "ps", lambda script, **kw: scripts.append(script) or "sortie")
    assert winvm.run_as_user("Write-Output 42") == "sortie"
    script = scripts[0]
    after_finally = script[script.index("} finally {"):]
    assert "Unregister-ScheduledTask" in after_finally and "Set-LocalUser" in after_finally  # même en échec
    assert "-RunLevel Limited" in script
    assert "'Queued'" in script and "267011" in script                # attend la file, dit si la tâche n'a pas démarré
    encoded = script.split("FromBase64String('")[1].split("'")[0]
    assert "Write-Output 42" in base64.b64decode(encoded).decode("utf-8")


def test_run_as_user_never_creates_the_profile_folder_and_leaves_no_job(monkeypatch):
    # relecture finale : créer C:\Users\<compte>\... en administrateur avant la première session détourne le profil
    # (Windows prend alors C:\Users\<compte>.<poste>) ; job.ps1 restait dans la VM avec le jeton du lab
    scripts = []
    monkeypatch.setattr(winvm, "ps", lambda script, **kw: scripts.append(script) or "")
    winvm.run_as_user("whoami")
    script = scripts[0]
    dir_line = next(l for l in script.splitlines() if l.startswith("$dir = "))
    assert "\\Users\\" not in dir_line and dir_line.startswith("$dir = 'C:\\SYNTRAF-tests\\")
    assert "icacls" in script                                     # le compte écrit sa sortie dans ce dossier
    after_finally = script[script.index("} finally {"):]
    assert "Remove-Item" in after_finally and "$job" in after_finally


def test_lab_passwords_come_from_a_cryptographic_generator():
    assert "Get-Random" not in winvm.NEW_PASSWORD_PS
    assert "RandomNumberGenerator" in winvm.NEW_PASSWORD_PS


def test_ensure_reference_reinstalls_a_probe_running_a_pushed_release(monkeypatch):
    # relecture finale : après w3, la base vient du paquet publié précédent (ancien lanceur, ancien superviseur) et
    # seule la release poussée par le serveur porte le code de l'arbre : même identifiant, mais pas la référence
    from lablib import winpkg
    monkeypatch.setattr(winpkg, "tree_release_id", lambda root=None: "0.45.9+abc")
    monkeypatch.setattr(winvm, "wait_connected", lambda api, **kw: {"release": "0.45.9+abc"})
    restored = []
    monkeypatch.setattr(winvm, "restore_reference", lambda api, log=print: restored.append(1) or {"release": "r"})
    state = {"mode": "admin", "task": "Running", "release": "0.45.9+abc"}
    monkeypatch.setattr(winvm, "install_state", lambda: dict(state))
    winvm.ensure_reference(object())
    assert restored == [1]
    state["release"] = None                                       # base installée par le paquet de l'arbre
    winvm.ensure_reference(object())
    assert restored == [1]
