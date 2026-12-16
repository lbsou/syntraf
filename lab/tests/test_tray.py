"""Icône de la sonde dans la zone de notification (packaging/templates/syntraf-tray.pyw) : ce qu'elle affiche à partir
de status.json (lib/st_probe_status.py). La partie Win32 (ctypes) n'est pas exécutée ici ; seule la logique l'est."""
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import shutil
import re
import struct
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

TRAY = Path(__file__).resolve().parents[2] / "packaging" / "templates" / "syntraf-tray.pyw"


@pytest.fixture(scope="module")
def tray():
    loader = SourceFileLoader("syntraf_tray", str(TRAY))
    spec = importlib.util.spec_from_loader("syntraf_tray", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


NOW = 1_800_000_000.0


def status(**kw):
    s = {"format": 1, "uid": "SITE-A", "server": "10.0.0.5:6531", "version": "0.45.330", "pid": 42,
         "started_at": NOW - 3600, "updated_at": NOW - 2, "refresh_s": 10, "state": "connected",
         "state_since": NOW - 1800, "problem": None, "flows": {"sent": 4, "received": 3}, "backlog": 0,
         "delivered_at": NOW - 5}
    s.update(kw)
    return s


def test_a_connected_probe_that_measures_is_green(tray):
    v = tray.view(status(), NOW, "en")
    assert v["level"] == "green"
    assert v["tip"] == "SYNTRAF probe SITE-A: connected, 7 flows measured"
    assert "Server: 10.0.0.5:6531" in v["lines"] and "Version: 0.45.330" in v["lines"]
    assert "Flows measured: 4 sent, 3 received" in v["lines"]


def test_the_french_view(tray):
    v = tray.view(status(), NOW, "fr")
    assert v["tip"] == "Sonde SYNTRAF SITE-A : connectée, 7 flux mesurés"
    assert "Serveur : 10.0.0.5:6531" in v["lines"]


def test_a_connected_probe_without_any_flow_is_orange(tray):
    v = tray.view(status(flows={"sent": 0, "received": 0}), NOW, "en")
    assert v["level"] == "orange"
    assert v["tip"] == "SYNTRAF probe SITE-A: connected, no flow measured (paused, or in no mesh group)"


def test_a_short_disconnection_is_orange_then_red(tray):
    v = tray.view(status(state="disconnected", state_since=NOW - 60, problem="connection lost"), NOW, "en")
    assert v["level"] == "orange" and v["tip"] == "SYNTRAF probe SITE-A: reconnecting"
    v = tray.view(status(state="disconnected", state_since=NOW - 121, problem="server 10.0.0.5:6531 unreachable: timed out"),
                  NOW, "en")
    assert v["level"] == "red" and v["tip"].startswith("SYNTRAF probe SITE-A: disconnected for 2 min")
    assert "Problem: server 10.0.0.5:6531 unreachable: timed out" in v["lines"]


def test_a_refused_probe_is_red_with_the_reason(tray):
    v = tray.view(status(state="refused", state_since=NOW - 10,
                         problem="waiting for an administrator to approve this probe on the server"), NOW, "en")
    assert v["level"] == "red"
    assert v["tip"] == "SYNTRAF probe SITE-A: refused by the server"
    assert "Problem: waiting for an administrator to approve this probe on the server" in v["lines"]


def test_a_starting_probe_is_orange(tray):
    v = tray.view(status(state="connecting", state_since=NOW - 3), NOW, "en")
    assert v["level"] == "orange" and v["tip"] == "SYNTRAF probe SITE-A: connecting to the server"


def test_no_file_or_a_stale_file_is_grey(tray):
    assert tray.view(None, NOW, "en")["level"] == "grey"
    assert tray.view(None, NOW, "en")["tip"] == "SYNTRAF probe: not running"
    fresh = status(updated_at=NOW - 35, refresh_s=10)   # 3 rythmes + 5 s : encore vivante
    assert tray.view(fresh, NOW, "en")["level"] == "green"
    stale = status(updated_at=NOW - 36, refresh_s=10)
    v = tray.view(stale, NOW, "en")
    assert v["level"] == "grey" and v["tip"] == "SYNTRAF probe SITE-A: not responding"
    slow = status(updated_at=NOW - 180, refresh_s=60)   # chien de garde réglé à 60 s
    assert tray.view(slow, NOW, "en")["level"] == "green"


def test_a_backlog_is_shown(tray):
    v = tray.view(status(backlog=1234), NOW, "en")
    assert "Measurements waiting to be sent: 1234" in v["lines"]
    assert not any(line.startswith("Measurements waiting") for line in tray.view(status(), NOW, "en")["lines"])


def test_the_tip_fits_the_windows_limit(tray):
    v = tray.view(status(uid="X" * 200, state="disconnected", state_since=NOW - 9999, problem="p" * 500), NOW, "en")
    assert len(v["tip"]) <= 127
    assert all(len(line) <= 200 for line in v["lines"])


def test_notifications_follow_the_changes(tray):
    green = tray.view(status(), NOW, "en")
    red = tray.view(status(state="disconnected", state_since=NOW - 200, problem="connection lost"), NOW, "en")
    grey = tray.view(None, NOW, "en")
    assert tray.notice(None, green, None, status(), "en") is None            # premier affichage : rien
    assert tray.notice(green, red, status(), status(state="disconnected", problem="connection lost"), "en") == (
        "SYNTRAF probe disconnected", "SITE-A: connection lost")
    assert tray.notice(red, green, status(), status(), "en") == ("SYNTRAF probe connected again", "SITE-A")
    assert tray.notice(green, grey, status(), None, "en") == ("SYNTRAF probe stopped", "The probe is not running.")
    assert tray.notice(green, green, status(), status(version="0.45.331"), "en") == (
        "SYNTRAF probe updated", "SITE-A now runs version 0.45.331")
    orange = tray.view(status(state="disconnected", state_since=NOW - 30), NOW, "en")
    assert tray.notice(green, orange, status(), status(), "en") is None       # brève reconnexion : pas de bruit


def test_load_reads_only_a_valid_status(tray, tmp_path):
    p = tmp_path / "status.json"
    assert tray.load(p) is None
    p.write_text("{not json", encoding="utf-8")
    assert tray.load(p) is None
    p.write_text(json.dumps({"format": 2}), encoding="utf-8")
    assert tray.load(p) is None
    p.write_text(json.dumps(status()), encoding="utf-8")
    assert tray.load(p)["uid"] == "SITE-A"
    p.write_text(json.dumps(["x"]), encoding="utf-8")
    assert tray.load(p) is None


def test_an_icon_image_is_a_32_bit_16_by_16_bitmap(tray):
    data = tray.icon_image((0x2e, 0xa0, 0x43))
    header = struct.unpack("<IiiHHIIiiII", data[:40])
    assert header[:5] == (40, 16, 32, 1, 32)                 # hauteur doublée : image + masque
    assert len(data) == 40 + 16 * 16 * 4 + 16 * 4           # pixels BGRA + masque 1 bit (lignes de 4 octets)
    centre = 40 + (8 * 16 + 8) * 4
    assert data[centre:centre + 4] == bytes((0x43, 0xa0, 0x2e, 0xff))
    assert data[40:44][3] == 0                               # coin : transparent


def test_the_language_follows_windows(tray):
    assert tray.language(0x040C) == "fr" and tray.language(0x0C0C) == "fr"
    assert tray.language(0x0409) == "en" and tray.language(0) == "en"


def test_every_text_has_both_languages(tray):
    assert set(tray.TEXT["en"]) == set(tray.TEXT["fr"])


# ------------------------------------------------------------------------------------------------- installation

TEMPLATES = TRAY.parent


def test_install_puts_the_icon_in_the_startup_folder():
    s = (TEMPLATES / "install.ps1").read_text(encoding="utf-8")
    assert 'Copy-Item "$here\payload\syntraf-tray.pyw" (Join-Path $Prefix "syntraf-tray.pyw") -Force' in s
    # mode utilisateur : le dossier Démarrage de l'utilisateur ; service : celui de tous les utilisateurs
    # (Get-UserStartup : repli quand Windows ne donne pas le dossier, B406)
    assert '$startup = if ($userMode) { (Get-UserStartup) } else { [Environment]::GetFolderPath("CommonStartup") }' in s
    assert '"SYNTRAF probe tray.lnk"' in s
    # le fichier d'état est dans le dossier des données de la sonde supervisée : <préfixe>\app
    # (lib/st_global.py : SYNTRAF_DATA_DIR = SYNTRAF_BASE_DIR posé par le superviseur), pas dans data
    assert '"`"$Prefix\\syntraf-tray.pyw`" `"$Prefix\\app\\status.json`" `"$logDir`""' in s
    assert 'if ($role -eq "probe" -and -not $NoService)' in s
    # lancée tout de suite, sans élévation (par l'Explorateur), pas avec le jeton administrateur de l'installation
    assert 'Start-Process -FilePath "explorer.exe" -ArgumentList "`"$trayLnk`""' in s


def test_uninstall_removes_the_icon():
    s = (TEMPLATES / "uninstall.ps1").read_text(encoding="utf-8")
    assert '"SYNTRAF probe tray.lnk"' in s and 'GetFolderPath("CommonStartup")' in s
    # l'icône tourne par pythonw.exe du préfixe : arrêtée avec les autres processus du préfixe
    assert 'Where-Object { Test-UnderPrefix $_.ExecutablePath }' in s


def test_the_windows_probe_zip_ships_the_icon():
    src = (TEMPLATES.parent / "build_packages.py").read_text(encoding="utf-8")
    assert 'a.add_file("payload/syntraf-tray.pyw", templates / "syntraf-tray.pyw")' in src


# ------------------------------------------------------------------------- relecture opus (audit 6) : faux « arrêtée »

def write_status(path, **kw):
    path.write_text(json.dumps(status(**kw)), encoding="utf-8")


def test_a_failed_read_keeps_the_last_state_without_any_notification(tray, tmp_path, monkeypatch):
    """Sous Windows, l'icône qui ouvre le fichier pendant que la sonde le remplace reçoit PermissionError : load()
    rendait None, l'icône passait au gris (« arrêtée ») puis revenait au vert (« reconnectée »)."""
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t = tray.Tracker(p, "en")
    assert t.tick(NOW, 0.0) == (t.view, None) and t.view["level"] == "green"
    real = tray.load
    monkeypatch.setattr(tray, "load", lambda path: None)          # lecture ratée
    v, note = t.tick(NOW + 5, 5.0)
    assert v["level"] == "green" and note is None
    v, note = t.tick(NOW + 10, 10.0)
    assert v["level"] == "green" and note is None
    monkeypatch.setattr(tray, "load", real)
    write_status(p, updated_at=NOW + 15)
    v, note = t.tick(NOW + 15, 15.0)
    assert v["level"] == "green" and note is None


def test_a_file_that_stays_unreadable_ends_grey(tray, tmp_path, monkeypatch):
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    monkeypatch.setattr(tray, "load", lambda path: None)
    notes = [t.tick(NOW + 5 * i, 5.0 * i)[1] for i in range(1, tray.FAIL_LIMIT + 1)]
    assert t.view["level"] == "grey"
    assert notes[:-1] == [None] * (tray.FAIL_LIMIT - 1) and notes[-1][0] == "SYNTRAF probe stopped"


def test_no_file_at_start_is_grey_at_once(tray, tmp_path):
    t = tray.Tracker(tmp_path / "missing.json", "en")
    assert t.tick(NOW, 0.0)[0]["level"] == "grey"


def test_waking_up_from_sleep_does_not_announce_a_stop(tray, tmp_path):
    """Au réveil, l'icône lit d'abord un fichier vieux d'avant la veille : gris, « arrêtée », puis « reconnectée »."""
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    wake = NOW + 3600                                             # une heure de veille : horloge murale seulement
    v, note = t.tick(wake, 5.0)
    assert v["level"] == "grey" and note is None                  # fichier ancien : gris, mais rien d'annoncé
    write_status(p, updated_at=wake + 8)
    v, note = t.tick(wake + 10, 15.0)
    assert v["level"] == "green" and note is None                 # vert avant et après : rien à dire


def test_a_real_stop_after_waking_up_is_announced_once_the_quiet_period_is_over(tray, tmp_path):
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    wake = NOW + 3600
    notes = [t.tick(wake + 5 * i, 5.0 + 5 * i)[1] for i in range(0, 12)]   # la sonde n'écrit plus
    assert [n for n in notes if n] == [("SYNTRAF probe stopped", "The probe is not running.")]


def test_a_status_from_the_future_is_stale(tray):
    """Horloge reculée puis sonde arrêtée : updated_at reste dans le futur et l'icône restait sur le dernier état."""
    assert tray.view(status(updated_at=NOW + 36, refresh_s=10), NOW, "en")["level"] == "grey"
    assert tray.view(status(updated_at=NOW + 3, refresh_s=10), NOW, "en")["level"] == "green"


def test_menu_lines_escape_the_ampersand(tray):
    """Dans un menu Windows, « & » souligne la lettre suivante et disparaît : « R&D » devenait « RD »."""
    assert tray.menu_text("Problem: R&D network") == "Problem: R&&D network"


def test_the_error_log_stays_small(tray, tmp_path):
    log = tmp_path / "syntraf-tray.log"
    for _ in range(400):
        tray.append_log(log, "x" * 1000)
    assert log.stat().st_size <= tray.LOG_MAX_BYTES
    assert (tmp_path / "syntraf-tray.log.1").exists()


def test_one_icon_per_status_file(tray):
    """Deux installations (ancienne en mode utilisateur, nouvelle en service) : une icône chacune, pas une seule qui
    serait peut-être celle de l'installation périmée (grise pour toujours)."""
    a, b = tray.mutex_name(r"C:\Program Files\SYNTRAF\probe\app\status.json"), tray.mutex_name(r"C:\Users\x\app\status.json")
    assert a != b and a.startswith("Local\SYNTRAF-tray-")
    assert tray.mutex_name(r"C:\PROGRAM FILES\SYNTRAF\probe\app\status.json") == a


def test_the_icon_stops_when_asked_by_the_installer(tray, tmp_path):
    t = tray.Tracker(tmp_path / "status.json", "en", stop_file=tmp_path / "syntraf-tray.stop")
    assert not t.stop_requested()
    (tmp_path / "syntraf-tray.stop").write_text("4242 3f1c", encoding="utf-8")
    assert t.stop_requested()


@pytest.mark.parametrize("content", ["", "abc", str(os.getpid()), "4 services"])
def test_a_stop_file_present_before_the_icon_is_ignored(tray, tmp_path, content):
    """Audits 7 à 9 : un fichier d'arrêt laissé par une installation interrompue fermait l'icône à chaque ouverture
    de session (B281 : par l'âge du fichier, trompé par les horloges ; B282 : par le PID de l'installateur, repris
    par un autre processus). L'icône n'obéit plus qu'à un fichier qu'elle a vu apparaître ou changer."""
    stop = tmp_path / "syntraf-tray.stop"
    stop.write_text(content, encoding="utf-8")
    t = tray.Tracker(tmp_path / "status.json", "en", stop_file=stop)
    assert not t.stop_requested() and not t.stop_requested()


def test_a_new_install_over_a_stale_stop_file_is_obeyed(tray, tmp_path):
    stop = tmp_path / "syntraf-tray.stop"
    stop.write_text("111 ancien", encoding="utf-8")
    t = tray.Tracker(tmp_path / "status.json", "en", stop_file=stop)
    assert not t.stop_requested()
    stop.unlink()                                               # la nouvelle installation retire l'ancien…
    assert not t.stop_requested()
    stop.write_text("222 nouveau", encoding="utf-8")           # … puis pose le sien
    assert t.stop_requested()


def test_an_unreadable_stop_file_at_start_becomes_the_reference_once_readable(tray, tmp_path, monkeypatch):
    """Fichier en cours d'écriture au premier relevé : pas d'arrêt, et la référence est prise au relevé lisible
    suivant (le fichier vu au démarrage n'est pas obéi) ; un contenu nouveau ensuite l'est."""
    stop = tmp_path / "syntraf-tray.stop"
    stop.write_text("111 ancien", encoding="utf-8")
    t = tray.Tracker(tmp_path / "status.json", "en", stop_file=stop)
    real = open

    def busy(path, *a, **k):
        if str(path) == str(stop):
            raise PermissionError(13, "occupé", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr("builtins.open", busy)
    assert not t.stop_requested()
    monkeypatch.setattr("builtins.open", real)
    assert not t.stop_requested()
    stop.write_text("222 nouveau", encoding="utf-8")
    assert t.stop_requested()


def test_a_rewritten_stop_file_is_obeyed(tray, tmp_path):
    stop = tmp_path / "syntraf-tray.stop"
    stop.write_text("111 ancien", encoding="utf-8")
    t = tray.Tracker(tmp_path / "status.json", "en", stop_file=stop)
    assert not t.stop_requested()
    stop.write_text("222 nouveau", encoding="utf-8")
    assert t.stop_requested()


def test_the_stop_file_lives_beside_the_script(tray):
    assert tray.stop_file_path(r"C:\SYNTRAF\probe\syntraf-tray.pyw") == os.path.join(r"C:\SYNTRAF\probe", "syntraf-tray.stop")


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("first_ok", [False, True])
def test_a_grey_start_is_not_announced_as_a_return(tray, tmp_path, first_ok, lang):
    """Audit 7 : l'installation lance l'icône avant la sonde (fichier absent) : premier vert annoncé « connected
    again ». Idem à l'ouverture de session avec un fichier d'avant l'arrêt du poste. Audit 10 : en français aussi."""
    p = tmp_path / "status.json"
    if first_ok:
        write_status(p, updated_at=NOW - 3600)                    # fichier d'avant l'arrêt du poste
    t = tray.Tracker(p, lang)
    assert t.tick(NOW, 0.0) == (t.view, None) and t.view["level"] == "grey"
    write_status(p, updated_at=NOW + 4)
    v, note = t.tick(NOW + 5, 5.0)
    assert v["level"] == "green" and note is None
    # ensuite, un vrai arrêt est annoncé
    notes = [t.tick(NOW + 5 + 5 * i, 5.0 + 5 * i)[1] for i in range(1, 12)]
    assert [n for n in notes if n] == [(tray.TEXT[lang]["n_stopped"], tray.TEXT[lang]["line_not_running"])]


@pytest.mark.parametrize("state, title", [("refused", "SYNTRAF probe refused by the server"),
                                          ("disconnected", "SYNTRAF probe disconnected")])
def test_a_red_state_after_a_grey_start_is_still_announced(tray, tmp_path, state, title):
    """Audit 8 : B281 taisait toute première notification après un démarrage gris, refus compris (mauvais jeton à
    l'installation : personne n'était prévenu). Seul le faux « retour » est à taire."""
    p = tmp_path / "status.json"
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    write_status(p, updated_at=NOW + 4, state=state, state_since=NOW - 7200, problem="unknown token")
    v, note = t.tick(NOW + 5, 5.0)
    assert v["level"] == "red" and note is not None and note[0] == title


@pytest.mark.parametrize("first", ["connected", "connecting"])
def test_an_update_seen_after_a_grey_start_is_announced_either_way(tray, tmp_path, first):
    """Audit 9 : fichier périmé d'une ancienne version à l'ouverture de session ; la nouvelle version passée par
    l'orange était annoncée « mise à jour », passée directement au vert elle ne l'était pas."""
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW - 3600, version="0.45.300")
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    write_status(p, updated_at=NOW + 4, version="0.45.330", state=first,
                 flows={"sent": 2, "received": 2} if first == "connected" else {"sent": 0, "received": 0})
    v, note = t.tick(NOW + 5, 5.0)
    assert note is not None and note[0] == "SYNTRAF probe updated"


def test_a_monotonic_jump_alone_starts_the_quiet_period(tray, tmp_path):
    """Veille vue seulement par l'horloge monotone (horloge murale remise à l'heure entre-temps)."""
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t = tray.Tracker(p, "en")
    t.tick(NOW, 0.0)
    p.unlink()
    v, note = t.tick(NOW + 5, 3600.0)
    assert note is None and t.quiet_until == 3600.0 + tray.stale_after(t.status)


class FakeShell:
    def __init__(self, refuse_modify=False):
        self.calls, self.refuse_modify = [], refuse_modify

    def __call__(self, message, current, note):
        self.calls.append((message, current["level"], note))
        return not (self.refuse_modify and message == 1)


def test_refresh_adds_then_modifies_the_icon(tray, tmp_path):
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t, shell = tray.Tracker(p, "en"), FakeShell()
    assert tray.refresh_step(t, NOW, 0.0, shell, first=True)
    assert tray.refresh_step(t, NOW + 5, 5.0, shell)
    assert shell.calls == [(tray.NIM_ADD, "green", None), (tray.NIM_MODIFY, "green", None)]


def test_refresh_puts_the_icon_back_when_modify_is_refused(tray, tmp_path):
    p = tmp_path / "status.json"
    write_status(p, updated_at=NOW)
    t, shell = tray.Tracker(p, "en"), FakeShell(refuse_modify=True)
    tray.refresh_step(t, NOW, 0.0, shell, first=True)
    tray.refresh_step(t, NOW + 5, 5.0, shell)
    assert [c[0] for c in shell.calls] == [tray.NIM_ADD, tray.NIM_MODIFY, tray.NIM_ADD]


def test_refresh_obeys_the_stop_file(tray, tmp_path):
    stop = tmp_path / "syntraf-tray.stop"
    t, shell = tray.Tracker(tmp_path / "status.json", "en", stop_file=stop), FakeShell()
    assert tray.refresh_step(t, NOW, 0.0, shell, first=True)
    stop.write_text("4242 3f1c", encoding="utf-8")
    assert not tray.refresh_step(t, NOW + 5, 5.0, shell) and len(shell.calls) == 1


def test_the_menu_lines_are_escaped(tray):
    v = tray.view(status(problem="R&D"), NOW, "en")
    assert "Problem: R&&D" in tray.menu_lines(v)


def test_errors_go_to_the_rotated_log(tray, tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    seen = []
    monkeypatch.setattr(tray, "append_log", lambda path, text: seen.append((path, text)))
    try:
        raise ValueError("boom")
    except ValueError:
        tray._log_error()
    assert seen and seen[0][0] == os.path.join(str(tmp_path), "SYNTRAF", "syntraf-tray.log") and "boom" in seen[0][1]


@pytest.mark.parametrize("dpi, size", [(96, 16), (120, 20), (144, 24), (192, 32), (0, 16)])
def test_the_icon_size_follows_the_taskbar_dpi(tray, dpi, size):
    assert tray.small_icon_size(dpi) == size


def test_the_stop_file_is_checked_every_second(tray):
    """Audit 12 : relu seulement avec l'état (5 s), le fichier d'arrêt échappait à une icône lente à démarrer."""
    assert tray.STOP_POLL_MS <= 1000 and tray.STOP_TIMER != 1   # 1 : la minuterie de l'état
    src = TRAY.read_text(encoding="utf-8")
    assert "user32.SetTimer(hwnd, STOP_TIMER, STOP_POLL_MS, None)" in src
    assert re.search(r"if msg == WM_TIMER and wparam == STOP_TIMER:\s+if tracker.stop_requested\(\):\s+user32.DestroyWindow\(hwnd\)", src)


def test_the_win32_part_handles_dpi_and_a_lost_icon():
    src = TRAY.read_text(encoding="utf-8")
    assert "SetProcessDpiAwarenessContext" in src
    # mutex par fichier d'état, fichier d'arrêt à côté du script, taille recalculée à chaque relevé
    assert "CreateMutexW(None, False, mutex_name(status_path))" in src
    assert "stop_file=stop_file_path(__file__)" in src
    assert re.search(r"def refresh\(first=False\):\s+make_icons\(\)\s+if not refresh_step\(", src)
    assert "for line in menu_lines(tracker.view):" in src
    # Windows 10 1507/1511 : pas de GetDpiForWindow ; sa déclaration doit être protégée comme son appel (audit 8)
    assert re.search(r"def tray_dpi\(\):\s+(#[^\n]*\s+)*try:\s+user32.GetDpiForWindow.argtypes", src)
    assert src.count("GetDpiForWindow.argtypes") == 1


def test_install_closes_the_icons_cleanly_and_only_launches_one_in_a_desktop_session():
    """Audit 6 : -NoService ne fermait pas les icônes (pythonw.exe du préfixe tenu : réinstallation bloquée) ;
    Stop-Process laissait des icônes fantômes ; Start-Process explorer.exe hors session interactive (SSH, WinRM,
    déploiement en SYSTEM) lançait une icône inutile en session 0."""
    s = (TEMPLATES / "install.ps1").read_text(encoding="utf-8")
    calls = [m.start() for m in re.finditer(r"^Stop-TrayIcons\r?$", s, re.M)]
    assert len(calls) == 1
    # avant l'arrêt des processus du préfixe (Stop-PrefixProcesses, B405)
    assert calls[0] < s.index("Stop-BeforeReplacement -TaskNames")   # W3 : l'appel qui arrête, Stop-PrefixProcesses compris
    assert '-like "$Prefix' not in s
    assert 'WriteAllText($stop, "$PID $([guid]::NewGuid())")' in s
    for script in ("install.ps1", "uninstall.ps1"):
        body = (TEMPLATES / script).read_text(encoding="utf-8")
        body = body[body.index("function Stop-TrayIcons"):]
        body = body[:body.index("\n}") + 2]
        # audit 10 : une icône qui démarre pendant la pose prend ce contenu pour référence : il change à chaque tour
        loop = body[body.index("while ($clock.ElapsedMilliseconds"):]
        assert loop.index("NewGuid") < loop.index("Start-Sleep")
        # attente bornée quoi qu'il arrive (des icônes qui apparaîtraient sans fin)
        assert "while ($clock.ElapsedMilliseconds -lt [Math]::Min($until, 30000))" in loop
        assert "$clock.ElapsedMilliseconds + 8000)" in loop
        # une icône lancée après le dernier relevé ne garde pas pythonw.exe du préfixe
        assert body.index("} finally {") < body.rindex("Stop-Process")
    assert "$session = (Get-Process -Id $PID).SessionId" in s
    assert "Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session }" in s
    # service : le raccourci d'une ancienne installation en mode utilisateur (même préfixe) est retiré
    assert 'if (-not $userMode) { Remove-TrayShortcut (Get-UserStartup) }' in s
    # -NoService : pas d'icône (rien ne tourne à afficher), raccourci d'une installation précédente retiré
    block = s[s.index("if ($role -eq \"probe\" -and $NoService)"):]
    assert "Remove-TrayShortcut $folder" in block[:400]
    launch = s.index('Start-Process -FilePath "explorer.exe"')
    assert s.rfind("if ($session -ne 0 -and (Get-Process explorer", 0, launch) > s.rfind("}", 0, launch) - 200


def test_uninstall_closes_the_icons_cleanly_and_purges_the_log():
    s = (TEMPLATES / "uninstall.ps1").read_text(encoding="utf-8")
    calls = [m.start() for m in re.finditer(r"^Stop-TrayIcons\r?$", s, re.M)]
    assert len(calls) == 1
    # avant l'arrêt des processus du préfixe (Stop-PrefixProcesses, B405)
    assert calls[0] < re.search(r"^\s*Stop-PrefixProcesses\b", s, re.M).start()
    assert "Remove-TrayShortcut $folder" in s and '-like "$Prefix' not in s
    assert 'WriteAllText($stop, "$PID $([guid]::NewGuid())")' in s   # contenu propre à chaque passage
    purge = s[s.index("if ($Purge) {"):]
    assert '-Filter "syntraf-tray.log*"' in purge[:400]


PWSH = shutil.which("pwsh") or shutil.which("powershell")
ON_WINDOWS_PS = pytest.mark.skipif(sys.platform != "win32" or not PWSH, reason="PowerShell sous Windows")


def _functions(script):
    s = (TEMPLATES / script).read_text(encoding="utf-8")
    start = s.index("function Test-UnderPrefix")
    return s[start:s.index("\n}", s.index("function Remove-TrayShortcut")) + 2]


def run_functions(script, body, prefix, **paths):
    """Exécute les fonctions de SCRIPT (de « function Test-UnderPrefix » à la fin de Remove-TrayShortcut) avec
    $Prefix = PREFIX, puis BODY, dans PowerShell. Les chemins passent par l'environnement ($env:T_<NOM>), jamais
    dans le texte du script (une apostrophe dans un chemin le casserait)."""
    s = (TEMPLATES / script).read_text(encoding="utf-8")
    start = s.index("function Test-UnderPrefix")
    end = s.index("\n}", s.index("function Remove-TrayShortcut")) + 2
    code = "$ErrorActionPreference = 'Stop'\n$Prefix = $env:T_PREFIX\n" + s[start:end] + "\n" + body
    env = dict(os.environ, T_PREFIX=str(prefix), **{"T_" + k.upper(): str(v) for k, v in paths.items()})
    with tempfile.TemporaryDirectory() as d:
        ps1 = os.path.join(d, "run.ps1")
        with open(ps1, "w", encoding="utf-8-sig") as f:
            f.write(code)
        r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", ps1],
                           capture_output=True, text=True, encoding="utf-8", timeout=120, env=env)
    assert r.returncode == 0, r.stderr
    return r.stdout


@ON_WINDOWS_PS
@pytest.mark.parametrize("script", ["install.ps1", "uninstall.ps1"])
def test_stop_tray_icons_removes_a_stale_stop_file(script, tmp_path):
    prefix = tmp_path / "pre[1] l'essai"
    prefix.mkdir()
    (prefix / "syntraf-tray.stop").write_text("", encoding="utf-8")
    run_functions(script, "Stop-TrayIcons", prefix)
    assert not (prefix / "syntraf-tray.stop").exists()


@ON_WINDOWS_PS
@pytest.mark.parametrize("script", ["install.ps1", "uninstall.ps1"])
def test_stop_tray_icons_closes_a_real_icon_cleanly(script, tmp_path):
    """Chemin principal (audit 8 : jamais exécuté par les tests) : une vraie icône, lancée par un pythonw.exe du
    préfixe, se retire d'elle-même (code 0, pas Stop-Process) ; le fichier d'arrêt a un contenu propre au passage et
    il est retiré ensuite."""
    base = Path(sys.base_prefix)
    pyw = base / "pythonw.exe"
    if not pyw.exists() or "WindowsApps" in str(base):
        pytest.skip("pythonw.exe absent ou Python du Microsoft Store (non copiable)")
    prefix = tmp_path / "pre[1]"
    (prefix / "python").mkdir(parents=True)
    for f in base.iterdir():
        if f.name == "pythonw.exe" or (f.suffix == ".dll" and f.name.lower().startswith(("python", "vcruntime"))):
            shutil.copy(f, prefix / "python" / f.name)
    shutil.copy(TRAY, prefix / "syntraf-tray.pyw")
    seen = prefix / "seen.txt"
    icon = subprocess.Popen([str(prefix / "python" / "pythonw.exe"), str(prefix / "syntraf-tray.pyw"),
                             str(prefix / "app" / "status.json")], env=dict(os.environ, PYTHONHOME=str(base)))
    try:
        time.sleep(3)
        assert icon.poll() is None, "l'icône n'a pas démarré"
        # le contenu du fichier d'arrêt est relevé pendant l'attente de Stop-TrayIcons
        watcher = (f"import os,time\np=r'{prefix / 'syntraf-tray.stop'}'\nfor _ in range(200):\n"
                   f"    if os.path.exists(p):\n        open(r'{seen}','w').write(open(p).read()); break\n    time.sleep(0.05)")
        w = subprocess.Popen([sys.executable, "-c", watcher])
        run_functions(script, "Stop-TrayIcons", prefix)
        w.wait(15)
        assert icon.wait(5) == 0                                   # sortie propre (Stop-Process : 4294967295)
        assert seen.read_text().strip()                            # contenu propre à cette installation
        assert not (prefix / "syntraf-tray.stop").exists()
    finally:
        if icon.poll() is None:   # WM_CLOSE d'abord (pas d'icône fantôme), puis de force
            subprocess.run(["taskkill", "/PID", str(icon.pid)], capture_output=True)
            try:
                icon.wait(5)
            except subprocess.TimeoutExpired:
                icon.kill()


@ON_WINDOWS_PS
def test_an_icon_starting_while_the_stop_file_is_written_still_closes_cleanly(tmp_path):
    """Audit 10 : l'icône qui démarre au moment de la pose prend le contenu du fichier pour référence ; sans un
    contenu renouvelé pendant l'attente, elle était arrêtée de force au bout de 8 s (icône fantôme)."""
    base = Path(sys.base_prefix)
    if not (base / "pythonw.exe").exists() or "WindowsApps" in str(base):
        pytest.skip("pythonw.exe absent ou Python du Microsoft Store (non copiable)")
    prefix = tmp_path / "pre"
    (prefix / "python").mkdir(parents=True)
    for f in base.iterdir():
        if f.name == "pythonw.exe" or (f.suffix == ".dll" and f.name.lower().startswith(("python", "vcruntime"))):
            shutil.copy(f, prefix / "python" / f.name)
    shutil.copy(TRAY, prefix / "syntraf-tray.pyw")
    env = dict(os.environ, PYTHONHOME=str(base))
    pyw, script = str(prefix / "python" / "pythonw.exe"), str(prefix / "syntraf-tray.pyw")
    first = subprocess.Popen([pyw, script, str(prefix / "a.json")], env=env)
    late = None
    try:
        time.sleep(3)
        ps = subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                               "$Prefix = $env:T_PREFIX\n" + _functions("install.ps1") + "\nStop-TrayIcons"],
                              env=dict(os.environ, T_PREFIX=str(prefix)), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stop = prefix / "syntraf-tray.stop"
        for _ in range(400):
            if stop.exists():
                break
            time.sleep(0.01)
        assert stop.exists(), "fichier d'arrêt jamais posé : le test ne vérifierait rien"
        late = subprocess.Popen([pyw, script, str(prefix / "b.json")], env=env)   # démarre pendant la pose
        ps.communicate(timeout=60)
        assert first.wait(5) == 0
        assert late.wait(5) == 0                                   # sortie propre (Stop-Process : 4294967295)
    finally:
        for p in (first, late):
            if p is not None and p.poll() is None:
                subprocess.run(["taskkill", "/PID", str(p.pid)], capture_output=True)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()


def test_install_and_uninstall_share_the_same_icon_functions():
    """Les fonctions de l'icône sont copiées dans les deux scripts : elles doivent rester identiques (les tests
    réels n'exécutent que celles d'install.ps1)."""
    def fn(script, name):
        text = (TEMPLATES / script).read_text(encoding="utf-8").replace("\r\n", "\n")
        start = text.index("function " + name)
        return text[start:text.index("\n}", start) + 2]
    for name in ("Test-UnderPrefix", "Stop-TrayIcons", "Remove-TrayShortcut"):
        assert fn("install.ps1", name) == fn("uninstall.ps1", name), name


@ON_WINDOWS_PS
def test_an_icon_starting_at_the_end_of_the_wait_still_closes_cleanly(tmp_path):
    """Audit 11 : l'icône relisait le fichier d'arrêt toutes les 5 s ; lancée dans les 5 dernières secondes de
    l'attente, elle n'avait pas le temps de le relire et était arrêtée de force. Audit 12 : même chose pour une icône
    lente à démarrer (ouverture de session, antivirus). L'icône relit le fichier chaque seconde, et l'attente est
    prolongée de 8 s à chaque nouvelle icône (plafond de 30 s). Ici : lancée 5,5 s après la pose, premier relevé
    retardé de 5 s (sans relecture chaque seconde ou sans prolongation, elle est arrêtée de force ; la valeur
    de 8 s est vérifiée par la lecture du script).
    Limite assumée : une icône dont le premier relevé arrive plus de ~8 s après son apparition l'est encore."""
    base = Path(sys.base_prefix)
    if not (base / "pythonw.exe").exists() or "WindowsApps" in str(base):
        pytest.skip("pythonw.exe absent ou Python du Microsoft Store (non copiable)")
    prefix = tmp_path / "pre"
    (prefix / "python").mkdir(parents=True)
    for f in base.iterdir():
        if f.name == "pythonw.exe" or (f.suffix == ".dll" and f.name.lower().startswith(("python", "vcruntime"))):
            shutil.copy(f, prefix / "python" / f.name)
    shutil.copy(TRAY, prefix / "syntraf-tray.pyw")
    env = dict(os.environ, PYTHONHOME=str(base))
    pyw, script = str(prefix / "python" / "pythonw.exe"), str(prefix / "syntraf-tray.pyw")
    # une icône bloquée (ne lit jamais le fichier) : l'attente va jusqu'au bout
    stuck = subprocess.Popen([pyw, "-c", "import time; time.sleep(90)", "syntraf-tray.pyw"], env=env)
    late = None
    try:
        time.sleep(1)
        ps = subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                               "$Prefix = $env:T_PREFIX\n" + _functions("install.ps1") + "\nStop-TrayIcons"],
                              env=dict(os.environ, T_PREFIX=str(prefix)), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stop = prefix / "syntraf-tray.stop"
        for _ in range(1000):
            if stop.exists():
                break
            time.sleep(0.01)
        assert stop.exists(), "fichier d'arrêt jamais posé"
        time.sleep(5.5)                                            # fin de l'attente de 8 s
        assert ps.poll() is None and stop.exists()
        slow = ("import runpy, sys, time; time.sleep(5); sys.argv = sys.argv[1:]; "
                "runpy.run_path(sys.argv[0], run_name='__main__')")
        late = subprocess.Popen([pyw, "-c", slow, script, str(prefix / "b.json")], env=env)
        ps.communicate(timeout=90)
        assert late.wait(5) == 0                                   # sortie propre (Stop-Process : 4294967295)
        assert stuck.wait(5) != 0                                  # l'icône bloquée, elle, est arrêtée de force
    finally:
        for p in (stuck, late):
            if p is not None and p.poll() is None:
                subprocess.run(["taskkill", "/PID", str(p.pid)], capture_output=True)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()


@ON_WINDOWS_PS
def test_test_under_prefix_is_literal_and_normalized(tmp_path):
    prefix = tmp_path / "pre[1]"
    out = run_functions("install.ps1", "Test-UnderPrefix $env:T_A\nTest-UnderPrefix $env:T_B\nTest-UnderPrefix $env:T_C\n"
                        "Test-UnderPrefix $env:T_D\nTest-UnderPrefix ''", str(prefix) + "\\",
                        a=prefix / "python" / "pythonw.exe", b=tmp_path / "pre1" / "python" / "pythonw.exe",
                        c=str(prefix) + "x\\a.exe", d=str(prefix).replace("\\", "/") + "/syntraf-tray.pyw")
    assert out.split() == ["True", "False", "False", "True", "False"]


@ON_WINDOWS_PS
@pytest.mark.parametrize("script", ["install.ps1", "uninstall.ps1"])
@pytest.mark.parametrize("slashes", [False, True])
def test_only_the_shortcuts_of_this_or_a_vanished_install_are_removed(script, tmp_path, slashes):
    """Audit 7 : une installation -NoService dans un autre préfixe retirait le raccourci de l'installation en service.
    Audit 8 : préfixe donné avec des « / » (-Prefix C:/x/probe) : le raccourci de cette installation restait."""
    mine, other, gone = tmp_path / "mine", tmp_path / "other", tmp_path / "gone"
    for d in (mine, other):
        d.mkdir()
        (d / "syntraf-tray.pyw").write_text("", encoding="utf-8")
    body, paths = [], {}
    for name, prefix in (("mine", mine), ("other", other), ("gone", gone)):
        folder = tmp_path / ("startup-" + name)
        folder.mkdir()
        shown = str(prefix).replace("\\", "/") if slashes else str(prefix)
        paths[name + "_lnk"] = folder / "SYNTRAF probe tray.lnk"
        paths[name + "_args"] = f'"{shown}\\syntraf-tray.pyw" "{shown}\\app\\status.json"'
        paths[name + "_dir"] = folder
        body.append(f"$l = (New-Object -ComObject WScript.Shell).CreateShortcut($env:T_{name.upper()}_LNK);"
                    f" $l.TargetPath = 'C:\\Windows\\notepad.exe'; $l.Arguments = $env:T_{name.upper()}_ARGS; $l.Save()")
        body.append(f"Remove-TrayShortcut $env:T_{name.upper()}_DIR")
    run_functions(script, "\n".join(body), str(mine).replace("\\", "/") if slashes else mine, **paths)
    assert not (tmp_path / "startup-mine" / "SYNTRAF probe tray.lnk").exists()
    assert (tmp_path / "startup-other" / "SYNTRAF probe tray.lnk").exists()
    assert not (tmp_path / "startup-gone" / "SYNTRAF probe tray.lnk").exists()


@pytest.mark.parametrize("lang, line", [("en", "State: disconnected since"), ("fr", "État : déconnectée depuis")])
def test_the_state_line_of_a_long_disconnection_reads_well(tray, lang, line):
    """Vu sur la capture du menu : « déconnectée depuis depuis 15:33 » (« disconnected for since » en anglais)."""
    v = tray.view(status(state="disconnected", state_since=NOW - 600, problem="x"), NOW, lang)
    state = [x for x in v["lines"] if x.startswith(line.split()[0])][0]
    assert state.startswith(line + " ") and state.count("depuis" if lang == "fr" else "since") == 1
    assert " for " not in state
