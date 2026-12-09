# Icône de la sonde SYNTRAF dans la zone de notification (Windows) : information seulement, aucune action sur la sonde.
# Lancée à l'ouverture de session par « pythonw.exe syntraf-tray.pyw <status.json> <dossier des journaux> » (raccourci
# du dossier Démarrage posé par install.ps1). Relit toutes les 5 s le fichier d'état que la sonde écrit
# (lib/st_probe_status.py) : couleur, bulle, menu d'information, notifications aux changements.
# Aucune dépendance : Win32 par ctypes (Shell_NotifyIconW) ; icônes dessinées en mémoire. Une instance par session.
import hashlib
import json
import os
import struct
import sys
import time
import traceback

FORMAT = 1
POLL_MS = 5000
STOP_POLL_MS = 1000          # fichier d'arrêt relu chaque seconde (une lecture) : l'installateur n'attend que 8 s
STOP_TIMER = 2
RECONNECT_GRACE_S = 120      # reconnexion plus courte : orange, sans notification
TIP_MAX = 127                # szTip de NOTIFYICONDATAW : 128 caractères avec le zéro final
LINE_MAX = 200
FAIL_LIMIT = 3               # lectures ratées de suite avant le gris (la sonde remplace le fichier au même instant)
JUMP_S = 15                  # écart entre deux relevés au-delà duquel le temps a sauté (veille, horloge changée)
LOG_MAX_BYTES = 256 * 1024
STOP_FILE = "syntraf-tray.stop"   # posé par install.ps1 / uninstall.ps1 : l'icône se retire proprement
NIM_ADD, NIM_MODIFY = 0, 1

COLORS = {"green": (0x2e, 0xa0, 0x43), "orange": (0xf0, 0x9a, 0x1a), "red": (0xd6, 0x33, 0x33),
          "grey": (0x8a, 0x8a, 0x8a)}

TEXT = {
    "en": {
        "probe": "SYNTRAF probe", "not_running": "not running", "not_responding": "not responding",
        "connected": "connected", "connected_flows": "connected, {0} flows measured",
        "connected_none": "connected, no flow measured (paused, or in no mesh group)",
        "connecting": "connecting to the server", "reconnecting": "reconnecting",
        "disconnected_for": "disconnected for {0}", "disconnected": "disconnected", "refused": "refused by the server",
        "line_probe": "Probe: {0}", "line_server": "Server: {0}", "line_state": "State: {0} since {1}",
        "line_problem": "Problem: {0}", "line_flows": "Flows measured: {0} sent, {1} received",
        "line_backlog": "Measurements waiting to be sent: {0}", "line_delivered": "Last measurements delivered: {0}",
        "line_version": "Version: {0}", "line_last_seen": "Last sign of life: {0}",
        "line_not_running": "The probe is not running.",
        "open_logs": "Open the logs folder", "quit": "Close this icon",
        "n_disconnected": "SYNTRAF probe disconnected", "n_refused": "SYNTRAF probe refused by the server",
        "n_back": "SYNTRAF probe connected again", "n_stopped": "SYNTRAF probe stopped",
        "n_updated": "SYNTRAF probe updated", "n_updated_text": "{0} now runs version {1}",
        "min": "{0} min", "hours": "{0} h {1:02d}", "days": "{0} d",
    },
    "fr": {
        "probe": "Sonde SYNTRAF", "not_running": "ne tourne pas", "not_responding": "ne répond plus",
        "connected": "connectée", "connected_flows": "connectée, {0} flux mesurés",
        "connected_none": "connectée, aucun flux mesuré (en pause, ou dans aucun groupe)",
        "connecting": "connexion au serveur", "reconnecting": "reconnexion",
        "disconnected_for": "déconnectée depuis {0}", "disconnected": "déconnectée", "refused": "refusée par le serveur",
        "line_probe": "Sonde : {0}", "line_server": "Serveur : {0}", "line_state": "État : {0} depuis {1}",
        "line_problem": "Problème : {0}", "line_flows": "Flux mesurés : {0} émis, {1} reçus",
        "line_backlog": "Mesures en attente d'envoi : {0}", "line_delivered": "Dernières mesures livrées : {0}",
        "line_version": "Version : {0}", "line_last_seen": "Dernier signe de vie : {0}",
        "line_not_running": "La sonde ne tourne pas.",
        "open_logs": "Ouvrir le dossier des journaux", "quit": "Fermer cette icône",
        "n_disconnected": "Sonde SYNTRAF déconnectée", "n_refused": "Sonde SYNTRAF refusée par le serveur",
        "n_back": "Sonde SYNTRAF reconnectée", "n_stopped": "Sonde SYNTRAF arrêtée",
        "n_updated": "Sonde SYNTRAF mise à jour", "n_updated_text": "{0} tourne maintenant en version {1}",
        "min": "{0} min", "hours": "{0} h {1:02d}", "days": "{0} j",
    },
}


def language(langid):
    """Langue d'affichage de Windows (GetUserDefaultUILanguage) : français si la langue principale l'est."""
    return "fr" if (langid or 0) & 0x3FF == 0x0C else "en"


def load(path):
    """status.json, ou None s'il manque, est illisible ou d'un autre format."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("format") == FORMAT else None


def _num(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _clock(t, now):
    if t is None:
        return "?"
    lt, ln = time.localtime(_num(t)), time.localtime(now)
    return time.strftime("%H:%M" if lt[:3] == ln[:3] else "%Y-%m-%d %H:%M", lt)


def _duration(seconds, t):
    m = int(max(seconds, 0) // 60)
    if m < 60:
        return t["min"].format(max(m, 1))
    if m < 24 * 60:
        return t["hours"].format(m // 60, m % 60)
    return t["days"].format(m // (24 * 60))


def _cut(text, limit):
    return text if len(text) <= limit else text[:limit - 1] + "…"


def view(status, now, lang="en"):
    """{"level": green|orange|red|grey, "tip": bulle, "lines": lignes du menu}."""
    t = TEXT[lang]
    if status is None:
        return {"level": "grey", "tip": f"{t['probe']}: {t['not_running']}" if lang == "en"
                else f"{t['probe']} : {t['not_running']}", "lines": [t["line_not_running"]]}
    sep = ": " if lang == "en" else " : "
    uid = str(status.get("uid") or "?")
    head = f"{t['probe']} {uid}{sep}"
    lines = [t["line_probe"].format(uid), t["line_server"].format(status.get("server") or "?")]
    updated = _num(status.get("updated_at"))
    if abs(now - updated) > stale_after(status):   # dans le futur aussi : horloge reculée, puis plus d'écriture
        lines.append(t["line_last_seen"].format(_clock(updated, now)))
        lines.append(t["line_version"].format(status.get("version") or "?"))
        return {"level": "grey", "tip": _cut(head + t["not_responding"], TIP_MAX),
                "lines": [_cut(x, LINE_MAX) for x in lines]}
    state, since = status.get("state"), _num(status.get("state_since"), now)
    flows = status.get("flows") if isinstance(status.get("flows"), dict) else {}
    sent, received = int(_num(flows.get("sent"))), int(_num(flows.get("received")))
    if state == "connected":
        level, what = ("green", t["connected_flows"].format(sent + received)) if sent + received \
            else ("orange", t["connected_none"])
        shown = t["connected"]
    elif state == "refused":
        level, what = "red", t["refused"]
        shown = what
    elif state == "disconnected" and now - since > RECONNECT_GRACE_S:
        level, what = "red", t["disconnected_for"].format(_duration(now - since, t))
        shown = t["disconnected"]
    elif state == "disconnected":
        level, what = "orange", t["reconnecting"]
        shown = what
    else:
        level, what = "orange", t["connecting"]
        shown = what
    lines.append(t["line_state"].format(shown, _clock(since, now)))
    if status.get("problem"):
        lines.append(t["line_problem"].format(status["problem"]))
    if state == "connected":
        lines.append(t["line_flows"].format(sent, received))
    backlog = int(_num(status.get("backlog")))
    if backlog > 0:
        lines.append(t["line_backlog"].format(backlog))
    if status.get("delivered_at") is not None:
        lines.append(t["line_delivered"].format(_clock(status["delivered_at"], now)))
    lines.append(t["line_version"].format(status.get("version") or "?"))
    return {"level": level, "tip": _cut(head + what, TIP_MAX), "lines": [_cut(x, LINE_MAX) for x in lines]}


def stale_after(status):
    """Âge au-delà duquel le fichier est périmé : trois rythmes d'écriture de la sonde, plus 5 s."""
    return 3 * max(_num((status or {}).get("refresh_s"), 10.0), 5.0) + 5


def menu_text(line):
    """« & » souligne la lettre suivante dans un menu Windows (et disparaît) : doublé, il s'affiche."""
    return line.replace("&", "&&")


def menu_lines(v):
    """Lignes d'information du menu, telles qu'à passer à AppendMenuW."""
    return [menu_text(line) for line in v["lines"]]


def stop_file_path(script):
    """Fichier d'arrêt : à côté du script, dans le préfixe de l'installation (là où install.ps1 le pose)."""
    return os.path.join(os.path.dirname(os.path.abspath(script)), STOP_FILE)


def small_icon_size(dpi):
    """Taille d'une petite icône (SM_CXSMICON) à ce DPI : 16 px à 96 DPI."""
    return max(16, int(round(16 * (dpi or 96) / 96.0)))


def mutex_name(status_path):
    """Une icône par fichier d'état et par session : deux installations ont chacune la leur."""
    key = os.path.normcase(os.path.abspath(str(status_path)))
    return "Local\\SYNTRAF-tray-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class Tracker:
    """Relevés successifs du fichier d'état : vue à afficher et notification éventuelle.
    - une lecture ratée (fichier remplacé au même instant par la sonde) garde le dernier état ; le gris seulement
      après FAIL_LIMIT échecs de suite, ou par la péremption du fichier ;
    - après un saut du temps (veille, horloge changée), aucune notification pendant le temps que la sonde réécrive
      son fichier : on compare ensuite à l'état d'avant le saut ;
    - tant qu'aucun état autre que gris n'a été vu (sonde pas encore lancée à l'installation, fichier pas encore réécrit
      à l'ouverture de session), le premier état connu n'est pas annoncé comme un retour.
    - le fichier d'arrêt n'est obéi que s'il apparaît ou change pendant que l'icône tourne : celui qu'une installation
      interrompue a laissé est sans effet (ni horloge, ni PID en jeu). L'installateur en renouvelle le contenu à
      chaque tour d'attente : une icône qui démarre pendant la pose voit le suivant."""

    def __init__(self, path, lang, stop_file=None):
        self.path, self.lang, self.stop_file = path, lang, stop_file
        self.stop_baseline, self.stop_checked = None, False
        self.status, self.view, self.failures = None, None, 0
        self.notified_view, self.notified_status = None, None
        self.last, self.quiet_until, self.seen_live = None, None, False

    def stop_requested(self):
        if not self.stop_file:
            return False
        try:
            with open(self.stop_file, encoding="utf-8", errors="replace") as f:
                content = f.read(256)
        except FileNotFoundError:
            content = None
        except OSError:
            return False   # illisible à l'instant (en cours d'écriture) : relu au relevé suivant
        if not self.stop_checked:
            self.stop_baseline, self.stop_checked = content, True
            return False
        return content is not None and content != self.stop_baseline

    def tick(self, wall, mono):
        if self.last is not None and (abs(wall - self.last[0]) > JUMP_S or mono - self.last[1] > JUMP_S):
            self.quiet_until = mono + stale_after(self.status)
        self.last = (wall, mono)
        status = load(self.path)
        if status is None:
            self.failures += 1
            if self.status is not None and self.failures < FAIL_LIMIT:
                status = self.status
        else:
            self.failures = 0
        self.status = status
        self.view = view(status, wall, self.lang)
        note = None
        if self.quiet_until is None or mono >= self.quiet_until:
            self.quiet_until = None
            note = notice(self.notified_view, self.view, self.notified_status, status, self.lang)
            if not self.seen_live and note and note[0] == TEXT[self.lang]["n_back"]:
                note = None   # premier état connu après un démarrage gris : pas un « retour » (refus, mise à jour : annoncés)
            self.notified_view, self.notified_status = self.view, status
            self.seen_live = self.seen_live or self.view["level"] != "grey"
        return self.view, note


def refresh_step(tracker, wall, mono, notify, first=False):
    """Un relevé : False si l'icône doit se retirer (fichier d'arrêt). NOTIFY(message, vue, note) appelle
    Shell_NotifyIconW et rend son résultat ; un NIM_MODIFY refusé (zone de notification pas prête à l'ouverture de
    session) repose l'icône par NIM_ADD."""
    if tracker.stop_requested():
        return False
    current, note = tracker.tick(wall, mono)
    if first:
        notify(NIM_ADD, current, None)
    elif not notify(NIM_MODIFY, current, note):
        notify(NIM_ADD, current, note)
    return True


def notice(prev_view, cur_view, prev_status, cur_status, lang="en"):
    """(titre, texte) de la notification Windows à montrer pour ce changement, ou None."""
    if prev_view is None:
        return None
    t = TEXT[lang]
    prev, cur = prev_view["level"], cur_view["level"]
    uid = str((cur_status or prev_status or {}).get("uid") or "?")
    if cur == "grey":
        return (t["n_stopped"], t["line_not_running"]) if prev != "grey" else None
    if cur_status and prev_status and cur_status.get("version") and prev_status.get("version") \
            and cur_status["version"] != prev_status["version"] and cur != "red":
        return t["n_updated"], t["n_updated_text"].format(uid, cur_status["version"])
    if cur == "red" and prev != "red":
        title = t["n_refused"] if cur_status.get("state") == "refused" else t["n_disconnected"]
        return title, _cut(f"{uid}: {cur_status.get('problem') or ''}".rstrip(": "), 250)
    if cur == "green" and prev in ("red", "grey"):
        return t["n_back"], uid
    return None


def append_log(path, text):
    """Ajoute TEXT au journal d'erreurs, tourné (un .1) au-delà de LOG_MAX_BYTES / 2."""
    path = str(path)
    try:
        if os.path.exists(path) and os.path.getsize(path) + len(text.encode("utf-8")) > LOG_MAX_BYTES // 2:
            os.replace(path, path + ".1")
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        pass


def icon_image(rgb, size=16):
    """Image d'icône (BITMAPINFOHEADER + pixels BGRA de bas en haut + masque ET) : un disque de la couleur RGB, pour
    CreateIconFromResourceEx."""
    r, g, b = rgb
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    c, radius = (size - 1) / 2, size / 2 - 0.5
    pixels = bytearray()
    for y in range(size):
        for x in range(size):
            d = ((x - c) ** 2 + (y - c) ** 2) ** 0.5
            alpha = max(0.0, min(1.0, radius + 0.5 - d))   # bord adouci
            pixels += bytes((b, g, r, int(round(alpha * 255))))
    mask = bytes(((size + 31) // 32) * 4 * size)          # tout à 0 : l'alpha décide
    return header + bytes(pixels) + mask


# ------------------------------------------------------------------------------------------------- Win32 (ctypes)

def main(argv):
    import ctypes
    from ctypes import wintypes as w

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    status_path = argv[1] if len(argv) > 1 else ""
    logs_dir = argv[2] if len(argv) > 2 else ""

    mutex = kernel32.CreateMutexW(None, False, mutex_name(status_path))
    if ctypes.get_last_error() == 183:   # ERROR_ALREADY_EXISTS : une icône tourne déjà dans cette session
        return 0
    # écran à haute résolution : sans cela, Windows agrandit une icône 16 px (floue) et le menu
    try:
        user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))   # PER_MONITOR_AWARE_V2 (Windows 10 1703+)
    except (AttributeError, OSError):
        user32.SetProcessDPIAware()
    tracker = Tracker(status_path, None, stop_file=stop_file_path(__file__))

    lang = language(kernel32.GetUserDefaultUILanguage())
    tracker.lang = lang
    t = TEXT[lang]

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [("cbSize", w.UINT), ("style", w.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HICON),
                    ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH), ("lpszMenuName", w.LPCWSTR),
                    ("lpszClassName", w.LPCWSTR), ("hIconSm", w.HICON)]

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", w.DWORD), ("Data2", w.WORD), ("Data3", w.WORD), ("Data4", w.BYTE * 8)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                    ("uCallbackMessage", w.UINT), ("hIcon", w.HICON), ("szTip", w.WCHAR * 128),
                    ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                    ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                    ("guidItem", GUID), ("hBalloonIcon", w.HICON)]

    user32.DefWindowProcW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = w.ATOM
    user32.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int, ctypes.c_int,
                                       ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID]
    user32.CreateWindowExW.restype = w.HWND
    user32.CreatePopupMenu.restype = w.HMENU
    user32.AppendMenuW.argtypes = [w.HMENU, w.UINT, ctypes.c_size_t, w.LPCWSTR]
    user32.TrackPopupMenu.argtypes = [w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.HWND, w.LPVOID]
    user32.DestroyMenu.argtypes = [w.HMENU]
    user32.SetForegroundWindow.argtypes = [w.HWND]
    user32.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    user32.SetTimer.argtypes = [w.HWND, ctypes.c_size_t, w.UINT, w.LPVOID]
    user32.DestroyWindow.argtypes = [w.HWND]
    user32.GetMessageW.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
    user32.TranslateMessage.argtypes = [ctypes.POINTER(w.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(w.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.CreateIconFromResourceEx.argtypes = [ctypes.c_char_p, w.DWORD, w.BOOL, w.DWORD, ctypes.c_int,
                                                ctypes.c_int, w.UINT]
    user32.CreateIconFromResourceEx.restype = w.HICON
    user32.RegisterWindowMessageW.argtypes = [w.LPCWSTR]
    user32.FindWindowW.restype = w.HWND
    user32.FindWindowW.argtypes = [w.LPCWSTR, w.LPCWSTR]
    user32.DestroyIcon.argtypes = [w.HICON]
    shell32.Shell_NotifyIconW.argtypes = [w.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    kernel32.GetModuleHandleW.restype = w.HMODULE

    WM_DESTROY, WM_COMMAND, WM_TIMER, WM_NULL = 0x0002, 0x0111, 0x0113, 0x0000
    WM_LBUTTONUP, WM_RBUTTONUP, WM_TRAY = 0x0202, 0x0205, 0x8000 + 1
    NIM_DELETE = 2
    NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
    NIIF = {"red": 0x3, "grey": 0x2}
    MF_STRING, MF_GRAYED, MF_SEPARATOR = 0x0, 0x1, 0x800
    TPM_RIGHTBUTTON, TPM_RETURNCMD = 0x2, 0x100
    CMD_LOGS, CMD_QUIT = 1, 2
    taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")

    icons, sized = {}, [0]

    def tray_dpi():
        # DPI de l'écran de la barre des tâches (il change avec la mise à l'échelle, sans nouvelle ouverture de session)
        try:
            user32.GetDpiForWindow.argtypes = [w.HWND]   # absente avant Windows 10 1607 : AttributeError
            return user32.GetDpiForWindow(user32.FindWindowW("Shell_TrayWnd", None)) or 96
        except (AttributeError, OSError):
            return 96

    def make_icons():
        size = small_icon_size(tray_dpi())
        if size == sized[0]:
            return
        for level, rgb in COLORS.items():
            data = icon_image(rgb, size)
            old, icons[level] = icons.get(level), user32.CreateIconFromResourceEx(data, len(data), True, 0x00030000,
                                                                                  size, size, 0)
            if old:
                user32.DestroyIcon(old)
        sized[0] = size

    make_icons()

    hinst = kernel32.GetModuleHandleW(None)

    def nid(flags):
        n = NOTIFYICONDATAW()
        n.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        n.hWnd, n.uID, n.uFlags, n.uCallbackMessage = hwnd, 1, flags, WM_TRAY
        v = tracker.view or view(None, time.time(), lang)
        n.hIcon = icons[v["level"]]
        n.szTip = v["tip"][:TIP_MAX]
        return n

    def notify(message, current, note):
        n = nid(NIF_MESSAGE | NIF_ICON | NIF_TIP | (NIF_INFO if note else 0))
        if note:
            n.szInfoTitle, n.szInfo = note[0][:63], note[1][:255]
            n.dwInfoFlags = NIIF.get(current["level"], 0x1)
        return shell32.Shell_NotifyIconW(message, ctypes.byref(n))

    def refresh(first=False):
        make_icons()
        if not refresh_step(tracker, time.time(), time.monotonic(), notify, first):
            user32.DestroyWindow(hwnd)   # réinstallation ou désinstallation : se retirer proprement

    def menu():
        h = user32.CreatePopupMenu()
        for line in menu_lines(tracker.view):
            user32.AppendMenuW(h, MF_STRING | MF_GRAYED, 0, line)
        user32.AppendMenuW(h, MF_SEPARATOR, 0, None)
        if logs_dir:
            user32.AppendMenuW(h, MF_STRING, CMD_LOGS, t["open_logs"])
        user32.AppendMenuW(h, MF_STRING, CMD_QUIT, t["quit"])
        pt = w.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(hwnd)   # sans cela, le menu ne se ferme pas d'un clic ailleurs
        cmd = user32.TrackPopupMenu(h, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, hwnd, None)
        user32.PostMessageW(hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(h)
        if cmd == CMD_LOGS:
            try:
                os.startfile(logs_dir)
            except OSError:
                pass
        elif cmd == CMD_QUIT:
            user32.DestroyWindow(hwnd)

    @WNDPROC
    def wndproc(h, msg, wparam, lparam):
        try:
            if msg == WM_TRAY and lparam in (WM_LBUTTONUP, WM_RBUTTONUP):
                menu()
                return 0
            if msg == WM_TIMER and wparam == STOP_TIMER:
                if tracker.stop_requested():
                    user32.DestroyWindow(hwnd)   # réinstallation ou désinstallation : se retirer proprement
                return 0
            if msg == WM_TIMER:
                refresh()
                return 0
            if msg == taskbar_created:   # l'Explorateur a redémarré : l'icône est à reposer
                shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)))
                return 0
            if msg == WM_DESTROY:
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid(0)))
                user32.PostQuitMessage(0)
                return 0
        except Exception:  # noqa: BLE001 - une exception ici ferait taire la boucle de messages
            _log_error()
        return user32.DefWindowProcW(h, msg, wparam, lparam)

    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
    wc.lpfnWndProc = wndproc
    wc.hInstance = hinst
    wc.lpszClassName = "SyntrafTrayWindow"
    if not user32.RegisterClassExW(ctypes.byref(wc)):
        raise ctypes.WinError(ctypes.get_last_error())
    hwnd = user32.CreateWindowExW(0, wc.lpszClassName, "SYNTRAF tray", 0, 0, 0, 0, 0, None, None, hinst, None)
    if not hwnd:
        raise ctypes.WinError(ctypes.get_last_error())
    refresh(first=True)
    user32.SetTimer(hwnd, 1, POLL_MS, None)
    user32.SetTimer(hwnd, STOP_TIMER, STOP_POLL_MS, None)
    msg = w.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    kernel32.CloseHandle(mutex)
    return 0


def _log_error():
    """pythonw.exe n'a pas de console : la trace va dans %LOCALAPPDATA%\\SYNTRAF\\syntraf-tray.log."""
    try:
        folder = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "SYNTRAF")
        os.makedirs(folder, exist_ok=True)
        append_log(os.path.join(folder, "syntraf-tray.log"),
                   time.strftime("%Y-%m-%d %H:%M:%S ") + traceback.format_exc() + "\n")
    except OSError:
        pass


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception:  # noqa: BLE001
        _log_error()
        sys.exit(1)
