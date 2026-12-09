"""HERALD : courriels d'alerte (relais SMTP). Conception : docs/superpowers/specs/2026-12-08-herald-courriel-design.md

Chaque ouverture ou fermeture d'alerte (lib/st_baseline.py, ALERT_LISTENERS) est déposée dans une file ; un fil
rassemble une vague (WAVE_S) et envoie un seul courriel par liste de destinataires. Destinataires : la liste par
défaut (GLOBAL.ALERT_EMAIL_TO), ou celle du mesh group ([[MESH_GROUP]].ALERT_EMAIL : liste qui remplace la liste par
défaut, ou « off »). Rien n'est envoyé pour une alerte couverte par une maintenance.
"""
import dataclasses
import datetime as dt
import email.utils
import html
import logging
import queue
import re
import smtplib
import socket
import ssl
import threading
import time
from email.message import EmailMessage

from lib import st_i18n

log = logging.getLogger("syntraf." + __name__)

KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TLS_VERIFY",
        "ALERT_EMAIL_TO", "ALERT_EMAIL_CLOSE", "ALERT_EMAIL_LANGUAGE")
BOOLS = ("SMTP_TLS_VERIFY", "ALERT_EMAIL_CLOSE")
SECURITIES = {"starttls": 587, "ssl": 465, "none": 25}
LANGUAGES = ("en", "fr")
OFF = "off"
MAX_LINES = 50
# Une vague dure tant qu'il arrive des événements : elle part après WAVE_S sans nouvel événement, au plus tard
# WAVE_MAX_S après le premier. Les évaluateurs passent une fois par minute : les métriques d'un même lien qui
# s'ouvrent à des passages successifs (pertes, puis MOS) partent ensemble.
WAVE_S = 75
WAVE_MAX_S = 300
MAX_REMEMBERED = 10000  # destinataires des ouvertures retenus pour leur fermeture
RETRY_S = (60, 300)    # nouveaux essais d'une vague qui n'est pas partie, puis abandon
SMTP_TIMEOUT_S = 20    # par opération SMTP
TEST_WAIT_S = 30.0     # courriel d'essai : attente de la réponse du relais
MAX_ADDRESSES = 50
# ASCII seulement : un relais sans SMTPUTF8 refuse toute la liste pour une seule adresse accentuée
ADDRESS_RE = re.compile(r"^(?=[\x21-\x7e]+$)[^@,;<>\"()\[\]]+@[^@,;<>\"()\[\]]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]_]{1,253}$")
MESSAGES = {
    "SMTP_HOST": "A host name or an IP address",
    "SMTP_PORT": "A port, 1 to 65535",
    "SMTP_SECURITY": "starttls, ssl or none",
    "SMTP_USER": "ASCII characters only, no line break, 200 at most",
    "SMTP_PASSWORD": "ASCII characters only, no line break, 200 at most",
    "SMTP_FROM": "The sender address, e.g. syntraf@example.com",
    "ALERT_EMAIL_TO": "Addresses separated by commas, e.g. noc@example.com, it@example.com",
    "ALERT_EMAIL_LANGUAGE": "en or fr",
}
# Textes fixes du courriel. Ils restent ici et non dans static/i18n/fr.json : des modèles comme « {n} closed »
# y seraient appliqués par le navigateur à d'autres textes de l'interface. Les explications et les noms de métriques,
# eux, passent par le dictionnaire de l'interface (lib/st_i18n.py).
TEXT = {
    "en": {"opened": ("{n} alert opened", "{n} alerts opened"), "closed": ("{n} alert closed", "{n} alerts closed"),
           "also_closed": ("{n} closed", "{n} closed"), "h_opened": "Opened", "h_closed": "Closed",
           "more": "… and {n} more", "since": "since", "lasted": "lasted", "test_subject": "[SYNTRAF] test message",
           "test_body": "test message from SYNTRAF ({host}), requested by {actor}: alerts will reach this address."},
    "fr": {"opened": ("{n} alerte ouverte", "{n} alertes ouvertes"),
           "closed": ("{n} alerte refermée", "{n} alertes refermées"),
           "also_closed": ("{n} refermée", "{n} refermées"), "h_opened": "Ouvertes", "h_closed": "Refermées",
           "more": "… et {n} autres", "since": "depuis", "lasted": "durée", "test_subject": "[SYNTRAF] message d'essai",
           "test_body": "message d'essai de SYNTRAF ({host}), demandé par {actor} : les alertes arriveront à cette "
                        "adresse."},
}


def _bool(value, default):
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def parse_addresses(text):
    return [a.strip() for a in re.split(r"[,;]", str(text or "")) if a.strip()]


def addresses_ok(text):
    """Liste d'adresses valide (vide acceptée) : pas de retour à la ligne, au plus MAX_ADDRESSES."""
    if re.search(r"[\r\n]", str(text or "")):
        return False
    found = parse_addresses(text)
    return len(found) <= MAX_ADDRESSES and all(ADDRESS_RE.match(a) for a in found)


@dataclasses.dataclass(frozen=True)
class Settings:
    host: str = ""
    port: int = 587
    security: str = "starttls"
    user: str = ""
    password: str = dataclasses.field(default="", repr=False)
    sender: str = ""
    tls_verify: bool = True
    to: tuple = ()
    send_close: bool = True
    language: str = "en"

    @property
    def enabled(self):
        return bool(self.host)

    @classmethod
    def from_global(cls, g):
        g = g or {}
        security = str(g.get("SMTP_SECURITY") or "starttls").strip().lower()
        security = security if security in SECURITIES else "starttls"
        port = str(g.get("SMTP_PORT") or "").strip()
        language = str(g.get("ALERT_EMAIL_LANGUAGE") or "en").strip().lower()
        return cls(host=str(g.get("SMTP_HOST") or "").strip(),
                   port=int(port) if port.isascii() and port.isdigit() else SECURITIES[security],
                   security=security, user=str(g.get("SMTP_USER") or "").strip(),
                   password=str(g.get("SMTP_PASSWORD") or ""), sender=str(g.get("SMTP_FROM") or "").strip(),
                   tls_verify=_bool(g.get("SMTP_TLS_VERIFY"), True),
                   to=tuple(parse_addresses(g.get("ALERT_EMAIL_TO"))) if addresses_ok(g.get("ALERT_EMAIL_TO")) else (),
                   send_close=_bool(g.get("ALERT_EMAIL_CLOSE"), True),
                   language=language if language in LANGUAGES else "en")


def setting_errors(values):
    """Erreurs par champ ; sans relais, les courriels sont désactivés et rien d'autre n'est exigé."""
    v = {k: str(values.get(k, "") if values.get(k) is not None else "").strip() for k in KEYS}
    if not v["SMTP_HOST"]:
        return {}
    port = v["SMTP_PORT"]
    raw = {k: str(values.get(k) or "") for k in ("SMTP_USER", "SMTP_PASSWORD")}
    checks = {
        "SMTP_HOST": HOST_RE.match(v["SMTP_HOST"]) is not None,
        "SMTP_PORT": not port or (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535),
        "SMTP_SECURITY": not v["SMTP_SECURITY"] or v["SMTP_SECURITY"].lower() in SECURITIES,
        # smtplib n'envoie l'identifiant qu'en ASCII : un caractère accentué ferait échouer chaque envoi
        "SMTP_USER": _credential_ok(raw["SMTP_USER"]),
        "SMTP_PASSWORD": _credential_ok(raw["SMTP_PASSWORD"]),
        "SMTP_FROM": ADDRESS_RE.match(v["SMTP_FROM"]) is not None,
        "ALERT_EMAIL_TO": addresses_ok(values.get("ALERT_EMAIL_TO")),
        "ALERT_EMAIL_LANGUAGE": not v["ALERT_EMAIL_LANGUAGE"] or v["ALERT_EMAIL_LANGUAGE"].lower() in LANGUAGES,
    }
    return {k: MESSAGES[k] for k, ok in checks.items() if not ok}


def _credential_ok(text):
    return len(text) <= 200 and text.isascii() and not re.search(r"[\r\n]", text)


NO_EMAIL = {OFF, "none", "false", "no"}  # valeurs écrites à la main dans le fichier (false : booléen TOML)


def group_value(value):
    """Réglage ALERT_EMAIL d'un mesh group tel que lu dans le fichier : "" (liste par défaut), "off" ou le texte."""
    if value is False:
        return OFF
    text = str(value if value is not None else "").strip()
    return OFF if text.lower() in NO_EMAIL else text


def group_setting_error(value):
    """Réglage ALERT_EMAIL d'un mesh group : vide, « off » ou une liste d'adresses ; None si valide."""
    text = group_value(value)
    if not text or text == OFF or (addresses_ok(text) and parse_addresses(text)):
        return None
    return "Addresses separated by commas, or off for no email"


def recipients(alert, groups, default):
    """Destinataires d'une alerte. groups : UID du mesh group → valeur de son réglage ALERT_EMAIL."""
    group = alert.get("MESH_GROUP")
    if alert.get("KIND") == "target" or not group or group == "SYNTRAF":
        return tuple(default)
    value = group_value(groups.get(group))
    if not value:
        return tuple(default)
    if value == OFF:
        return ()
    return tuple(parse_addresses(value)) if addresses_ok(value) else tuple(default)


# ---------------------------------------------------------------------------------------------------- courriel

def _one_line(text):
    return " ".join(str(text if text is not None else "").split())


def _duration(seconds):
    minutes = max(0, int(round(seconds / 60)))
    if minutes < 120:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60:02d}"


def _when(ts):
    """Heure du serveur avec son décalage (un serveur en UTC et un lecteur ailleurs : sans ambiguïté)."""
    try:
        d = dt.datetime.fromtimestamp(ts).astimezone()
    except (OSError, OverflowError, ValueError):  # Windows : heure locale indisponible pour une date très ancienne
        d = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    offset = d.strftime("%z")
    return f"{d:%Y-%m-%d %H:%M} UTC{offset[:3]}:{offset[3:]}" if offset else f"{d:%Y-%m-%d %H:%M}"


def _group_label(alert):
    if alert.get("KIND") == "target":
        return _one_line(alert.get("TARGET") or "target")
    return _one_line(alert.get("MESH_GROUP") or "SYNTRAF")


def describe(alert, lang):
    """Une ligne : où, quoi, explication (traduite)."""
    t = lambda text: st_i18n.translate(_one_line(text), lang)  # noqa: E731
    # L'explication nomme déjà la métrique (« Loss 3 % instead of… ») : elle n'est pas répétée devant
    explanation = t(alert.get("explanation"))
    if alert.get("KIND") == "target":
        where = " · ".join((_one_line(alert.get("TARGET")) + " ← " + _one_line(alert.get("SERVER")),
                            _one_line(alert.get("METRIC"))))
    elif alert.get("MESH_GROUP") == "SYNTRAF" or alert.get("KIND") == "health":
        where = " · ".join(("SYNTRAF", _one_line(alert.get("SUBJECT") or alert.get("CLIENT"))))
    else:
        where = " · ".join((_one_line(alert.get("MESH_GROUP")),
                            _one_line(alert.get("CLIENT")) + " → " + _one_line(alert.get("SERVER"))))
    return f"{where} — {explanation}"


def merge(events):
    """(ouvertes, refermées) d'une vague : le dernier événement de chaque alerte compte. Ouverte puis refermée dans la
    vague : refermée seulement (avec sa durée) ; refermée puis rouverte : ouverte."""
    last = {}
    for event, alert in events:
        key = tuple(alert.get("key") or ()) or id(alert)
        last[key] = (event, alert)
    opened = [a for e, a in last.values() if e == "open"]
    closed = [a for e, a in last.values() if e == "close"]
    return sorted(opened, key=lambda a: a.get("opened_at") or 0), sorted(closed, key=lambda a: a.get("closed_at") or 0)


def _count(text, n):
    return text[0 if n == 1 else 1].format(n=n)


def subject(opened, closed, lang):
    tx = TEXT[lang]
    parts = []
    if opened:
        parts.append(_count(tx["opened"], len(opened)))
    if closed:
        parts.append(_count(tx["also_closed"] if opened else tx["closed"], len(closed)))
    groups = sorted({_group_label(a) for a in opened + closed})
    names = ", ".join(groups[:3]) + (", …" if len(groups) > 3 else "")
    return _one_line(f"[SYNTRAF] {', '.join(parts)} — {names}")


def compose(events, to, settings, now, host=""):
    lang = settings.language if settings.language in TEXT else "en"
    tx = TEXT[lang]
    opened, closed = merge(events)
    rows = [("open", a) for a in opened] + [("close", a) for a in closed]
    shown, hidden = rows[:MAX_LINES], len(rows) - MAX_LINES
    text, cells = [], []
    for kind in ("open", "close"):
        part = [a for k, a in shown if k == kind]
        if not part:
            continue
        heading = tx["h_opened"] if kind == "open" else tx["h_closed"]
        text.append(f"{heading} ({len(opened) if kind == 'open' else len(closed)})")
        cells.append(f"<h3>{html.escape(heading)}</h3><table cellpadding='4' style='border-collapse:collapse'>")
        for a in part:
            line = describe(a, lang)
            if kind == "open":
                when = f"{tx['since']} {_when(a.get('opened_at') or now)}"
            else:
                when = f"{tx['lasted']} {_duration((a.get('closed_at') or now) - (a.get('opened_at') or now))}"
            text.append(f"  - {line} ({when})")
            cells.append(f"<tr><td>{html.escape(line)}</td><td style='white-space:nowrap'>{html.escape(when)}</td></tr>")
        text.append("")
        cells.append("</table>")
    if hidden > 0:
        more = tx["more"].format(n=hidden)
        text.append(more)
        cells.append(f"<p>{html.escape(more)}</p>")
    footer = _one_line(" · ".join(("SYNTRAF " + str(host or ""), _when(now))))
    text.append(footer)
    cells.append(f"<p style='color:#777'>{html.escape(footer)}</p>")
    return _message(settings, to, subject(opened, closed, lang), "\n".join(text) + "\n",
                    "<html><body>" + "".join(cells) + "</body></html>", now)


def compose_test(settings, to, now, host="", actor=""):
    tx = TEXT[settings.language if settings.language in TEXT else "en"]
    line = tx["test_body"].format(host=_one_line(host) or "-", actor=_one_line(actor) or "-")
    return _message(settings, to, tx["test_subject"], line + "\n", f"<html><body><p>{html.escape(line)}</p></body></html>",
                    now)


def _message(settings, to, subject_text, text, html_text, now):
    msg = EmailMessage()
    msg["Subject"] = _one_line(subject_text)
    msg["From"] = settings.sender
    msg["To"] = ", ".join(to)
    msg["Date"] = email.utils.formatdate(now, localtime=True)
    domain = settings.sender.rsplit("@", 1)[-1] if "@" in settings.sender else None
    msg["Message-ID"] = email.utils.make_msgid("syntraf", domain=domain)
    msg.set_content(text)
    msg.add_alternative(html_text, subtype="html")
    return msg


# ------------------------------------------------------------------------------------------------------- envoi

def deliver(msg, settings):
    """Remet un message au relais. Délai SMTP_TIMEOUT_S par opération ; authentification seulement avec un
    utilisateur."""
    context = ssl.create_default_context()
    if not settings.tls_verify:  # relais interne à certificat auto-signé : choisi explicitement dans les réglages
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if settings.security == "ssl":
        client = smtplib.SMTP_SSL(settings.host, settings.port, timeout=SMTP_TIMEOUT_S, context=context)
    else:
        client = smtplib.SMTP(settings.host, settings.port, timeout=SMTP_TIMEOUT_S)
    with client:
        client.ehlo()
        if settings.security == "starttls":
            client.starttls(context=context)
            client.ehlo()
        if settings.user:
            client.login(settings.user, settings.password)
        client.send_message(msg)


def _error_text(exc, settings):
    if isinstance(exc, UnicodeError):  # le texte d'origine cite le caractère et sa position dans le mot de passe
        return "Encoding error: the user name, the password or an address contains a non-ASCII character"
    text = _one_line(f"{type(exc).__name__}: {exc}")[:300]
    return text.replace(settings.password, "«masked»") if settings.password else text


class Herald:
    def __init__(self, capacity=1000, wave_s=WAVE_S, wave_max_s=WAVE_MAX_S, retry_s=RETRY_S, sender=None,
                 maintenance=None, compose=None):
        self.settings, self.groups, self.config_path = Settings(), {}, None
        self.wave_s, self.wave_max_s, self.retry_s = wave_s, wave_max_s, tuple(retry_s)
        self.sender = sender or deliver
        self.compose = compose or globals()["compose"]
        self.maintenance = maintenance  # fn(alerte, maintenant) -> bool ; None : fenêtres du fichier de configuration
        self._queue = queue.Queue(maxsize=capacity)
        self._lock = threading.Lock()
        self._stats = {"sent": 0, "failed": 0, "dropped": 0, "last_sent": None, "last_error": "",
                       "last_error_time": None}
        self._stop = threading.Event()
        self._thread = None
        # clé d'alerte → destinataires de son ouverture : la fermeture va aux mêmes (groupe supprimé ou passé de
        # « off » à la liste par défaut entre-temps) ; fil HERALD seulement
        self._announced = {}

    def configure(self, settings, groups, config_path=None):
        with self._lock:
            self.settings, self.groups = settings, dict(groups or {})
            self.config_path = config_path or self.config_path
            if settings.enabled and (self._thread is None or not self._thread.is_alive()):
                self._stop.clear()
                self._thread = threading.Thread(target=self._run, name="HERALD", daemon=True)
                self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(2)

    def notify(self, event, alert):
        """Auditeur du carnet d'alertes : jamais d'attente, jamais d'exception."""
        s = self.settings
        if not s.enabled or (event == "close" and not s.send_close):
            return  # (destinataires d'une ouverture retenus pour rien : bornés à MAX_REMEMBERED)
        try:  # groupes et heure de l'événement : destinataires et maintenance sont jugés à cet instant
            self._queue.put_nowait((event, alert, self.groups, time.time()))
        except queue.Full:
            with self._lock:
                self._stats["dropped"] += 1

    def status(self):
        s = self.settings
        with self._lock:
            out = dict(self._stats)
        out.update(enabled=s.enabled, queued=self._queue.qsize(),
                   target=f"{s.security}://{s.host}:{s.port}" if s.enabled else "")
        return out

    # -- fil d'envoi

    def _run(self):
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=1)
            except queue.Empty:
                continue
            wave = [first]
            start = last = time.monotonic()
            while not self._stop.is_set():
                left = min(last + self.wave_s, start + self.wave_max_s) - time.monotonic()
                if left <= 0:
                    break
                try:
                    wave.append(self._queue.get(timeout=left))
                except queue.Empty:
                    break
                last = time.monotonic()
            try:
                self._dispatch(wave)
            except Exception as exc:  # noqa: BLE001 - le fil ne meurt jamais
                self._failed(exc, self.settings)

    def _coverage(self):
        """fn(alerte, instant) -> couverte par une fenêtre de maintenance à cet instant."""
        if self.maintenance is not None:
            return self.maintenance
        from lib import st_maintenance
        try:
            windows = st_maintenance.load(self.config_path) if self.config_path else []
        except Exception as exc:  # noqa: BLE001 - sans fenêtres lisibles, on prévient plutôt que de se taire
            log.warning(f"ALERT EMAIL: MAINTENANCE WINDOWS NOT READ: {type(exc).__name__}: {exc}")
            windows = []
        by_minute = {}

        def covered(alert, at):
            minute = int(at // 60)
            if minute not in by_minute:
                by_minute[minute] = st_maintenance.Maintenance(windows, at)
            return alert_covered(by_minute[minute], alert)
        return covered

    def _remember(self, key, to):
        self._announced.pop(key, None)
        self._announced[key] = to
        while len(self._announced) > MAX_REMEMBERED:
            self._announced.pop(next(iter(self._announced)))

    def _dispatch(self, wave):
        s = self.settings
        if not s.enabled:
            return
        covered = self._coverage()
        by_list = {}
        for event, alert, groups, at in wave:
            key = tuple(alert.get("key") or ())
            if event == "open":
                to = () if covered(alert, at) else recipients(alert, groups, s.to)
                if key:
                    self._remember(key, to)
            else:
                to = self._announced.pop(key, None) if key else None
                if to is None:  # ouverte avant le démarrage du serveur ou de HERALD
                    to = () if covered(alert, at) else recipients(alert, groups, s.to)
                if not s.send_close:
                    continue
            if to:
                by_list.setdefault(to, []).append((event, alert))
        for to, events in by_list.items():
            self._send_with_retries(to, events)

    def _send_with_retries(self, to, events):
        delays = (0,) + self.retry_s
        for i, delay in enumerate(delays):
            if delay and self._stop.wait(delay):
                return
            s = self.settings  # réglages en vigueur à cet essai (corrigés entre-temps, par exemple)
            if not s.enabled:
                return
            try:
                msg = self.compose(events, to, s, time.time(), socket.gethostname())
                self.sender(msg, s)
            except Exception as exc:  # noqa: BLE001
                log.warning(f"ALERT EMAIL NOT SENT (TRY {i + 1}/{len(delays)}): {_error_text(exc, s)}")
                if i == len(delays) - 1:
                    self._failed(exc, s)
                continue
            with self._lock:
                self._stats["sent"] += 1
                self._stats["last_sent"] = time.time()
            return

    def _failed(self, exc, s):
        with self._lock:
            self._stats["failed"] += 1
            self._stats["last_error"] = _error_text(exc, s)
            self._stats["last_error_time"] = time.time()

    # -- courriel d'essai

    def send_test(self, to=None, actor="", wait_s=TEST_WAIT_S):
        s = self.settings
        if not s.enabled:
            raise ValueError("Alert emails are not configured: set an SMTP relay first")
        to = tuple(to or s.to)
        if not to:
            raise ValueError("No recipient: set the default recipients first")
        result = {"ok": False, "error": "", "to": list(to)}

        def run():
            try:
                self.sender(compose_test(s, to, time.time(), socket.gethostname(), actor), s)
                result["ok"] = True
            except Exception as exc:  # noqa: BLE001
                result["error"] = _error_text(exc, s)
        worker = threading.Thread(target=run, name="HERALD_TEST", daemon=True)
        worker.start()
        worker.join(wait_s)
        if worker.is_alive():
            result["error"] = f"No answer from the relay after {int(wait_s)} s"
        with self._lock:
            if result["ok"]:
                self._stats["last_sent"] = time.time()
            else:
                self._stats["last_error"], self._stats["last_error_time"] = result["error"], time.time()
        return result


def alert_covered(m, alert):
    """Même règle que les évaluateurs (st_baseline.evaluate / evaluate_health, st_targets_server)."""
    if alert.get("KIND") == "target":
        return m.covers_node(alert.get("SERVER"))
    if alert.get("MESH_GROUP") == "SYNTRAF" or alert.get("KIND") == "health":
        subject = str(alert.get("SUBJECT") or "")
        if alert.get("METRIC") == "flow_no_data" and ":" in subject:  # « groupe:émetteur>récepteur »
            return m.covers_flow(subject.split(":", 1)[0], alert.get("CLIENT"), alert.get("SERVER"))
        return bool(subject) and m.covers_node(subject) or (
            bool(alert.get("SERVER")) and m.covers_flow(None, alert.get("CLIENT"), alert.get("SERVER")))
    return m.covers_flow(alert.get("MESH_GROUP"), alert.get("CLIENT"), alert.get("SERVER"))


HERALD = Herald()


def install(global_section, mesh_groups, config_path=None):
    """Au démarrage du serveur, et à chaque changement des réglages ou des mesh groups."""
    from lib import st_baseline
    groups = {}
    for g in mesh_groups or []:
        uid, value = str(g.get("UID")), g.get("ALERT_EMAIL")
        if group_setting_error(value):  # fichier édité à la main : la liste par défaut s'applique, et on le dit
            log.warning(f"ALERT EMAIL: MESH GROUP {uid}: INVALID ALERT_EMAIL {str(value)[:80]!r}, DEFAULT RECIPIENTS USED")
            continue
        if group_value(value):
            groups[uid] = group_value(value)
    HERALD.configure(Settings.from_global(global_section), groups, config_path)
    if HERALD.notify not in st_baseline.ALERT_LISTENERS:
        st_baseline.ALERT_LISTENERS.append(HERALD.notify)
