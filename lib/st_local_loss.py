"""Pertes dans la pile locale du poste : ce que la sonde jette elle-même, avant ou après le réseau.

Une perte mesurée entre deux sondes peut avoir lieu dans le poste qui reçoit (carte et pilote, file du noyau, tampon
de la socket UDP d'iperf3 qui déborde quand iperf3 lit trop lentement) ou qui émet (file de sortie, tampon d'envoi).
La sonde relève ces compteurs et les cumule depuis son démarrage (Meter) ; le serveur en garde 15 min par sonde et
dit, au diagnostic, ce que le poste a jeté sur les 10 dernières minutes.

- Linux : /proc/net/snmp (UDP : RcvbufErrors, SndbufErrors, InErrors), /proc/net/softnet_stat (file du noyau avant
  UDP : dropped, time_squeeze), /proc/net/udp (pertes PAR SOCKET : celles des écouteurs iperf3, flux par flux, sans
  le bruit des autres programmes), plafond des tampons (net.core.rmem_max, rmem_default).
- Windows : GetUdpStatisticsEx2 / GetUdpStatisticsEx (iphlpapi, ctypes, rien de traduit) : InErrors, global à tout
  le poste (pas de compteur par socket).
- Les deux : la carte vers le serveur (psutil : dropin, errin, dropout, errout). Linux compte dans rx_dropped les
  trames d'un protocole inconnu (LLDP, VLAN non configuré) : une information, pas une preuve.

Transport : champ « local_loss » du message SAVE_STATS_METRIC (un serveur plus ancien l'ignore).
Bibliothèque standard (psutil s'il est là).
"""
import collections
import sys
import threading

COUNTERS = ("nic_rx_dropped", "nic_rx_errors", "nic_tx_dropped", "nic_tx_errors", "udp_rcvbuf_errors",
            "udp_sndbuf_errors", "udp_in_errors", "udp_in_datagrams", "softnet_dropped", "softnet_squeezed",
            "app_received", "app_lost")
OS_NAMES = ("linux", "windows", "other")
MAX_PORTS = 1024
MAX_VALUE = 2 ** 63 - 1
WINDOW_S = 600  # fenêtre du diagnostic, et de l'ouverture des alertes
# Une alerte ouverte est tenue tant que le poste a jeté quelque chose dans l'heure : des rafales toutes les 15 min
# la refermaient entre deux (fenêtre de 10 min) puis la rouvraient, 40 courriels par jour (audit de 61a2f98)
HOLD_WINDOW_S = 3600
HISTORY_S = HOLD_WINDOW_S  # historique gardé par le serveur
HISTORY_MAX = 2000  # garde-fou : une sonde qui enverrait ses stats en rafale


def os_name(platform=None):
    p = platform or sys.platform
    return "linux" if p.startswith("linux") else "windows" if p.startswith("win") else "other"


# ---------------------------------------------------------------------------------------- lecture (sonde)

def parse_snmp_udp(text):
    """Compteurs UDP de /proc/net/snmp (la ligne « Udp: », pas « UdpLite: »)."""
    lines = [line.split() for line in str(text or "").splitlines() if line.startswith("Udp:")]
    if len(lines) < 2:
        return {}
    names, values = lines[0][1:], lines[1][1:]
    try:
        table = dict(zip(names, (int(v) for v in values)))
    except ValueError:
        return {}
    out = {}
    for key, name in (("udp_in_errors", "InErrors"), ("udp_rcvbuf_errors", "RcvbufErrors"),
                      ("udp_sndbuf_errors", "SndbufErrors"), ("udp_in_datagrams", "InDatagrams")):
        if name in table:
            out[key] = table[name]
    return out


def parse_softnet(text):
    """/proc/net/softnet_stat : une ligne par cœur, en hexadécimal ; 2e colonne = paquets jetés (file pleine),
    3e = fois où le traitement a dû s'interrompre faute de temps (time_squeeze)."""
    dropped = squeezed = 0
    seen = False
    for line in str(text or "").splitlines():
        cols = line.split()
        if len(cols) < 3:
            continue
        try:
            d, s = int(cols[1], 16), int(cols[2], 16)
        except ValueError:
            continue
        dropped, squeezed, seen = dropped + d, squeezed + s, True
    return {"softnet_dropped": dropped, "softnet_squeezed": squeezed} if seen else {}


def parse_proc_net_udp(text):
    """{port local: pertes} de /proc/net/udp (dernière colonne « drops »), sommées sur les sockets d'un même port."""
    out = {}
    for line in str(text or "").splitlines()[1:]:
        cols = line.split()
        if len(cols) < 13:
            continue
        try:
            port = int(cols[1].rsplit(":", 1)[1], 16)
            drops = int(cols[-1])
        except (IndexError, ValueError):
            continue
        out[port] = out.get(port, 0) + drops
    return out


def _read_text(path):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _read_int(path):
    try:
        return int(_read_text(path).strip())
    except ValueError:
        return None


def _nic_counters(nic):
    if not nic:
        return {}
    try:
        import psutil
        c = psutil.net_io_counters(pernic=True).get(nic)
    except Exception:  # noqa: BLE001 - psutil absent ou carte disparue
        return {}
    if c is None:
        return {}
    return {"nic_rx_dropped": c.dropin, "nic_rx_errors": c.errin, "nic_tx_dropped": c.dropout,
            "nic_tx_errors": c.errout}


def _windows_udp():
    """InErrors et InDatagrams de UDP sur IPv4 (GetUdpStatisticsEx2, 64 bits, Windows 10 1709 et plus ; sinon
    GetUdpStatisticsEx). Vérifié le 2026-12-08 sur Windows 11 : une socket dont le tampon déborde ne touche PAS
    InErrors, mais InDatagrams compte le datagramme avant que la socket le jette (5 000 envoyés, 6 lus, InDatagrams
    +5 330, InErrors +0). D'où la borne de bound() : pertes locales ≤ datagrammes livrés − datagrammes lus."""
    import ctypes
    from ctypes import wintypes
    iphlpapi = ctypes.WinDLL("iphlpapi")
    af_inet = 2

    class MIB_UDPSTATS2(ctypes.Structure):  # noqa: N801 - nom de l'API
        _fields_ = [("dw64InDatagrams", ctypes.c_uint64), ("dwNoPorts", wintypes.DWORD),
                    ("dwInErrors", wintypes.DWORD), ("dw64OutDatagrams", ctypes.c_uint64),
                    ("dwNumAddrs", wintypes.DWORD)]

    class MIB_UDPSTATS(ctypes.Structure):  # noqa: N801
        _fields_ = [("dwInDatagrams", wintypes.DWORD), ("dwNoPorts", wintypes.DWORD), ("dwInErrors", wintypes.DWORD),
                    ("dwOutDatagrams", wintypes.DWORD), ("dwNumAddrs", wintypes.DWORD)]

    for fname, struct in (("GetUdpStatisticsEx2", MIB_UDPSTATS2), ("GetUdpStatisticsEx", MIB_UDPSTATS)):
        fn = getattr(iphlpapi, fname, None)
        if fn is None:
            continue
        stats = struct()
        if fn(ctypes.byref(stats), af_inet) == 0:
            received = stats.dw64InDatagrams if struct is MIB_UDPSTATS2 else stats.dwInDatagrams
            return {"udp_in_errors": int(stats.dwInErrors), "udp_in_datagrams": int(received)}
    return {}


class AppCounter:
    """Datagrammes lus et perdus par les iperf3 de la sonde (intervalles du sens reçu, lib/st_influxdb.save_to_server),
    cumulés depuis le démarrage : la part de UDP que SYNTRAF a vraiment lue."""

    def __init__(self):
        self._lock = threading.Lock()
        self.received = self.lost = 0
        self.by_peer = {}  # {pair émetteur: datagrammes perdus} : relie les pertes d'un écouteur à son flux

    def add(self, packet_total, packet_loss, peer=None):
        try:
            total, lost = int(float(packet_total)), max(0, int(float(packet_loss)))
        except (TypeError, ValueError):
            return
        if total < 0 or lost > total:
            return
        with self._lock:
            self.received += total - lost
            self.lost += lost
            if isinstance(peer, str) and peer and (peer in self.by_peer or len(self.by_peer) < MAX_PORTS):
                self.by_peer[peer] = self.by_peer.get(peer, 0) + lost

    def lost_by_peer(self):
        with self._lock:
            return dict(self.by_peer)

    def snapshot(self):
        with self._lock:
            return {"app_received": self.received, "app_lost": self.lost}


APP = AppCounter()


def read_counters(nic, ports):
    """(compteurs, {port: pertes} des ports demandés, plafonds des tampons) à l'instant ; un compteur illisible est
    absent. Peut lever : Collector s'en charge."""
    counters, socket_drops = dict(_nic_counters(nic)), {}
    limits = {"rcvbuf_max": None, "rcvbuf_default": None, "sndbuf_max": None}
    counters.update(APP.snapshot())
    system = os_name()
    if system == "linux":
        counters.update(parse_snmp_udp(_read_text("/proc/net/snmp")))
        counters.update(parse_softnet(_read_text("/proc/net/softnet_stat")))
        if ports:
            # écouteur sans -B : socket AF_INET6 double pile, listée seulement dans /proc/net/udp6
            table = parse_proc_net_udp(_read_text("/proc/net/udp"))
            for port, drops in parse_proc_net_udp(_read_text("/proc/net/udp6")).items():
                table[port] = table.get(port, 0) + drops
            socket_drops = {p: table[p] for p in ports if p in table}
        # iperf3 vérifie SO_SNDBUF puis SO_RCVBUF : les deux plafonds comptent
        limits = {"rcvbuf_max": _read_int("/proc/sys/net/core/rmem_max"),
                  "rcvbuf_default": _read_int("/proc/sys/net/core/rmem_default"),
                  "sndbuf_max": _read_int("/proc/sys/net/core/wmem_max")}
    elif system == "windows":
        try:
            counters.update(_windows_udp())
        except Exception:  # noqa: BLE001 - API absente : la carte reste
            pass
    return counters, socket_drops, limits


def peers_by_port(generated_for_probe):
    """{port: pair qui émet vers cet écouteur} d'après la configuration générée d'une sonde (côté serveur)."""
    out = {}
    for listener in list(((generated_for_probe or {}).get("LISTENERS") or {}).values()):
        port, peer = (listener or {}).get("PORT"), (listener or {}).get("UID_CLIENT")
        if port not in (None, "") and peer:
            out[str(port)] = str(peer)
    return out


def wanted_buffer(generated, uid):
    """Plus grand tampon UDP (SOCKET_BUFFER, octets) demandé par un flux auquel la sonde prend part, en émission ou
    en réception (iperf3 l'applique aux deux bouts) ; None sans tampon réglé."""
    from lib.st_conf_validation import socket_buffer_bytes
    sizes = []
    for source, cfg in (generated or {}).items():
        for c in list(((cfg or {}).get("CONNECTORS") or {}).values()):
            if source == uid or (c or {}).get("UID_SERVER") == uid:
                size = socket_buffer_bytes((c or {}).get("SOCKET_BUFFER"))
                if size:
                    sizes.append(size)
    return max(sizes) if sizes else None


def listener_ports(config):
    """Ports des écouteurs iperf3 de la sonde (configuration reçue du serveur)."""
    ports = set()
    for listener in list(((config or {}).get("LISTENERS") or {}).values()):
        try:
            port = int((listener or {}).get("PORT"))
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            ports.add(port)
    return ports


class Meter:
    """Cumule les augmentations des compteurs depuis la première lecture (la référence). Un compteur qui recule
    (socket rouverte par un iperf3 relancé, compteur 32 bits qui reboucle) repart de sa nouvelle valeur."""

    def __init__(self):
        self._prev, self._port_prev = {}, {}
        self.totals, self.ports = {}, {}
        self._first = True  # première lecture : référence ; ensuite, une socket nouvelle compte tout

    @staticmethod
    def _step(prev, value):
        return value - prev if value >= prev else value

    def forget(self, prefix):
        """Les compteurs prefix* repartent d'une nouvelle référence (autre carte : ses compteurs ne sont pas neufs)."""
        for key in [k for k in self._prev if k.startswith(prefix)]:
            del self._prev[key]

    def update(self, counters, socket_drops):
        for key, value in counters.items():
            if key in self._prev:
                self.totals[key] = self.totals.get(key, 0) + self._step(self._prev[key], value)
            else:
                self.totals.setdefault(key, 0)
            self._prev[key] = value
        for port in list(self.ports):
            if port not in socket_drops:
                self.ports.pop(port, None)
                self._port_prev.pop(port, None)
        for port, value in socket_drops.items():
            if port in self._port_prev:
                self.ports[port] = self.ports.get(port, 0) + self._step(self._port_prev[port], value)
            else:  # socket née après la première lecture (iperf3 relancé) : ses pertes sont neuves
                self.ports[port] = self.ports.get(port, 0) + (0 if self._first else value)
            self._port_prev[port] = value
        self._first = False


class Collector:
    """Côté sonde : une lecture à chaque envoi des stats du poste ; ne lève jamais."""

    def __init__(self):
        self.meter = Meter()
        self.limits = {"rcvbuf_max": None, "rcvbuf_default": None, "sndbuf_max": None}
        self._nic = None

    def collect(self, config, nic=None):
        try:
            if nic != self._nic:
                self.meter.forget("nic_")
                self._nic = nic
            counters, socket_drops, limits = read_counters(nic, listener_ports(config))
            self.meter.update(counters, socket_drops)
            self.limits = limits
        except Exception:  # noqa: BLE001 - une indication, jamais une panne de la sonde
            pass
        return {"os": os_name(), "totals": dict(self.meter.totals),
                "ports": {str(p): v for p, v in sorted(self.meter.ports.items())},
                "peer_lost": APP.lost_by_peer(), **self.limits}


# ----------------------------------------------------------------------------------------- côté serveur

def _count(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return None
    if value < 0 or value > MAX_VALUE:
        return None
    return int(value)


def clean(raw):
    """Ce que le serveur garde du champ local_loss d'une sonde (types et bornes vérifiés), ou None."""
    if not isinstance(raw, dict):
        return None
    system = raw.get("os") if raw.get("os") in OS_NAMES else "other"
    totals = raw.get("totals") if isinstance(raw.get("totals"), dict) else {}
    ports = raw.get("ports") if isinstance(raw.get("ports"), dict) else {}
    out_totals = {}
    for key in COUNTERS:
        if key in totals and _count(totals[key]) is not None:
            out_totals[key] = _count(totals[key])
    out_ports = {}
    for port, value in ports.items():
        if len(out_ports) >= MAX_PORTS:
            break
        try:
            number = int(str(port))
        except ValueError:
            continue
        if 1 <= number <= 65535 and _count(value) is not None:
            out_ports[str(number)] = _count(value)
    peer_lost = None  # absent : sonde qui ne les compte pas par pair (le verdict se rabat sur le total)
    if isinstance(raw.get("peer_lost"), dict):
        peer_lost = {}
        for peer, value in raw["peer_lost"].items():
            if len(peer_lost) >= MAX_PORTS:
                break
            if isinstance(peer, str) and 0 < len(peer) <= 64 and _count(value) is not None:
                peer_lost[peer] = _count(value)
    return {"os": system, "totals": out_totals, "ports": out_ports, "peer_lost": peer_lost,
            "rcvbuf_max": _count(raw.get("rcvbuf_max")), "rcvbuf_default": _count(raw.get("rcvbuf_default")),
            "sndbuf_max": _count(raw.get("sndbuf_max"))}


_LOCK = threading.Lock()


def record(obj_client, cleaned, now):
    """Ajoute une lecture à l'historique de la sonde (15 min)."""
    if not cleaned:
        return
    with _LOCK:
        history = getattr(obj_client, "local_loss_history", None)
        if not isinstance(history, collections.deque):
            history = collections.deque(maxlen=HISTORY_MAX)
            obj_client.local_loss_history = history
        history.append((now, cleaned))
        while history and history[0][0] < now - HISTORY_S:
            history.popleft()


def recent(obj_client, now, window_s=WINDOW_S):
    """Augmentation de chaque compteur sur la fenêtre (lectures des window_s dernières secondes ; une baisse = sonde
    redémarrée, sa nouvelle valeur compte), avec la durée réellement couverte (span_s) ; None sans historique."""
    with _LOCK:
        history = list(getattr(obj_client, "local_loss_history", None) or [])
    samples = [(t, s) for t, s in history if t >= now - window_s]
    if not samples:
        return None
    totals, ports, peers = {}, {}, {}
    for (_, prev), (_, cur) in zip(samples, samples[1:]):
        for name, previous, current, out in (("totals", prev["totals"], cur["totals"], totals),
                                              ("ports", prev["ports"], cur["ports"], ports),
                                              ("peer_lost", prev.get("peer_lost") or {}, cur.get("peer_lost") or {},
                                               peers)):
            for key, value in current.items():
                if key in previous:
                    out[key] = out.get(key, 0) + (value - previous[key] if value >= previous[key] else value)
                elif name != "totals":  # socket ouverte, ou premier datagramme perdu d'un pair : tout est neuf
                    out[key] = out.get(key, 0) + value
    last = samples[-1][1]
    for key in last["totals"]:
        totals.setdefault(key, 0)
    for key in last["ports"]:
        ports.setdefault(key, 0)
    return {"os": last["os"], "span_s": round(samples[-1][0] - samples[0][0]), "totals": totals,
            "ports": {k: ports[k] for k in last["ports"]}, "rcvbuf_max": last.get("rcvbuf_max"),
            "rcvbuf_default": last.get("rcvbuf_default"), "sndbuf_max": last.get("sndbuf_max"),
            "peer_lost": peers if isinstance(last.get("peer_lost"), dict) else None, "cumulated": last}


# ------------------------------------------------------------------------------------------------ verdict

MIN_SPAN_S = 60
# Flux bidirectionnel : le client derrière un NAT envoie un keepalive vers l'écouteur toutes les KEEPALIVE_INTERVAL_S ;
# il tombe dans la socket émettrice du serveur iperf3, jamais lue. Marge : relances d'iperf3 (un envoi à chaque départ).
KEEPALIVE_INTERVAL_S = 15  # = lib/st_nat.KEEPALIVE_INTERVAL_S
KEEPALIVE_MARGIN = 5


def selftest_disturbs(selftest, window_s=WINDOW_S):
    """L'auto-test tourne, ou son trafic en boucle locale tombe dans la fenêtre du diagnostic : les compteurs UDP
    globaux du poste (débordements, file du noyau, borne Windows) le comptent avec le reste, sans moyen de l'en
    séparer ; ils sont mis de côté au lieu d'être corrigés."""
    if not isinstance(selftest, dict):
        return False
    if selftest.get("running"):
        return True
    ago = selftest.get("ago_s")
    return isinstance(ago, (int, float)) and not isinstance(ago, bool) and ago <= window_s


def bidir_ports(generated, uid):
    """Ports des écouteurs de la sonde qui reçoivent des maintiens NAT : flux bidirectionnel d'un pair qui entretient
    sa correspondance NAT (lib/st_nat.keepalive_wanted, éteint par défaut). Sans maintien, pas de tolérance : de
    vraies pertes s'y cacheraient."""
    from lib.st_nat import keepalive_wanted
    out = set()
    for source, cfg in (generated or {}).items():
        if source == uid:
            continue
        for c in list(((cfg or {}).get("CONNECTORS") or {}).values()):
            if (c or {}).get("UID_SERVER") == uid and keepalive_wanted(c) and c.get("PORT") not in (None, ""):
                out.add(str(c["PORT"]))
    return out


def _granted(r):
    """Plus grand tampon UDP que Linux accorde à iperf3 (2 × min(rmem_max, wmem_max)) ; None ailleurs ou inconnu."""
    caps = [r.get(k) for k in ("rcvbuf_max", "sndbuf_max") if r.get(k)]
    return 2 * min(caps) if r.get("os") == "linux" and caps else None


def _figures(r, peers_by_port, selftest, bidir, window_s=WINDOW_S):
    """Chiffres communs au diagnostic (assess) et aux alertes (alerts), d'après recent(window_s)."""
    span = int(r.get("span_s") or 0)
    aside = selftest_disturbs(selftest, window_s)
    t = r.get("totals") or {}
    lost = t.get("app_lost", 0)
    ports = r.get("ports") or {}
    sock = sum(ports.values())
    by_peer = r.get("peer_lost")
    keepalives = span // KEEPALIVE_INTERVAL_S + KEEPALIVE_MARGIN

    # pertes des sockets que iperf3 a aussi vues : sommées par pair (un pair membre de deux mesh groups a deux
    # écouteurs), bornées par ce qu'iperf3 a perdu sur ce pair, puis par ce qu'il a perdu en tout
    per_peer, unknown = {}, 0
    for port, n in ports.items():
        if port in bidir:  # keepalives NAT sur la socket émettrice : seul le surplus peut être une perte de mesure
            n = max(0, n - keepalives)
        peer = peers_by_port.get(port)
        if not isinstance(by_peer, dict) or peer is None:
            unknown += n if lost else 0  # sonde sans compte par pair, ou écouteur inconnu : le total décide
        else:
            per_peer[peer] = per_peer.get(peer, 0) + n
    sock_lost = sum(min(n, by_peer.get(peer, 0)) for peer, n in per_peer.items()) + unknown
    rcvbuf = 0 if aside else t.get("udp_rcvbuf_errors", 0)
    return {"mins": max(1, round(span / 60)), "aside": aside, "lost": lost, "sock": sock,
            "sock_lost": sock_lost,
            "rcvbuf": rcvbuf, "softnet": 0 if aside else t.get("softnet_dropped", 0),
            "rest": max(0, rcvbuf - sock),  # hors des écouteurs : connecteurs BIDIR (port éphémère), autres programmes
            "nic_err": t.get("nic_rx_errors", 0),
            "tx": t.get("nic_tx_dropped", 0) + t.get("nic_tx_errors", 0) + (0 if aside else t.get("udp_sndbuf_errors", 0))}


# Alertes de santé : chacune s'ouvre à ALERT_MIN_DROPS datagrammes sur 10 min (en dessous : bruit qui ne fausse pas la
# mesure) et ne se referme que sous ALERT_CLOSE_DROPS ; entre les deux, elle garde son état (fenêtre glissante : un seuil
# unique la faisait battre, un courriel à chaque ouverture ; à 3, encore 8 ouvertures par jour pour 5 pertes / 10 min).
# Une alerte par cause : réunies, un rejet isolé d'une autre cause (envoi, carte : compteurs de tout le poste) tenait
# ouverte des jours une alerte ouverte par les sockets d'iperf3, avec son texte d'origine (audit de 1e9965f).
ALERT_MIN_DROPS = 10
ALERT_CLOSE_DROPS = 1  # refermée quand le poste n'a plus rien jeté de cette cause sur 10 min
# Seulement des preuves : la file du noyau et les débordements hors des écouteurs comptent tout le trafic du poste,
# pas les datagrammes de mesure jetés. Aucun seuil sur leur part des pertes d'iperf3 ne séparait le poste du réseau quand
# les deux perdent par rafales (quatre audits : jusqu'à 24 ouvertures par jour, ou une alerte ouverte des jours). Ils
# restent dans le diagnostic de la sonde (assess).
LOCAL_ALERTS = ("probe_local_loss", "probe_card_errors", "probe_send_drops")


def _verdict(drops, held, text, ok):
    """Hystérésis d'une alerte : ouverte à ALERT_MIN_DROPS sur 10 min, tenue (None) tant que l'heure en compte au
    moins ALERT_CLOSE_DROPS (held), puis refermée."""
    if drops >= ALERT_MIN_DROPS:
        return {"anomalous": True, "explanation": text}
    if max(drops, held) >= ALERT_CLOSE_DROPS:
        return None
    return {"anomalous": False, "explanation": ok}


def alerts(uid, r, peers_by_port, wanted_buffer=None, selftest=None, bidir=(), held=None):
    """Alertes de santé des pertes venues du poste (lib/st_baseline.health_checks), mêmes chiffres que assess() :
    {métrique de LOCAL_ALERTS: {"anomalous", "explanation"} ou None}. None : rien à juger (pas de statistiques
    récentes, historique court) ou entre les deux seuils (l'alerte garde alors son état,
    lib/st_baseline.health_unknown).
    - probe_local_loss (Linux) : tampon refusé ; datagrammes jetés dans les sockets d'iperf3 et qu'iperf3 a perdus.
      Windows : le débordement d'une socket n'y est compté nulle part, l'alerte ne s'y ouvre jamais (et se referme si
      elle l'était).
    - probe_card_errors : erreurs de la carte en réception, comptées tant qu'iperf3 perd.
    - probe_send_drops : pertes à l'envoi (les pairs les comptent).
    r : recent() sur WINDOW_S, qui ouvre ; held : recent() sur HOLD_WINDOW_S, qui tient une alerte ouverte (None :
    pas d'heure d'historique, r décide)."""
    out = dict.fromkeys(LOCAL_ALERTS)
    if not r:
        return out
    granted = _granted(r)
    if wanted_buffer and granted and wanted_buffer > granted:
        out["probe_local_loss"] = {"anomalous": True,
                                   "explanation": f"Flows of probe {uid} ask for a {wanted_buffer}-byte UDP buffer, the host grants at most {granted}: iperf3 refuses to measure"}
    if int(r.get("span_s") or 0) < MIN_SPAN_S:
        return out
    f = _figures(r, peers_by_port, selftest, bidir)
    h = _figures(held, peers_by_port, selftest, bidir, HOLD_WINDOW_S) if held and int(held.get("span_s") or 0) >= MIN_SPAN_S else f
    mins, lost, tx, hmins = f["mins"], f["lost"], f["tx"], h["mins"]
    if out["probe_local_loss"] is None and r.get("os") == "linux":
        exact = min(f["sock_lost"], lost)  # jamais plus que ce qu'iperf3 a perdu en tout
        out["probe_local_loss"] = _verdict(exact, min(h["sock_lost"], h["lost"]), f"Probe {uid} itself dropped {exact} of the {lost} datagrams iperf3 lost in the last {mins} min (UDP buffer of iperf3 full): these losses come from the host, not the network",
                                           f"Probe {uid} dropped no measurement datagram itself in the last {hmins} min")
    elif out["probe_local_loss"] is None:  # jamais ouverte ici ; refermée si elle l'était (ancienne version, autre système)
        out["probe_local_loss"] = {"anomalous": False, "explanation": f"Drops in the UDP buffers of probe {uid} cannot be counted on its system"}
    nic = min(f["nic_err"], lost)
    out["probe_card_errors"] = _verdict(nic, min(h["nic_err"], h["lost"]), f"Network card of probe {uid}: {f['nic_err']} receive errors in the last {mins} min while iperf3 lost {lost}: check the cable, the duplex setting and the card driver",
                                        f"Network card of probe {uid} caused no measurement loss in the last {hmins} min")
    out["probe_send_drops"] = _verdict(tx, h["tx"], f"Probe {uid} dropped {tx} datagrams while sending in the last {mins} min: its peers count them as losses",
                                       f"Probe {uid} dropped no datagram while sending in the last {hmins} min")
    return out


def _drops(f):
    """Rejets de chaque cause d'alerte, comptés comme alerts()."""
    return {"probe_local_loss": min(f["sock_lost"], f["lost"]), "probe_card_errors": min(f["nic_err"], f["lost"]),
            "probe_send_drops": f["tx"]}


def hold_until(obj_client, now, peers_by_port, selftest=None, bidir=(), step_s=60):
    """Heure vers laquelle l'heure glissante (HOLD_WINDOW_S) ne comptera plus aucun rejet de chaque cause, s'il n'en
    vient plus : une alerte tenue se referme alors (page Alertes). La plus courte fenêtre (multiple de step_s) qui
    contient un rejet date le dernier, à step_s près (borne haute) ; cherchée par dichotomie (une vingtaine de passes
    sur l'historique au plus, pas soixante). Estimation : la tolérance des maintiens NAT et la mise de côté de
    l'auto-test se calculent par fenêtre, comme dans alerts(). None : rien ne la tient, ou historique inconnu."""
    memo = {}

    def drops(k):
        if k not in memo:
            r = recent(obj_client, now, k * step_s)
            memo[k] = _drops(_figures(r, peers_by_port, selftest, bidir, k * step_s)) \
                if r and int(r.get("span_s") or 0) > 0 else dict.fromkeys(LOCAL_ALERTS, 0)
        return memo[k]
    out = dict.fromkeys(LOCAL_ALERTS)
    for metric in LOCAL_ALERTS:
        # tenue tant que les 10 min (WINDOW_S) OU l'heure comptent un rejet (alerts() : max des deux) : la plus
        # tardive des deux fins ; la tolérance des maintiens NAT, plus grande sur l'heure, peut la laisser vide
        ends = []
        for horizon in (WINDOW_S, HOLD_WINDOW_S):
            top = -(-horizon // step_s)
            if drops(top)[metric] < ALERT_CLOSE_DROPS:
                continue
            lo, hi = 1, top
            while lo < hi:
                mid = (lo + hi) // 2
                if drops(mid)[metric] >= ALERT_CLOSE_DROPS:
                    hi = mid
                else:
                    lo = mid + 1
            ends.append(now - lo * step_s + step_s + horizon)
        out[metric] = max(ends) if ends else None
    return out


EMPTY_INDEX = {"wanted_buffer": None, "bidir": frozenset()}


def probe_index(generated):
    """{sonde: {"wanted_buffer", "bidir"}} en une seule passe sur les flux de toutes les sondes ; mêmes valeurs que
    wanted_buffer(generated, uid) et bidir_ports(generated, uid) (qui reparcourent tout, pour une sonde). Une sonde
    absente : EMPTY_INDEX."""
    from lib.st_conf_validation import socket_buffer_bytes
    from lib.st_nat import keepalive_wanted
    out = {}

    def entry(uid):
        return out.setdefault(uid, {"wanted_buffer": None, "bidir": set()})
    for source, cfg in list((generated or {}).items()):
        for c in list(((cfg or {}).get("CONNECTORS") or {}).values()):
            c = c or {}
            server = c.get("UID_SERVER")
            size = socket_buffer_bytes(c.get("SOCKET_BUFFER"))
            if size:
                for uid in {source, server} - {None}:
                    e = entry(uid)
                    e["wanted_buffer"] = max(e["wanted_buffer"] or 0, size)
            if keepalive_wanted(c) and server is not None and server != source and c.get("PORT") not in (None, ""):
                entry(server)["bidir"].add(str(c["PORT"]))
    return out


def assess(r, peers_by_port, wanted_buffer=None, selftest=None, bidir=()):
    """(statut, détail, action) du contrôle « Local drops » du diagnostic, d'après recent() ; peers_by_port :
    {port: pair qui émet vers cet écouteur}. Chaque phrase est un gabarit entier (traduit d'un bloc par l'interface).

    Linux : pertes par socket (preuve flux par flux), débordements des tampons UDP, file du noyau, erreurs de la carte,
    pertes à l'envoi ; les rejets de la carte en réception ne sont qu'une information (protocoles inconnus comptés).
    Une perte dans la socket d'un écouteur n'est une perte de mesure que si iperf3 a perdu autant sur le flux de ce
    pair (peer_lost). bidir : écouteurs des flux bidirectionnels ; leur port reçoit aussi les keepalives NAT sur la
    socket émettrice du serveur iperf3, jamais lue (elle déborde sans dommage) : seules leurs pertes au-delà des
    keepalives possibles sur la durée couverte comptent. Les autres contrôles s'appliquent toujours.
    Windows : aucun compteur ne voit le tampon d'une socket déborder ; borne : le poste a jeté au plus
    (datagrammes livrés par UDP − datagrammes lus par iperf3), autres programmes compris. Si iperf3 a perdu plus que
    cette borne, le surplus s'est perdu avant le poste.
    wanted_buffer : plus grand tampon demandé par ses flux ; au-delà de ce que Linux accorde (2 × min(rmem_max,
    wmem_max)), iperf3 refuse de mesurer (échec du flux, pas une perte).
    selftest : lib/st_host_selftest.window_load ; voir selftest_disturbs()."""
    if not r:
        return "info", "Local drop counters: no recent statistics from the probe (older than this server, or the probe or the server just restarted)", None
    granted = _granted(r)
    if wanted_buffer and granted and wanted_buffer > granted:
        return ("fail", f"Its flows ask for a {wanted_buffer}-byte UDP buffer, this host grants at most {granted}: iperf3 refuses to measure",
                f"Raise net.core.rmem_max and net.core.wmem_max to at least {wanted_buffer} on the probe, or lower the Socket buffer of the mesh group")
    span = int(r.get("span_s") or 0)
    if span < MIN_SPAN_S:
        return "info", f"Not enough history yet ({span} s)", None
    f = _figures(r, peers_by_port, selftest, bidir)
    t, aside, mins, lost, tx = r.get("totals") or {}, f["aside"], f["mins"], f["lost"], f["tx"]
    nic_err, nic_drop = f["nic_err"], t.get("nic_rx_dropped", 0)
    ports, sock = r.get("ports") or {}, f["sock"]
    warns = []  # actions, de la plus probable à la moins probable
    if r.get("os") == "windows":
        if aside:
            detail = f"Last {mins} min: the host self-test is running or ran in this window, its loopback traffic is counted with the rest: the UDP counters are set aside until it is {WINDOW_S // 60} minutes old. iperf3 lost {lost} datagrams. Card: {nic_err} receive errors, {nic_drop} discards. Send drops: {tx}"
            bound = None
        else:
            if "udp_in_datagrams" in t and "app_received" in t:
                bound = max(0, t["udp_in_datagrams"] - t["app_received"])
            else:
                bound = lost
            # compteur UDP de tout le poste (autres programmes compris) : jamais plus que ce qu'iperf3 a perdu
            detail = f"Last {mins} min: iperf3 lost {lost} datagrams, the host dropped at most {min(bound, lost)} of them. Card: {nic_err} receive errors, {nic_drop} discards. Send drops: {tx}"
        if nic_err:
            warns.append("Check the cable, the duplex setting and the card driver")
        if tx:
            warns.append("Relieve the probe (CPU, other traffic) or lower the bandwidth of its flows")
        if warns:
            return "warn", detail, warns[0]
        if aside:
            return "info", detail, None
        if lost and bound >= lost:
            return "info", detail, "Run the host self-test on this page to see whether the host keeps up"
        return "ok", detail, None
    sock_lost, rcvbuf, softnet, rest = f["sock_lost"], f["rcvbuf"], f["softnet"], f["rest"]
    peers =", ".join(f"{peers_by_port.get(p, 'port ' + p)}: {n}" for p, n in sorted(ports.items()) if n)
    if aside and sock:
        detail = f"Last {mins} min: the host self-test is running or ran in this window, its loopback traffic is counted with the rest: the UDP buffer and kernel queue counters are set aside until it is {WINDOW_S // 60} minutes old. {sock} datagrams dropped in the measurement sockets (by peer: {peers}), {nic_err} card receive errors, {nic_drop} card discards, {tx} send drops. iperf3 lost {lost}"
    elif aside:
        detail = f"Last {mins} min: the host self-test is running or ran in this window, its loopback traffic is counted with the rest: the UDP buffer and kernel queue counters are set aside until it is {WINDOW_S // 60} minutes old. {sock} datagrams dropped in the measurement sockets, {nic_err} card receive errors, {nic_drop} card discards, {tx} send drops. iperf3 lost {lost}"
    elif sock:
        detail = f"Last {mins} min: {sock} datagrams dropped in the measurement sockets (by peer: {peers}), {rcvbuf} UDP buffer overflows, {softnet} kernel queue drops, {nic_err} card receive errors, {nic_drop} card discards, {tx} send drops. iperf3 lost {lost}"
    else:
        detail = f"Last {mins} min: {sock} datagrams dropped in the measurement sockets, {rcvbuf} UDP buffer overflows, {softnet} kernel queue drops, {nic_err} card receive errors, {nic_drop} card discards, {tx} send drops. iperf3 lost {lost}"
    if sock_lost or (rest and lost):
        rmax = r.get("rcvbuf_max")
        warns.append(f"Give iperf3 a larger UDP buffer (Socket buffer of the mesh group, within net.core.rmem_max: {rmax} bytes) or relieve the probe's CPU"
                     if rmax else "Give iperf3 a larger UDP buffer (Socket buffer of the mesh group) or relieve the probe's CPU")
    if softnet:
        warns.append("Relieve the probe's CPU or raise net.core.netdev_max_backlog")
    if nic_err:
        warns.append("Check the cable, the duplex setting and the card driver")
    if tx:
        warns.append("Relieve the probe (CPU, other traffic) or lower the bandwidth of its flows")
    if warns:
        return "warn", detail, warns[0]
    if sock or rest or nic_drop or aside:
        return "info", detail, None  # rien que iperf3 ait perdu : socket jamais lue, autre programme, rejet de carte
    return "ok", detail, None
