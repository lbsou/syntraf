"""Latence aller-retour entre sondes : TWAMP-Light (RFC 5357, paquets de test en mode non authentifié).

Chaque sonde ouvre un réflecteur UDP (GLOBAL.LATENCY_PORT) qui renvoie chaque paquet reçu, horodaté à la réception
et au renvoi. La sonde qui a le connecteur d'un pair l'interroge : c'est toujours celle qui est derrière un NAT
(elle n'a que des connecteurs), et sa requête sortante ouvre le passage de la réponse, comme pour iperf3 --bidir.
Le flux d'écho, continu et sortant, entretient lui-même la correspondance NAT.

RTT = (réception - envoi, horloge monotone de l'initiateur) - (renvoi - réception, horloge du réflecteur) : aucune
synchronisation d'horloges n'est nécessaire. Les paquets portent le DSCP du mesh group (même traitement que les
flux mesurés). Un paquet sans réponse dans le délai compte comme perdu.

Points écrits (une fois par intervalle du mesh group) : SYNTRAF_LATENCY{MESH_GROUP, CLIENT (pair), SERVER (sonde
qui mesure), UID} avec RTT_MS, RTT_MIN_MS, RTT_MAX_MS, LOSS_PCT (pertes des échos). Le serveur les accepte de la
sonde nommée SERVER, et s'en sert pour le MOS (lib/st_quality.py : latence d'un sens = RTT / 2).

Bibliothèque standard uniquement (la sonde légère n'a pas d'autre dépendance ici).
"""
import datetime as dt
import logging
import socket
import struct
import threading
import time

log = logging.getLogger("syntraf." + __name__)

NTP_OFFSET = 2208988800  # 1900 → 1970
PACKET_SIZE = 64          # envoi rembourré : la réponse (41 octets + bourrage) n'est jamais plus grande (RFC 5357 §4.2.1)
COUNT = 10                # paquets par intervalle, en train serré comme la voix (sinon rien ne se réordonne)
TRAIN_SPACING_S = 0.02    # 20 ms entre deux échos (une trame de voix)
TIMEOUT_S = 1.0
ERROR_ESTIMATE = 0x0001   # horloge non synchronisée (bit S à 0), échelle 0, multiplicateur 1
DEFAULT_PORT = 8620

_SENDER = struct.Struct("!IQH")                # numéro, horodatage, estimation d'erreur
_REPLY = struct.Struct("!IQHHQIQHHB")          # §4.2.1 : 41 octets
# Marquage DSCP (à la manière de la RFC 7750) : l'émetteur annonce dans son bourrage le DSCP qu'il veut ; le
# réflecteur rapporte, juste après le TTL, l'octet DSCP/ECN reçu. Un repère distingue ces octets d'un bourrage nul
# (une sonde plus ancienne) : sans lui, rien n'est annoncé ni rapporté.
_DSCP_FIELD = struct.Struct("!BB")             # (repère, DSCP voulu) dans l'envoi ; (TOS reçu, repère) dans la réponse
DSCP_MARK = 0xD5
# Test d'accessibilité (lib/st_reach.py) : un paquet portant, à cet endroit du bourrage, le jeton d'un test en cours
# est admis quelle que soit sa source, jusqu'à la fin du test
NONCE_OFFSET, NONCE_LEN = 16, 16
_TEST_NONCES = {}
_TEST_LOCK = threading.Lock()


def admit_test(nonce, until):
    with _TEST_LOCK:
        now = time.time()
        for n in [n for n, u in _TEST_NONCES.items() if u < now]:
            del _TEST_NONCES[n]
        _TEST_NONCES[bytes(nonce)] = until


def test_admitted(data, now=None):
    if len(data) < NONCE_OFFSET + NONCE_LEN:
        return False
    with _TEST_LOCK:
        until = _TEST_NONCES.get(bytes(data[NONCE_OFFSET:NONCE_OFFSET + NONCE_LEN]))
    return until is not None and (now if now is not None else time.time()) <= until


def to_ntp(t):
    secs = int(t) + NTP_OFFSET
    return (secs << 32) | int((t - int(t)) * (1 << 32))


def from_ntp(v):
    return (v >> 32) - NTP_OFFSET + (v & 0xFFFFFFFF) / (1 << 32)


def sender_packet(seq, t, dscp=None, nonce=None):
    head = _SENDER.pack(seq & 0xFFFFFFFF, to_ntp(t), ERROR_ESTIMATE)
    if dscp is not None:
        head += _DSCP_FIELD.pack(DSCP_MARK, int(dscp) & 0x3F)
    if nonce is not None:  # test d'accessibilité (lib/st_reach.py) : jeton dans le bourrage
        head = head.ljust(NONCE_OFFSET, b"\0") + bytes(nonce)
    return head.ljust(PACKET_SIZE, b"\0")


def parse_sender(pkt):
    seq, ts, err = _SENDER.unpack_from(pkt)
    dscp = None
    if len(pkt) >= _SENDER.size + _DSCP_FIELD.size:
        mark, value = _DSCP_FIELD.unpack_from(pkt, _SENDER.size)
        dscp = value & 0x3F if mark == DSCP_MARK else None
    return {"seq": seq, "ts": from_ntp(ts), "error": err, "dscp": dscp}


def reflect(pkt, received, sent, seq, ttl=255, received_tos=None):
    s = parse_sender(pkt)
    body = _REPLY.pack(seq & 0xFFFFFFFF, to_ntp(sent), ERROR_ESTIMATE, 0, to_ntp(received), s["seq"],
                       to_ntp(s["ts"]), s["error"], 0, ttl & 0xFF)
    if received_tos is not None and len(pkt) >= _REPLY.size + _DSCP_FIELD.size:  # seulement s'il tient
        body += _DSCP_FIELD.pack(int(received_tos) & 0xFF, DSCP_MARK)
    return body.ljust(min(len(pkt), PACKET_SIZE), b"\0")  # jamais plus grande que la requête (voir acceptable())


def reply_tos(sender, received_tos):
    """TOS de la réponse : le DSCP voulu par l'émetteur s'il l'annonce (le retour est ainsi vérifié pour lui-même,
    une réécriture à l'aller ne s'y répercute pas), sinon celui reçu."""
    if sender.get("dscp") is not None:
        return sender["dscp"] << 2
    return received_tos


def parse_reply(pkt):
    seq, sent, _, _, received, sseq, sts, _, _, _ = _REPLY.unpack_from(pkt)
    received_dscp = None
    if len(pkt) >= _REPLY.size + _DSCP_FIELD.size:
        tos, mark = _DSCP_FIELD.unpack_from(pkt, _REPLY.size)
        received_dscp = tos >> 2 if mark == DSCP_MARK else None
    return {"seq": seq, "sent": from_ntp(sent), "received": from_ntp(received), "sender_seq": sseq,
            "sender_ts": from_ntp(sts), "received_dscp": received_dscp}


def dscp_stats(sent, forward, reverse):
    """Par sens : part des paquets arrivés avec le DSCP envoyé (%), et le DSCP reçu : s'il y a eu réécriture, la valeur
    la plus fréquente parmi les paquets réécrits (ce qu'ils sont devenus), sinon le DSCP envoyé."""
    import collections
    out = {"DSCP_SENT": int(sent)}
    for suffix, values in (("FWD", forward), ("REV", reverse)):
        if values:
            out[f"DSCP_OK_PCT_{suffix}"] = round(100.0 * sum(1 for v in values if v == int(sent)) / len(values), 1)
            rewritten = [v for v in values if v != int(sent)]
            out[f"DSCP_RECV_{suffix}"] = collections.Counter(rewritten).most_common(1)[0][0] if rewritten else int(sent)
    return out


def rtt_ms(sent_mono, received_mono, reflector_received, reflector_sent):
    """RTT sans le temps passé dans le réflecteur (deux horloges, chacune pour ses propres intervalles)."""
    return max(((received_mono - sent_mono) - max(reflector_sent - reflector_received, 0.0)) * 1000, 0.0)


def stats(sent, rtts):
    loss = round(100.0 * (sent - len(rtts)) / sent, 1) if sent else 100.0
    if not rtts:
        return {"LOSS_PCT": 100.0}
    return {"RTT_MS": round(sum(rtts) / len(rtts), 2), "RTT_MIN_MS": round(min(rtts), 2),
            "RTT_MAX_MS": round(max(rtts), 2), "LOSS_PCT": loss}


def order_stats(replies, sent):
    """Réordonnancement et doublons, par sens (RFC 4737, forme simplifiée : un paquet est réordonné si son numéro
    est inférieur au plus grand déjà reçu). replies : réponses dans leur ordre d'arrivée chez nous.
    Aller : ordre d'arrivée au réflecteur (son numéro) des numéros de l'émetteur ; retour : ordre d'arrivée chez
    nous des numéros du réflecteur. Doublon aller : même numéro d'émetteur renvoyé deux fois par le réflecteur ;
    doublon retour : même réponse du réflecteur reçue deux fois."""
    seen_rev, unique, dup_rev, reordered_rev, high = set(), [], 0, 0, None
    for r in replies:
        if r["seq"] in seen_rev:
            dup_rev += 1
            continue
        seen_rev.add(r["seq"])
        unique.append(r)
        if high is not None and r["seq"] < high:
            reordered_rev += 1
        high = r["seq"] if high is None else max(high, r["seq"])
    seen_fwd, dup_fwd, reordered_fwd, high, forward = set(), 0, 0, None, 0
    for r in sorted(unique, key=lambda x: x["seq"]):
        if r["sender_seq"] in seen_fwd:
            dup_fwd += 1
            continue
        seen_fwd.add(r["sender_seq"])
        forward += 1
        if high is not None and r["sender_seq"] < high:
            reordered_fwd += 1
        high = r["sender_seq"] if high is None else max(high, r["sender_seq"])
    return {"REORDER_FWD_PCT": round(100.0 * reordered_fwd / forward, 1) if forward else 0.0,
            "REORDER_REV_PCT": round(100.0 * reordered_rev / len(unique), 1) if unique else 0.0,
            "DUP_FWD": dup_fwd, "DUP_REV": dup_rev}


def targets(config):
    """Pairs à interroger : ceux des connecteurs de cette sonde (une cible par pair, DSCP et mesh group)."""
    out, seen = [], set()
    me = config.get("CLIENT", {}).get("CLIENT_UID", "")
    for e in (config.get("CONNECTORS") or {}).values():
        address = str(e.get("DESTINATION_ADDRESS") or "")
        if not address or address == "0.0.0.0":
            continue
        try:
            dscp = int(e.get("DSCP") or 0)
            interval = float(e.get("INTERVAL") or 1)
        except (TypeError, ValueError):
            log.warning(f"latency target {e.get('UID_SERVER')} ignored: invalid DSCP {e.get('DSCP')!r} "
                        f"or INTERVAL {e.get('INTERVAL')!r}")
            continue
        t = {"peer": e.get("UID_SERVER"), "me": e.get("UID_CLIENT") or me, "address": address, "dscp": dscp,
             "mesh_group": e.get("MESH_GROUP"), "interval": interval}
        key = (t["peer"], t["address"], t["dscp"], t["mesh_group"])
        if key not in seen:
            seen.add(key)
            out.append(t)
    return out


def point(target, fields, utime):
    peer, me = target["peer"], target["me"]
    return {"measurement": "SYNTRAF_LATENCY",
            "tags": {"MESH_GROUP": target["mesh_group"], "CLIENT": peer, "SERVER": me,
                     "UID": f"{peer}__TO__{me}__ON__DSCP{target['dscp']}"},
            "time": dt.datetime.fromtimestamp(utime, dt.timezone.utc), "fields": dict(fields)}


def _tos_socket(dscp):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, (int(dscp) & 0x3F) << 2)
    except OSError:
        pass  # Windows : le marquage peut être ignoré
    return s


def measure_once(target, port, count=COUNT, timeout=TIMEOUT_S):
    """Un intervalle de mesure : count échos espacés sur l'intervalle, puis attente des réponses en retard."""
    s = _tos_socket(target["dscp"])
    recv_tos = hasattr(socket, "IP_RECVTOS") and hasattr(s, "recvmsg")  # DSCP du retour (pas sous Windows)
    if recv_tos:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
        except OSError:
            recv_tos = False
    sent_at, rtts, replies, reverse = {}, [], [], []
    try:  # socket connectée : le système écarte tout paquet venu d'ailleurs que du réflecteur (réponses forgées)
        s.connect((target["address"], int(port)))
    except OSError:  # adresse injoignable ou introuvable : tout est perdu, comme un envoi raté
        s.close()
        return stats(count, [])

    def collect(until):
        _collect(s, sent_at, rtts, until, replies, reverse if recv_tos else None)
    spacing = min(TRAIN_SPACING_S, max(float(target["interval"]) / count, 0.005))
    try:
        s.setblocking(False)
        deadline = None
        seq = int(time.monotonic() * 1000) & 0xFFFF0000
        for i in range(count):
            n = (seq + i) & 0xFFFFFFFF
            sent_at[n] = time.monotonic()
            try:
                s.send(sender_packet(n, time.time(), target["dscp"]))
            except OSError:
                pass
            collect(time.monotonic() + spacing)
        deadline = time.monotonic() + timeout
        while len(rtts) < count and time.monotonic() < deadline:
            collect(min(deadline, time.monotonic() + 0.05))
        collect(time.monotonic() + 0.02)  # doublons arrivés juste après
    finally:
        s.close()
    fields = stats(count, rtts)
    if replies:
        fields.update(order_stats(replies, count))
        forward = [r["received_dscp"] for r in replies if r["received_dscp"] is not None]
        fields.update(dscp_stats(target["dscp"], forward, reverse))
    return fields


def _collect(s, sent_at, rtts, until, replies=None, reverse=None):
    import select
    while True:
        left = until - time.monotonic()
        if left <= 0:
            return
        ready, _, _ = select.select([s], [], [], left)
        if not ready:
            return
        tos = None
        try:
            if reverse is not None:
                data, anc, _, _ = s.recvmsg(2048, socket.CMSG_SPACE(4))
                tos = next((c[2][0] for c in anc if c[0] == socket.IPPROTO_IP and c[1] == socket.IP_TOS), None)
            else:
                data, _ = s.recvfrom(2048)
        except (BlockingIOError, ConnectionResetError, OSError):
            continue  # Windows : ICMP « port injoignable » remonté en erreur sur la socket
        now = time.monotonic()
        if len(data) < _REPLY.size:
            continue
        r = parse_reply(data)
        if reverse is not None and tos is not None:
            reverse.append(tos >> 2)
        if replies is not None:
            replies.append(r)
        start = sent_at.pop(r["sender_seq"], None)
        if start is not None:
            rtts.append(rtt_ms(start, now, r["received"], r["sent"]))


MAX_PACKET = 1500
LEARNED_TTL_S = 24 * 3600

# Pairs légitimes appris des sessions iperf3 acceptées par les récepteurs de cette sonde (authentifiées par RSA quand
# l'authentification iperf3 est active) : leur adresse telle que vue ici, donc l'adresse publique du NAT pour une
# sonde derrière un NAT. {adresse: dernière fois vue (monotone)}
LEARNED = {}
_LEARNED_LOCK = threading.Lock()


def learn_from_iperf3(line):
    """Ligne de sortie d'un récepteur iperf3 : « Accepted connection from X, port P »."""
    import re
    m = re.search(r"Accepted connection from ([0-9a-fA-F:.]+), port", line)
    if m:
        with _LEARNED_LOCK:
            LEARNED[m.group(1)] = time.monotonic()


def allowed_peers(config, now=None):
    """Adresses auxquelles le réflecteur répond : celles des connecteurs (pairs mesurés d'ici, qui mesurent aussi) et
    celles apprises des sessions iperf3 acceptées (pairs qui mesurent cette sonde, y compris derrière un NAT)."""
    now = now if now is not None else time.monotonic()
    out = set()
    for t in targets(config):
        try:
            out.add(socket.gethostbyname(t["address"]))
        except OSError:
            pass
    with _LEARNED_LOCK:
        for ip, seen in list(LEARNED.items()):
            if now - seen > LEARNED_TTL_S:
                del LEARNED[ip]
            else:
                out.add(ip)
    return out


def acceptable(data):
    """Paquet de test plausible, pas plus petit que la réponse (aucune amplification : RFC 5357 §4.1.2, l'émetteur
    rembourre son envoi à la taille de la réponse ; les sondes envoient PACKET_SIZE octets), pas plus grand qu'un
    datagramme courant."""
    return _REPLY.size <= len(data) <= MAX_PACKET


class RateLimiter:
    """Seaux à jetons par source et global, remplis chaque seconde. Un initiateur envoie COUNT paquets par
    intervalle et par mesh group : 50 par seconde laissent de la marge pour plusieurs mesh groups ; au-delà, le réflecteur se tait, ce qui
    rend inutile tout usage comme relais (en plus, la réponse n'est jamais plus grande que la requête)."""

    def __init__(self, per_source=50, total=500, max_sources=4096):
        self.per_source, self.total, self.max_sources = per_source, total, max_sources
        self._second, self._by_source, self._count = None, {}, 0

    def allow(self, source, now=None):
        second = int(now if now is not None else time.monotonic())
        if second != self._second:
            self._second, self._by_source, self._count = second, {}, 0
        n = self._by_source.get(source, 0)
        if n >= self.per_source or self._count >= self.total or (
                n == 0 and len(self._by_source) >= self.max_sources):
            return False
        self._by_source[source] = n + 1
        self._count += 1
        return True


class Reflector:
    """Renvoie chaque paquet de test reçu, avec le DSCP reçu quand le système le donne (Linux). Sécurité : réponse
    jamais plus grande que la requête (pas d'amplification), débit limité par source et au total, paquets mal
    formés ignorés. Aucune donnée de la sonde n'est révélée, hormis l'heure de son horloge."""

    def __init__(self, port, host="0.0.0.0", allowed=frozenset()):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, int(port)))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.5)
        self._stop = threading.Event()
        self._seq = 0
        self._limiter = RateLimiter()
        # Seulement ces adresses ; personne tant que la liste n'est pas posée ; None : toute source (tests seulement)
        self._allowed = None if allowed is None else frozenset(allowed)
        self._recv_tos = hasattr(socket, "IP_RECVTOS") and hasattr(self.sock, "recvmsg")
        if self._recv_tos:
            try:
                self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
            except OSError:
                self._recv_tos = False
        self.thread = threading.Thread(target=self._run, name=f"LATENCY_REFLECTOR:{self.port}", daemon=True)

    def start(self):
        self.thread.start()
        return self

    def set_allowed(self, addresses):
        self._allowed = frozenset(addresses)

    def stop(self):
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()

    def _run(self):
        tos_now = None
        while not self._stop.is_set():
            try:
                if self._recv_tos:
                    data, anc, _, addr = self.sock.recvmsg(2048, socket.CMSG_SPACE(4))
                    tos = next((c[2][0] for c in anc if c[0] == socket.IPPROTO_IP and c[1] == socket.IP_TOS), None)
                else:
                    data, addr = self.sock.recvfrom(2048)
                    tos = None
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    return
                if self.sock.fileno() == -1:  # socket fermée : recommencer ne ferait que tourner à vide
                    log.error(f"LATENCY REFLECTOR on port {self.port} stopped: socket closed ({exc})")
                    return
                continue  # Windows : ICMP « port injoignable » remonté en erreur sur la socket
            received = time.time()
            allowed = self._allowed
            if not acceptable(data) or (allowed is not None and addr[0] not in allowed and not test_admitted(data))                     or not self._limiter.allow(addr[0]):
                continue
            out_tos = reply_tos(parse_sender(data), tos)
            if out_tos is not None and out_tos != tos_now:
                try:
                    self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, out_tos)
                    tos_now = out_tos
                except OSError:
                    pass
            self._seq += 1
            try:
                self.sock.sendto(reflect(data, received, time.time(), self._seq, received_tos=tos), addr)
            except OSError:
                pass


class Manager:
    """Sur une sonde : un réflecteur, et une boucle de mesure par pair de ses connecteurs (réconciliés à chaque passe
    de la surveillance)."""

    def __init__(self):
        self.reflector = None
        self.loops = {}
        self.lock = threading.Lock()

    def sync(self, config, queue, enqueue):
        g = config.get("GLOBAL", {})
        enabled = str(g.get("LATENCY", True)).lower() not in ("false", "0", "no", "off")
        try:
            port = int(g.get("LATENCY_PORT") or DEFAULT_PORT)
        except (TypeError, ValueError):
            port = DEFAULT_PORT
        with self.lock:
            if not enabled:
                self._stop_all()
                return
            if self.reflector is None or self.reflector.port != port:
                if self.reflector is not None:
                    self.reflector.stop()
                try:
                    self.reflector = Reflector(port, allowed=allowed_peers(config)).start()
                    log.info(f"LATENCY REFLECTOR (TWAMP-LIGHT) LISTENING ON UDP {port}")
                except OSError as exc:
                    self.reflector = None
                    log.warning(f"LATENCY REFLECTOR CANNOT LISTEN ON UDP {port}: {exc}")
            if self.reflector is not None:
                self.reflector.set_allowed(allowed_peers(config))
            wanted = {(t["peer"], t["address"], t["dscp"], t["mesh_group"], t["interval"], port): t
                      for t in targets(config)}
            for key in [k for k in self.loops if k not in wanted]:
                self.loops.pop(key).set()
            for key, t in wanted.items():
                if key not in self.loops:
                    stop = threading.Event()
                    self.loops[key] = stop
                    threading.Thread(target=self._loop, args=(t, port, stop, queue, enqueue),
                                     name=f"LATENCY:{t['peer']}", daemon=True).start()

    def _stop_all(self):
        for stop in self.loops.values():
            stop.set()
        self.loops.clear()
        if self.reflector is not None:
            self.reflector.stop()
            self.reflector = None

    @staticmethod
    def _loop(target, port, stop, queue, enqueue):
        while not stop.is_set():
            start = time.time()
            try:
                fields = measure_once(target, port)
                enqueue(queue, point(target, fields, int(start)))
            except Exception as exc:  # noqa: BLE001 - une mesure ratée ne doit pas arrêter la boucle
                log.debug(f"LATENCY TO {target['peer']}: {type(exc).__name__}:{exc}")
            stop.wait(max(float(target["interval"]) - (time.time() - start), 0.05))


MANAGER = Manager()
