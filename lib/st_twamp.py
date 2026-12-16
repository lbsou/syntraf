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
import sys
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
# Latence aller simple (lib/st_clock.py, horloge SYNTRAF) : un émetteur synchronisé l'annonce dans son bourrage, avec
# la borne d'erreur de son horloge (µs) ; un réflecteur synchronisé horodate alors réception et renvoi à son horloge
# SYNTRAF et rapporte sa propre borne. Positions libres : DSCP 14-15, jeton 16-31, MTU 34-35 (requête) et 41-42, 44-45
# (réponse). Sans repère des deux côtés : pas de latence d'un sens, le RTT seul.
# (repère, borne en µs, étiquette de l'époque du serveur) : deux horloges de deux époques ne se comparent pas
_CLOCK_FIELD = struct.Struct("!BII")
CLOCK_MARK = 0xC7
CLOCK_REQUEST_AT = 36
CLOCK_REPLY_AT = 46
OWD_RELIABLE_FLOOR_MS = 1.0                    # marge jugée sûre quelle que soit la latence
OWD_RELIABLE_SHARE = 0.10                      # ou au plus 10 % du plus petit des deux sens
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


def _put_clock(pkt, at, bound_ms, epoch):
    """Repère d'horloge SYNTRAF à la position at, s'il tient dans pkt (bytes) ; sinon pkt inchangé."""
    if bound_ms is None or epoch is None or len(pkt) < at + _CLOCK_FIELD.size:
        return pkt
    out = bytearray(pkt)
    _CLOCK_FIELD.pack_into(out, at, CLOCK_MARK, min(max(int(round(float(bound_ms) * 1000)), 0), 0xFFFFFFFF),
                           int(epoch) & 0xFFFFFFFF)
    return bytes(out)


def _get_clock(pkt, at):
    """(borne en ms, étiquette d'époque) du repère d'horloge à la position at, ou (None, None) sans repère."""
    if len(pkt) < at + _CLOCK_FIELD.size:
        return None, None
    mark, bound_us, epoch = _CLOCK_FIELD.unpack_from(pkt, at)
    return (bound_us / 1000.0, epoch) if mark == CLOCK_MARK else (None, None)


def sender_packet(seq, t, dscp=None, nonce=None, clock_bound_ms=None, clock_epoch=None):
    head = _SENDER.pack(seq & 0xFFFFFFFF, to_ntp(t), ERROR_ESTIMATE)
    if dscp is not None:
        head += _DSCP_FIELD.pack(DSCP_MARK, int(dscp) & 0x3F)
    if nonce is not None:  # test d'accessibilité (lib/st_reach.py) : jeton dans le bourrage
        head = head.ljust(NONCE_OFFSET, b"\0") + bytes(nonce)
    return _put_clock(head.ljust(PACKET_SIZE, b"\0"), CLOCK_REQUEST_AT, clock_bound_ms, clock_epoch)


def parse_sender(pkt):
    seq, ts, err = _SENDER.unpack_from(pkt)
    dscp = None
    if len(pkt) >= _SENDER.size + _DSCP_FIELD.size:
        mark, value = _DSCP_FIELD.unpack_from(pkt, _SENDER.size)
        dscp = value & 0x3F if mark == DSCP_MARK else None
    bound, epoch = _get_clock(pkt, CLOCK_REQUEST_AT)
    return {"seq": seq, "ts": from_ntp(ts), "error": err, "dscp": dscp, "clock_bound_ms": bound, "clock_epoch": epoch}


def reflect(pkt, received, sent, seq, ttl=255, received_tos=None, clock_bound_ms=None, clock_epoch=None):
    from lib import st_pmtu
    s = parse_sender(pkt)
    body = _REPLY.pack(seq & 0xFFFFFFFF, to_ntp(sent), ERROR_ESTIMATE, 0, to_ntp(received), s["seq"],
                       to_ntp(s["ts"]), s["error"], 0, ttl & 0xFF)
    if received_tos is not None and len(pkt) >= _REPLY.size + _DSCP_FIELD.size:  # seulement s'il tient
        body += _DSCP_FIELD.pack(int(received_tos) & 0xFF, DSCP_MARK)
    if st_pmtu.wants_full_reply(pkt) and len(pkt) > st_pmtu.REPLY_MARK_AT + 1:
        # MTU du sens retour (lib/st_pmtu.py) : réponse de la taille exacte de la requête, jamais plus
        full = bytearray(body.ljust(len(pkt), b"\0"))
        st_pmtu.mark_full_reply(full)
        return _put_clock(bytes(full), CLOCK_REPLY_AT, clock_bound_ms, clock_epoch)
    # jamais plus grande que la requête (voir acceptable()) ; le repère d'horloge seulement s'il y tient
    return _put_clock(body.ljust(min(len(pkt), PACKET_SIZE), b"\0"), CLOCK_REPLY_AT, clock_bound_ms, clock_epoch)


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
    bound, epoch = _get_clock(pkt, CLOCK_REPLY_AT)
    return {"seq": seq, "sent": from_ntp(sent), "received": from_ntp(received), "sender_seq": sseq,
            "sender_ts": from_ntp(sts), "received_dscp": received_dscp, "clock_bound_ms": bound, "clock_epoch": epoch}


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


def owd_stats(samples):
    """Latence de chaque sens sur un intervalle. samples : [(aller ms, retour ms, erreur ms)] des échos horodatés aux
    deux horloges SYNTRAF. Aller : de la sonde qui mesure (SERVER) vers son pair (CLIENT) ; retour : l'inverse. Une
    valeur négative reste telle quelle (l'erreur d'horloge la dépasse ; aller + retour = RTT)."""
    if not samples:
        return {}
    fwd, rev, err = [s[0] for s in samples], [s[1] for s in samples], max(s[2] for s in samples)
    mf, mr = sum(fwd) / len(fwd), sum(rev) / len(rev)
    # plus négatif que la marge : impossible physiquement, les deux horloges ne sont pas comparables
    reliable = min(mf, mr) >= -err and err <= max(OWD_RELIABLE_FLOOR_MS, OWD_RELIABLE_SHARE * min(mf, mr))
    return {"OWD_FWD_MS": round(mf, 3), "OWD_FWD_MIN_MS": round(min(fwd), 3), "OWD_FWD_MAX_MS": round(max(fwd), 3),
            "OWD_REV_MS": round(mr, 3), "OWD_REV_MIN_MS": round(min(rev), 3), "OWD_REV_MAX_MS": round(max(rev), 3),
            "OWD_ERR_MS": round(err, 3), "OWD_RELIABLE": 1 if reliable else 0}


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
        if e.get("ECHO") is False:  # echo désactivé vers ce pair (lib/st_disabled_flows.py)
            continue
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
             "mesh_group": e.get("MESH_GROUP"), "interval": interval,
             # paire NAT (connecteur BIDIR) : personne n'interroge cette sonde, le retour se mesure par les réponses
             "bidir": bool(e.get("BIDIR"))}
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


def measure_once(target, port, count=COUNT, timeout=TIMEOUT_S, clock=None):
    """Un intervalle de mesure : count échos espacés sur l'intervalle, puis attente des réponses en retard.
    clock : horloge SYNTRAF (lib/st_clock.py ; celle de la sonde par défaut) pour la latence de chaque sens."""
    from lib import st_clock
    clock = clock if clock is not None else st_clock.SYNC
    s = _tos_socket(target["dscp"])
    recv_tos = hasattr(socket, "IP_RECVTOS") and hasattr(s, "recvmsg")  # DSCP du retour (pas sous Windows)
    if recv_tos:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
        except OSError:
            recv_tos = False
    sent_at, rtts, replies, reverse = {}, [], [], []
    owd = (clock, {}, [])  # (horloge, {numéro: (T1, borne, époque)}, [(aller, retour, erreur)])
    try:  # socket connectée : le système écarte tout paquet venu d'ailleurs que du réflecteur (réponses forgées)
        s.connect((target["address"], int(port)))
    except OSError:  # adresse injoignable ou introuvable : tout est perdu, comme un envoi raté
        s.close()
        return stats(count, [])

    def collect(until):
        _collect(s, sent_at, rtts, until, replies, reverse if recv_tos else None, owd)
    spacing = min(TRAIN_SPACING_S, max(float(target["interval"]) / count, 0.005))
    try:
        s.setblocking(False)
        deadline = None
        seq = int(time.monotonic() * 1000) & 0xFFFF0000
        for i in range(count):
            n = (seq + i) & 0xFFFFFFFF
            sent_at[n] = time.monotonic()
            t1, bound, epoch = clock.read(sent_at[n]) or (None, None, None)
            if t1 is not None:
                owd[1][n] = (t1, bound, epoch)
            try:
                s.send(sender_packet(n, time.time() if t1 is None else t1, target["dscp"], clock_bound_ms=bound,
                                     clock_epoch=epoch))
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
    fields.update(owd_stats(owd[2]))
    return fields


class _Stopped(Exception):
    """Arrêt demandé pendant un sondage de MTU."""


# Sens dont le dernier balayage a été jugé peu fiable (pertes de la sonde) : le journal le dit une fois par épisode
_PMTU_UNRELIABLE = set()


def _pmtu_checked(target, direction, outcome):
    """Résultat d'un balayage (taille, fiable) → taille publiable ou None (non fiable : la dernière valeur publiée reste,
    nouvel essai au sondage suivant). Une ligne INFO à l'entrée de l'épisode, une autre à sa fin."""
    from lib import st_pmtu
    size, reliable = outcome
    key = (target.get("me"), target.get("peer"), target.get("mesh_group"), direction)
    if reliable:
        if key in _PMTU_UNRELIABLE:
            _PMTU_UNRELIABLE.discard(key)
            log.info(f"PATH MTU {direction} {target['peer']}: measure reliable again")
        return size
    if key not in _PMTU_UNRELIABLE:
        _PMTU_UNRELIABLE.add(key)
        log.info(f"PATH MTU {direction} {target['peer']}: sweep not trusted (over {st_pmtu.MAX_LOST_SHARE:.0%} of the probe's own "
                 f"packets lost, no ICMP too-big): previous value kept, retry at the next probe")
    return None


def measure_pmtu(target, port, stop=None):
    """MTU du chemin vers ce pair : (aller, retour, retour plafonné). Aller : requêtes non marquées (réponse petite).
    Retour, paires NAT seulement : d'abord une petite requête marquée (le réflecteur sait-il répondre pleine taille ?),
    puis des requêtes marquées, au plus la taille de l'aller. None : non mesuré. stop (Event) : un arrêt demandé
    interrompt le sondage entre deux essais (rien n'est mesuré)."""
    from lib import st_pmtu
    s = st_pmtu.df_socket(target["dscp"])
    if s is None:
        return None, None, False
    try:
        s.connect((target["address"], int(port)))
    except OSError:
        s.close()
        return None, None, False
    seq = [int(time.monotonic() * 1000) & 0x7FFF0000 | 0x8000]  # numéros à part de ceux de l'écho

    def try_size(n, full=False, need_mark=True):
        """"ok" | "big" | "lost" (une réponse à ce numéro, pleine taille et marquée si demandé)."""
        import select
        if stop is not None and stop.is_set():
            raise _Stopped()
        for _ in range(16):  # ce qui attend déjà sur la socket (réponse tardive, ICMP d'un essai passé) n'est pas à ce paquet
            if not select.select([s], [], [], 0)[0]:
                break
            try:
                s.recv(2048)
            except OSError:
                pass
        seq[0] = (seq[0] + 1) & 0xFFFFFFFF
        number = seq[0]
        try:
            s.send(st_pmtu.probe_packet(number, n, target["dscp"], full))
        except OSError as exc:
            # Linux : une erreur ICMP en attente ressort aussi sur l'envoi suivant (rien n'est envoyé) : seule une
            # erreur qui vise cette taille vaut « trop gros », sinon l'essai est perdu et refait (audit n° 3)
            return "big" if st_pmtu.is_too_big(exc) and too_big_applies(s, n) else "lost"
        until = time.monotonic() + st_pmtu.REPLY_TIMEOUT_S
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return "lost"
            ready, _, _ = select.select([s], [], [], left)
            if not ready:
                return "lost"
            try:
                data = s.recv(2048)
            except OSError as exc:
                if st_pmtu.is_too_big(exc) and too_big_applies(s, n):  # ICMP « trop gros » (Linux : EMSGSIZE)
                    return "big"
                continue  # autre ICMP remonté sur la socket (port injoignable) : on attend la fin du délai
            if len(data) < _REPLY.size or parse_reply(data)["sender_seq"] != number:
                continue  # réponse tardive d'un essai précédent
            if not full:
                return "ok"
            if not need_mark or (len(data) == n - st_pmtu.HEADERS and st_pmtu.full_reply_mark(data)):
                return "ok"
            return "old"

    def spaced(n, full=False):
        outcome = try_size(n, full)
        if stop is not None:
            stop.wait(st_pmtu.SEND_SPACING_S)
        else:
            time.sleep(st_pmtu.SEND_SPACING_S)
        return "lost" if outcome == "old" else outcome

    try:
        out = _pmtu_checked(target, "forward", st_pmtu.search_checked(lambda n: spaced(n)))
        inn, capped = None, False
        if target.get("bidir") and out is not None:
            capable = None
            for _ in range(st_pmtu.TRIES):
                outcome = try_size(st_pmtu.MIN_IP, full=True)
                if outcome in ("ok", "old"):
                    capable = outcome == "ok"
                    break
            if capable:
                inn = _pmtu_checked(target, "return", st_pmtu.search_checked(lambda n: spaced(n, full=True), high=out))
                capped = inn is not None and inn >= out
        return out, inn, capped
    except _Stopped:
        return None, None, False
    finally:
        s.close()


IP_MTU = 14  # Linux : MTU apprise du chemin par la socket connectée (absente du module socket)


def too_big_applies(sock, ip_size, linux=None):
    """Un ICMP « trop gros » (EMSGSIZE à la réception) vise-t-il ce paquet ? Un ICMP en retard d'un essai plus gros peut
    tomber pendant l'essai suivant, plus petit : sous Linux, la MTU que le noyau vient d'apprendre (IP_MTU) le dit ;
    sans cette information, on le croit (comme avant). Ailleurs, l'option 14 a un autre sens (Windows : IP_DONTFRAGMENT)
    et n'est pas lue."""
    if not (sys.platform.startswith("linux") if linux is None else linux):
        return True
    try:
        learned = sock.getsockopt(socket.IPPROTO_IP, IP_MTU)
    except (OSError, AttributeError, ValueError):
        return True
    return not (isinstance(learned, int) and 0 < learned and ip_size <= learned)


def _larger(a, b):
    return b if a is None else a if b is None else max(a, b)


def confirmed_pmtu(target, port, previous, stop=None):
    """Un sondage, et un second tout de suite si un sens est plus bas que ce qui était publié (previous = (aller,
    retour) publiés) : une rafale de pertes fait sous-estimer la MTU. Une baisse n'est publiée que confirmée par un
    second balayage FIABLE (None = non fiable, ou rien de mesuré : la valeur publiée reste) ; le plus grand des deux
    résultats l'emporte. Un sens qui ne baisse pas garde son résultat tel quel."""
    out, inn, capped = measure_pmtu(target, port, stop)

    def lower(new, old):
        return new is not None and old is not None and new < old
    if (lower(out, previous[0]) or lower(inn, previous[1])) and not (stop is not None and stop.is_set()):
        out_down, inn_down = lower(out, previous[0]), lower(inn, previous[1])
        out2, inn2, capped2 = measure_pmtu(target, port, stop)
        out = _larger(out, out2) if not out_down or out2 is not None else None
        if inn_down and inn2 is None:
            inn, capped = None, False  # baisse non confirmée : rien de publié pour ce sens
        # le retour garde l'indicateur du balayage qui l'a donné : une borne basse reste une borne basse, même si
        # l'aller retenu vient de l'autre balayage (audit n° 2)
        elif inn2 is not None and (inn is None or inn2 > inn or (inn2 == inn and not capped2)):
            inn, capped = inn2, capped2
    return out, inn, capped


def _collect(s, sent_at, rtts, until, replies=None, reverse=None, owd=None):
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
        if owd is not None and r["clock_bound_ms"] is not None:  # les deux horloges SYNTRAF : chaque sens
            clock, synced_sent, samples = owd
            first = synced_sent.pop(r["sender_seq"], None)
            # même époque du serveur à l'envoi, chez le réflecteur et à la réception
            mine = clock.read(now) if first is not None else None
            if mine is not None and r["clock_epoch"] == first[2] == mine[2]:
                t1, bound, _ = first
                t4 = mine[0]
                samples.append(((r["received"] - t1) * 1000.0, (t4 - r["sent"]) * 1000.0, bound + r["clock_bound_ms"]))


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
    formés ignorés. Aucune donnée de la sonde n'est révélée, hormis l'heure de son horloge.

    Adresse source des réponses : une socket sur 0.0.0.0 répond avec l'adresse de la route préférée, pas forcément
    celle qui a reçu la requête ; sur une sonde à deux interfaces, l'émetteur (socket connectée) jette alors la
    réponse (W34650 en production : 100 % de pertes). D'où une socket de plus par adresse locale
    (set_local_addresses) : le système remet la requête à la socket la plus précise, qui répond par son adresse.
    Python n'a pas recvmsg sous Windows : IP_PKTINFO n'y est pas utilisable."""

    def __init__(self, port, host="0.0.0.0", allowed=frozenset()):
        self.host = host
        self._recv_tos = hasattr(socket, "IP_RECVTOS") and hasattr(socket.socket, "recvmsg")
        self.sock = self._open(host, int(port))
        self.port = self.sock.getsockname()[1]
        self._extra = {}  # adresse locale -> socket liée à cette adresse, même port
        self._sockets_lock = threading.Lock()
        self._stop = threading.Event()
        self._seq = 0
        self.clock = None  # horloge SYNTRAF (lib/st_clock.py) ; None : celle de la sonde
        # le sondage de MTU (paquets plus longs que l'écho) a son propre seau : il ne fait jamais refuser un écho
        self._limiter = RateLimiter()
        self._probe_limiter = RateLimiter()
        # Seulement ces adresses ; personne tant que la liste n'est pas posée ; None : toute source (tests seulement)
        self._allowed = None if allowed is None else frozenset(allowed)
        self.thread = threading.Thread(target=self._run, name=f"LATENCY_REFLECTOR:{self.port}", daemon=True)

    def _open(self, host, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
        except OSError:
            s.close()
            raise
        # DF sur les réponses : une réponse pleine taille (MTU du sens retour, lib/st_pmtu.py) n'est jamais fragmentée
        from lib import st_pmtu
        for level, option, value in st_pmtu.df_options() or []:
            try:
                s.setsockopt(level, option, value)
            except OSError:
                break
        if self._recv_tos:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
            except OSError:
                self._recv_tos = False
        return s

    def start(self):
        self.thread.start()
        return self

    def _clock(self):
        from lib import st_clock
        return self.clock if self.clock is not None else st_clock.SYNC

    def set_allowed(self, addresses):
        self._allowed = frozenset(addresses)

    def set_local_addresses(self, addresses):
        """Une socket par adresse locale (en plus de 0.0.0.0) ; celles des adresses disparues sont fermées. Une
        adresse que le système refuse (pas à ce poste, déjà prise) est ignorée."""
        if self.host not in ("0.0.0.0", ""):
            return
        wanted = {str(a) for a in addresses if a and str(a) not in ("0.0.0.0", self.host)}
        with self._sockets_lock:
            gone = [a for a in self._extra if a not in wanted]
            for a in gone:
                self._extra.pop(a).close()
            for a in sorted(wanted - set(self._extra)):
                try:
                    self._extra[a] = self._open(a, self.port)
                except OSError as exc:
                    log.debug(f"LATENCY REFLECTOR: NOT LISTENING ON {a}:{self.port} ({exc})")
        if gone or wanted - set(gone):
            log.debug(f"LATENCY REFLECTOR ON UDP {self.port}: LOCAL ADDRESSES {sorted(self._extra)}")

    def local_addresses(self):
        with self._sockets_lock:
            return set(self._extra)

    def stop(self):
        self._stop.set()
        self.thread.join(timeout=2)
        with self._sockets_lock:
            for s in self._extra.values():
                s.close()
            self._extra.clear()
        self.sock.close()

    def _run(self):
        import select
        import weakref
        tos_now = weakref.WeakKeyDictionary()  # DSCP posé sur chaque socket ; oublié avec elle
        while not self._stop.is_set():
            with self._sockets_lock:
                sockets = [self.sock] + list(self._extra.values())
            try:
                ready = select.select(sockets, [], [], 0.5)[0]
            except (OSError, ValueError):  # une socket fermée entre-temps (adresse retirée) : on recommence
                if self._stop.is_set():
                    return
                if self.sock.fileno() == -1:  # socket principale fermée : recommencer ne ferait que tourner à vide
                    log.error(f"LATENCY REFLECTOR on port {self.port} stopped: socket closed")
                    return
                continue
            for s in ready:
                self._handle(s, tos_now)

    def _handle(self, s, tos_now):
        try:
            if self._recv_tos:
                data, anc, _, addr = s.recvmsg(2048, socket.CMSG_SPACE(4))
                tos = next((c[2][0] for c in anc if c[0] == socket.IPPROTO_IP and c[1] == socket.IP_TOS), None)
            else:
                data, addr = s.recvfrom(2048)
                tos = None
        except OSError:
            return  # Windows : ICMP « port injoignable » remonté en erreur sur la socket ; ou socket fermée
        received, received_mono = time.time(), time.monotonic()
        allowed = self._allowed
        if not acceptable(data) or (allowed is not None and addr[0] not in allowed and not test_admitted(data))                 or not (self._probe_limiter if len(data) > PACKET_SIZE else self._limiter).allow(addr[0]):
            return
        sender = parse_sender(data)
        out_tos = reply_tos(sender, tos)
        if out_tos is not None and out_tos != tos_now.get(s):
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, out_tos)
                tos_now[s] = out_tos
            except OSError:
                pass
        self._seq += 1
        bound = None
        mine = self._clock().read(received_mono) if sender["clock_bound_ms"] is not None else None
        if mine is not None and sender["clock_epoch"] == mine[2]:  # horloge SYNTRAF des deux côtés, même époque
            received, bound = mine[0], mine[1]
        try:
            # horloge SYNTRAF : une seule lecture, le temps passé ici à la monotone (un changement d'époque entre
            # deux lectures fausserait le RTT de ce paquet)
            sent = received + (time.monotonic() - received_mono) if bound is not None else time.time()
            extra = {} if bound is None else {"clock_bound_ms": bound, "clock_epoch": sender["clock_epoch"]}
            s.sendto(reflect(data, received, sent, self._seq, received_tos=tos, **extra), addr)
        except OSError:
            pass


# Le serveur de cette sonde annonce-t-il qu'il accepte les points SYNTRAF_PMTU (acceptation de la sonde, lib/st_mesh.py) ?
# Un serveur plus ancien les rejetterait : sans cette annonce, la sonde ne sonde pas la MTU.
PMTU_SERVER_ACCEPTS = threading.Event()
PMTU_RECHECK_S = 60


class Manager:
    """Sur une sonde : un réflecteur, et une boucle de mesure par pair de ses connecteurs (réconciliés à chaque passe
    de la surveillance)."""

    LOCAL_ADDRESSES_EVERY_S = 30  # adresses du poste relues au plus toutes les 30 s (portable qui change de réseau)

    def __init__(self):
        self.reflector = None
        self.loops = {}
        self.lock = threading.Lock()
        self._addresses_read_at = None

    def sync(self, config, queue, enqueue):
        g = config.get("GLOBAL", {})
        enabled = str(g.get("LATENCY", True)).lower() not in ("false", "0", "no", "off")
        try:
            port = int(g.get("LATENCY_PORT") or DEFAULT_PORT)
        except (TypeError, ValueError):
            port = DEFAULT_PORT
        capabilities = config.get("CLIENT", {}).get("_SERVER_CAPABILITIES") or ()
        (PMTU_SERVER_ACCEPTS.set if "PMTU" in capabilities else PMTU_SERVER_ACCEPTS.clear)()
        with self.lock:
            if not enabled:
                self._stop_all()
                return
            if self.reflector is None or self.reflector.port != port:
                if self.reflector is not None:
                    self.reflector.stop()
                try:
                    self.reflector = Reflector(port, allowed=allowed_peers(config)).start()
                    self._addresses_read_at = None  # nouveau réflecteur : ses adresses locales tout de suite
                    log.info(f"LATENCY REFLECTOR (TWAMP-LIGHT) LISTENING ON UDP {port}")
                except OSError as exc:
                    self.reflector = None
                    log.warning(f"LATENCY REFLECTOR CANNOT LISTEN ON UDP {port}: {exc}")
            if self.reflector is not None:
                self.reflector.set_allowed(allowed_peers(config))
                self._sync_local_addresses()
            wanted = {(t["peer"], t["address"], t["dscp"], t["mesh_group"], t["interval"], t["bidir"], port): t
                      for t in targets(config)}
            for key in [k for k in self.loops if k not in wanted]:
                self.loops.pop(key).set()
            for key, t in wanted.items():
                if key not in self.loops:
                    stop = threading.Event()
                    self.loops[key] = stop
                    threading.Thread(target=self._loop, args=(t, port, stop, queue, enqueue),
                                     name=f"LATENCY:{t['peer']}", daemon=True).start()
                    # MTU du chemin : sa propre boucle (un sondage peut durer plusieurs secondes), même arrêt
                    threading.Thread(target=self._pmtu_loop, args=(t, port, stop, queue, enqueue),
                                     name=f"PMTU:{t['peer']}", daemon=True).start()

    def _sync_local_addresses(self, now=None):
        """Réponses par l'adresse qui a reçu la requête : une socket du réflecteur par adresse du poste."""
        now = time.monotonic() if now is None else now
        if self._addresses_read_at is not None and now - self._addresses_read_at < self.LOCAL_ADDRESSES_EVERY_S:
            return
        self._addresses_read_at = now
        from lib import st_addresses
        self.reflector.set_local_addresses([a["address"] for a in st_addresses.local_interfaces()])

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

    @staticmethod
    def _pmtu_loop(target, port, stop, queue, enqueue):
        import random
        from lib import st_pmtu
        if stop.wait(random.uniform(0, st_pmtu.PROBE_INTERVAL_S)):  # décalé : les sondes ne sondent pas ensemble
            return
        # (aller, retour) déjà publiés : un résultat plus bas est d'abord confirmé ; au premier balayage (démarrage,
        # boucle recréée), toute valeur sous le plafond l'est aussi
        published = (st_pmtu.MAX_IP, st_pmtu.MAX_IP)
        while not stop.is_set():
            start = time.time()
            if not PMTU_SERVER_ACCEPTS.is_set():  # serveur plus ancien (ou pas encore authentifié) : ni sondage ni point
                stop.wait(PMTU_RECHECK_S)
                continue
            try:
                out, inn, capped = confirmed_pmtu(target, port, published, stop)
                if stop.is_set():  # arrêt pendant le sondage : rien n'est mis en file
                    return
                for p in st_pmtu.points(target, out, inn, capped, int(start)):
                    enqueue(queue, p)
                published = (out if out is not None else published[0], inn if inn is not None else published[1])
            except Exception as exc:  # noqa: BLE001 - un sondage raté ne doit pas arrêter la boucle
                log.debug(f"PATH MTU TO {target['peer']}: {type(exc).__name__}:{exc}")
            stop.wait(max(st_pmtu.PROBE_INTERVAL_S - (time.time() - start), 1.0))


MANAGER = Manager()
