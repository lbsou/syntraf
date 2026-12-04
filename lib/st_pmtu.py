"""MTU du chemin, sondée par l'écho de latence (lib/st_twamp.py) : paquets marqués « ne pas fragmenter » (DF), de
tailles choisies par recherche dichotomique entre MIN_IP et MAX_IP (taille du paquet IP ; charge UDP = taille − 28).

Sens aller (sonde qui interroge → pair) : requêtes non marquées, réponse petite ; la MTU est la plus grande requête qui
obtient une réponse. Sens retour (paires NAT seulement : personne n'interroge la sonde NAT) : requêtes marquées
« réponse pleine taille » ; un réflecteur qui sait le faire renvoie une réponse de la taille de la requête, jamais
plus (pas d'amplification), et la marque ; le retour ne peut donc pas dépasser l'aller : atteint, c'est une borne basse
(champ CAPPED = 1), qui n'entre dans aucune alerte.

Une perte n'est pas un « trop gros » : chaque taille est essayée TRIES fois, et la plus petite taille jugée trop
grosse est revérifiée à la fin (une rafale de pertes ne fait pas chuter la mesure).

Points : SYNTRAF_PMTU{MESH_GROUP, SERVER (sonde qui mesure, seule acceptée par le serveur), CLIENT (pair), SRC, DST
(sens)} champs BYTES et CAPPED (0/1). CAPPED est un champ, pas une étiquette : une série par sens, qui garde son identité
quand l'état change (une étiquette laisserait l'ancienne série vivre 30 min à côté de la nouvelle). Un sens non mesuré
n'a pas de point (jamais 0, jamais 1500 par défaut).

Bibliothèque standard seulement (sonde légère).
"""
import datetime as dt
import errno
import platform as _platform
import socket
import time

MIN_IP, MAX_IP, HEADERS = 576, 1500, 28
PROBE_INTERVAL_S = 600
TRIES = 3
RECHECKS = 3
REPLY_TIMEOUT_S = 1.0
SEND_SPACING_S = 0.05
# Options « ne pas fragmenter », absentes du module socket : (niveau IPPROTO_IP, option, valeur)
_DF = {"linux": [(0, 10, 3)],      # IP_MTU_DISCOVER = IP_PMTUDISC_PROBE : DF, sans le cache PMTU du noyau
       "windows": [(0, 14, 1)],    # IP_DONTFRAGMENT
       "darwin": [(0, 28, 1)]}     # IP_DONTFRAG
WSAEMSGSIZE = 10040
MARK = 0xA7
REQUEST_MARK_AT = 34   # après l'en-tête de l'émetteur, le DSCP voulu (14-15) et le jeton d'un test (16-31)
REPLY_MARK_AT = 44     # après la réponse TWAMP (41 octets) et le DSCP reçu (41-42)
FULL_REPLY = 0x01


def df_options(system=None):
    return _DF.get(str(system or _platform.system()).lower())


def df_socket(dscp, system=None):
    """Socket UDP avec le TOS du mesh group et le bit DF ; None si le système ne permet pas le DF."""
    options = df_options(system)
    if not options:
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, (int(dscp) & 0x3F) << 2)
    except OSError:
        pass  # Windows : le marquage peut être ignoré
    try:
        for level, option, value in options:
            s.setsockopt(level, option, value)
    except OSError:
        s.close()
        return None
    return s


def is_too_big(exc):
    return getattr(exc, "winerror", None) == WSAEMSGSIZE or getattr(exc, "errno", None) in (errno.EMSGSIZE, WSAEMSGSIZE)


def probe_packet(seq, ip_size, dscp, full_reply):
    """Paquet de test TWAMP de taille IP ip_size (charge ip_size − 28), marqué si la réponse pleine taille est voulue."""
    from lib import st_twamp
    pkt = bytearray(st_twamp.sender_packet(seq, time.time(), dscp).ljust(int(ip_size) - HEADERS, b"\0"))
    if full_reply:
        pkt[REQUEST_MARK_AT], pkt[REQUEST_MARK_AT + 1] = MARK, FULL_REPLY
    return bytes(pkt)


def wants_full_reply(pkt):
    return len(pkt) > REQUEST_MARK_AT + 1 and pkt[REQUEST_MARK_AT] == MARK and pkt[REQUEST_MARK_AT + 1] & FULL_REPLY


def mark_full_reply(reply):
    """Repère « réponse pleine taille » dans une réponse (bytearray assez longue)."""
    reply[REPLY_MARK_AT], reply[REPLY_MARK_AT + 1] = MARK, FULL_REPLY


def full_reply_mark(reply):
    return len(reply) > REPLY_MARK_AT + 1 and reply[REPLY_MARK_AT] == MARK and reply[REPLY_MARK_AT + 1] == FULL_REPLY


def _passes(try_size, n, tries):
    for _ in range(tries):
        outcome = try_size(n)
        if outcome == "ok":
            return True
        if outcome == "big":  # refusé à l'envoi (au-delà de l'interface) : pas la peine d'insister
            return False
    return False


def search(try_size, low=MIN_IP, high=MAX_IP, tries=TRIES):
    """Plus grande taille IP de [low, high] qui passe (try_size(n) -> "ok" | "big" | "lost"), ou None."""
    if not _passes(try_size, low, tries):
        return None
    lo, top = low, high
    for _ in range(RECHECKS + 1):
        if _passes(try_size, top, tries):
            return top
        hi = top  # lo passe, hi non
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if _passes(try_size, mid, tries):
                lo = mid
            else:
                hi = mid
        if hi == top or not _passes(try_size, hi, tries):  # la limite trouvée tient à la revérification
            return lo
        lo = hi  # une rafale de pertes avait jugé hi trop gros : la recherche reprend au-dessus
    return lo


def points(target, out_bytes, in_bytes, in_capped, utime):
    """Points SYNTRAF_PMTU : un par sens mesuré."""
    me, peer = target["me"], target["peer"]
    when = dt.datetime.fromtimestamp(utime, dt.timezone.utc)
    out = []
    for src, dst, value, capped in ((me, peer, out_bytes, False), (peer, me, in_bytes, in_capped)):
        if value is None:
            continue
        out.append({"measurement": "SYNTRAF_PMTU", "time": when,
                    "tags": {"MESH_GROUP": target["mesh_group"], "SERVER": me, "CLIENT": peer, "SRC": src, "DST": dst},
                    "fields": {"BYTES": int(value), "CAPPED": 1 if capped else 0}})
    return out
