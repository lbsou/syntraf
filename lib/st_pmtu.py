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
# Un balayage où la sonde perd plus de cette part de ses propres essais, sur les tailles qui ont fini par passer, n'est
# pas fiable : à ce taux de pertes, une taille jugée « trop grosse » faute de réponse (trois essais perdus de suite)
# arrive trop souvent pour être crue. Seul un ICMP « trop gros » est une preuve (voir search_checked).
MAX_LOST_SHARE = 0.20
# Échantillon minimal d'essais sur les tailles ≤ au résultat pour juger ce taux : sur un ou deux essais, « 0 perdu sur 1 »
# passait pour fiable. Complété au besoin par des envois à la taille du résultat (au plus 2 × MIN_SAMPLE − n paquets, deux fois
# plus seulement si le taux dépasse le seuil à MIN_SAMPLE ; sans perte : quelques dizaines de ms d'espacement).
MIN_SAMPLE = 8
# Âge au-delà duquel une valeur n'est plus une mesure récente : un sondage + une marge (durée du balayage, second
# balayage de confirmation, décalage d'horloge) ; l'interface la montre alors comme ancienne
STALE_AFTER_S = PROBE_INTERVAL_S + 300
# Durée pendant laquelle la dernière valeur reste lisible (carte, tableau Grafana), marquée par son âge : six heures,
# soit trente-six sondages ; un balayage jugé peu fiable garde la valeur précédente, un épisode de pertes dure des heures
KEEP_WINDOW = "6h"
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
    return _search(try_size, low, high, tries)


def search_checked(try_size, low=MIN_IP, high=MAX_IP, tries=TRIES):
    """(taille, fiable). Comme search, mais le balayage est jugé peu fiable (fiable = False : ne rien publier) quand
    la sonde perd plus de MAX_LOST_SHARE de ses essais sur les tailles ≤ au résultat : une perte n'est pas une preuve,
    et avec des pertes fréquentes une taille peut être jugée trop grosse à tort (p³ pour trois essais perdus de
    suite). Exceptions : un ICMP « trop gros » reçu sur la taille juste au-dessus du résultat prouve la baisse ; un résultat
    égal à `high` (réponses reçues à la taille maximale) n'est pas une sous-estimation."""
    tried = {}  # taille → [essais, perdus, « trop gros » vu]

    def watched(n):
        outcome = try_size(n)
        t = tried.setdefault(n, [0, 0, False])
        t[0] += 1
        t[1] += outcome == "lost"
        t[2] = t[2] or outcome == "big"
        return outcome
    found = _search(watched, low, high, tries)
    if found is None:
        return None, True
    proved = found < high and tried.get(found + 1, (0, 0, False))[2]
    # un résultat égal au plafond, ou prouvé par un ICMP, n'a pas besoin d'échantillon : sinon on en réunit un
    while found < high and not proved:
        total = sum(t[0] for n, t in tried.items() if n <= found)
        lost = sum(t[1] for n, t in tried.items() if n <= found)
        # jamais « peu fiable » sur deux pertes parmi quelques essais : MIN_SAMPLE essais au moins, et un taux encore trop
        # haut à ce stade est revérifié jusqu'à 2 × MIN_SAMPLE (huit essais ne distinguent pas 20 % de 25 %)
        # Le premier passage sous le seuil entre les deux arrête l'échantillonnage : le jugement est un peu moins strict sous
        # des pertes en rafales, mais attendre 2 × MIN_SAMPLE retardait les vraies baisses (simulation, audit n° 5 :
        # 30 % de pertes, médiane 4 → 6 sondages, p95 15 → 26 ; écart de fausses baisses non significatif).
        if total >= MIN_SAMPLE and (lost <= MAX_LOST_SHARE * total or total >= 2 * MIN_SAMPLE):
            break
        if watched(found) == "big":  # la taille trouvée est refusée à l'envoi : le résultat est faux, rien à publier
            return found, False
    total = sum(t[0] for n, t in tried.items() if n <= found)
    lost = sum(t[1] for n, t in tried.items() if n <= found)
    # le plafond atteint ne peut pas être une sous-estimation : des pertes ne le faussent pas
    return found, found >= high or proved or (total >= MIN_SAMPLE and lost <= MAX_LOST_SHARE * total)


def _search(try_size, low, high, tries):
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


def freshest_series(window=KEEP_WINDOW, selector=""):
    """Expression MetricsQL : parmi les séries d'un même sens (SRC, DST, groupe) (un sens peut avoir deux séries : une paire
    NAT devenue directe, mesurée par chacune de ses sondes), seule la plus récente reste ; la valeur et l'âge affichés
    viennent alors de la même série. Sert à `and on (SRC, DST, MESH_GROUP, SERVER, CLIENT)`."""
    age = f"(time() - tlast_over_time(SYNTRAF_PMTU_BYTES{selector}[{window}]))"
    return f"({age} == on (SRC, DST, MESH_GROUP) group_left () min by (SRC, DST, MESH_GROUP) ({age}))"


SERIES_KEYS = "SRC, DST, MESH_GROUP, SERVER, CLIENT"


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
