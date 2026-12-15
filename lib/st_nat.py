"""Clients derrière un NAT : détection et maintien de la correspondance NAT du flux de retour.

Un client déclaré BEHIND_NAT n'ouvre aucun port d'écoute : il lance iperf3 --bidir vers chaque pair, et la même
session mesure les deux sens. Le flux de retour (pair → client) arrive sur un port UDP que le client a ouvert en
sortie ; beaucoup de NAT n'entretiennent une correspondance qu'avec le trafic sortant (RFC 4787, REQ-6) : sans
paquet sortant depuis ce port, elle expire (souvent 30 s à 2 min) et le flux de retour est coupé. Un datagramme
vide, envoyé régulièrement depuis ce port vers le pair, la garde ouverte.

Le maintien est éteint par défaut et se règle par sonde (SERVER_CLIENT.NAT_KEEPALIVE, keepalive_wanted) : il ne sert
presque que derrière un CGNAT (Starlink, 4G/5G) et fausse ailleurs les compteurs UDP du pair.

Une sonde peut aussi annoncer elle-même qu'elle ne reçoit aucune connexion (CLIENT.NO_INBOUND, écrit par une
installation Windows sans droits admin : pare-feu fermé) : le serveur la traite alors comme BEHIND_NAT. L'annonce vit
en mémoire (NO_INBOUND), pas dans la config sur disque : un réglage de l'interface ne l'efface pas, et la sonde la
renouvelle à chaque connexion. Toute lecture de « sortant seulement » passe par outbound_only().
"""
import socket
import struct

# Serveur : UID des sondes qui ont annoncé ne recevoir aucune connexion
NO_INBOUND = set()


def outbound_only(client):
    """Sonde qui n'ouvre aucun port : déclarée BEHIND_NAT, ou annoncée par elle-même (NO_INBOUND)."""
    return bool(client.get("BEHIND_NAT")) or client.get("UID") in NO_INBOUND


def keepalive_wanted(edge):
    """Le connecteur doit-il entretenir la correspondance NAT de son flux de retour ? Seulement si le serveur l'a
    demandé (SERVER_CLIENT.NAT_KEEPALIVE, éteint par défaut) : utile presque uniquement derrière un CGNAT qui ne
    garde une correspondance ouverte qu'avec du trafic sortant (Starlink, 4G/5G). Ailleurs, chaque datagramme arrive
    chez le pair sur la socket du flux retour, qu'iperf3 ne lit jamais, et son noyau le compte comme une erreur de
    réception UDP (fausses pertes locales). Un serveur plus ancien n'envoie pas la clé : pas de maintien."""
    return bool((edge or {}).get("BIDIR")) and (edge or {}).get("NAT_KEEPALIVE") is True


def flag(value):
    """Réglage oui/non d'un fichier : le booléen TOML true, ou "1", "true", "yes" (casse ignorée)."""
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() in ("1", "true", "yes")


def config_no_inbound(client_section):
    """CLIENT.NO_INBOUND de la config d'une sonde (flag)."""
    return flag((client_section or {}).get("NO_INBOUND"))

KEEPALIVE_INTERVAL_S = 15


def nat_detected(observed_ip, local_addresses):
    """True si l'adresse vue par le serveur n'est aucune des adresses du client (il est derrière un NAT) ;
    None si le client n'a pas donné ses adresses (version antérieure) ou une liste inexploitable (venue du réseau :
    pas une liste, ou sans aucune adresse sous forme de texte)."""
    if not isinstance(local_addresses, (list, tuple)):
        return None
    known = {a for a in local_addresses if isinstance(a, str)}
    return observed_ip not in known if known else None


def local_ipv4_addresses():
    """Adresses IPv4 des interfaces du client, envoyées au serveur à l'authentification."""
    try:
        import psutil
        return sorted({a.address for addrs in psutil.net_if_addrs().values() for a in addrs
                       if a.family == socket.AF_INET})
    except Exception:  # noqa: BLE001 - simple indication pour le serveur
        return []


def udp_keepalive(src_port, dst_port):
    """En-tête UDP d'un datagramme vide (8 octets, somme de contrôle 0 : facultative en IPv4)."""
    return struct.pack("!HHHH", src_port, dst_port, 8, 0)


def send_keepalive(src_ip, src_port, dst_ip, dst_port):
    """Envoie le datagramme depuis le port du flux de retour, déjà pris par iperf3 : socket brute (Linux, root ou
    CAP_NET_RAW) ; le noyau ajoute l'en-tête IP. Lève OSError si ce n'est pas permis."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    try:
        if src_ip:
            s.bind((src_ip, 0))
        s.sendto(udp_keepalive(src_port, dst_port), (dst_ip, 0))
    finally:
        s.close()
