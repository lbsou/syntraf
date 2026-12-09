"""Règles de sécurité du canal de contrôle (port 6531). Bibliothèque standard uniquement.

- Avant une authentification réussie, seule la commande AUTH est acceptée, dans un message court, et l'ensemble
  (poignée de main TLS comprise) doit aboutir avant AUTH_DEADLINE_S : sinon la connexion est fermée.
- Après, un message reste borné (MAX_MESSAGE_BYTES) : la taille annoncée sur 4 octets n'est plus crue sur parole.
- Les connexions simultanées sont limitées, au total et par adresse.
- Un client n'écrit que les mesures dont il est le récepteur (étiquette SERVER = son nom) : il ne peut pas
  fabriquer les séries d'un autre nœud.
- Un texte venu du réseau (nom de client...) est nettoyé avant d'entrer dans un journal : il ne peut pas y forger
  de fausses lignes.
"""
import re
import threading

PREAUTH_COMMANDS = frozenset({"AUTH"})
MAX_PREAUTH_BYTES = 64 * 1024
# Un client resté longtemps sans serveur envoie d'un coup les mesures qu'il a gardées (jusqu'à 86 400 points)
MAX_MESSAGE_BYTES = 64 * 1024 * 1024
AUTH_DEADLINE_S = 30
MAX_CONNECTIONS = 1000
MAX_CONNECTIONS_PER_IP = 50
# + chemins (st_paths) et tests d'accessibilité (st_reach, rangés à part, jamais dans la base), cibles externes
CLIENT_MEASUREMENTS = frozenset({"SYNTRAF", "SYNTRAF_LATENCY", "SYNTRAF_TCP", "SYNTRAF_PATH", "SYNTRAF_REACH",
                                 "SYNTRAF_PMTU", "SYNTRAF_TARGET", "SYNTRAF_HOST_SELFTEST"})
CLEAN_MAX = 120


def allowed(command, authenticated):
    # un type non hachable (liste, dict) venu du JSON ferait lever TypeError à « in » : ce n'est pas une commande
    return authenticated or (isinstance(command, str) and command in PREAUTH_COMMANDS)


def max_message_bytes(authenticated):
    return MAX_MESSAGE_BYTES if authenticated else MAX_PREAUTH_BYTES


AUTH_ADMITTED_FIELDS = ("CLIENT_UID", "PUBLIC_KEY", "TIMESTAMP", "SYNTRAF_CLIENT_VERSION")


def auth_payload_error(message, admitted=False):
    """Raison pour laquelle un message AUTH est inexploitable, None s'il est acceptable.

    Avant la décision d'admission : la charge est un objet dont CLIENT_UID est un nom (un client refusé ou en attente
    d'approbation reste répondu même sans les autres champs : sondes plus anciennes). Une fois admis (admitted=True) :
    la clé, la version et l'horodatage (nombre fini) sont aussi obligatoires. Les champs facultatifs (jeton,
    interfaces, capacités...) sont tolérés par le reste de l'authentification."""
    payload = message.get("PAYLOAD") if isinstance(message, dict) else None
    if not isinstance(payload, dict):
        return "AUTH PAYLOAD IS NOT AN OBJECT"
    if not isinstance(payload.get("CLIENT_UID"), str) or not payload["CLIENT_UID"]:
        return "AUTH CLIENT_UID IS NOT A NAME"
    if admitted:
        missing = [k for k in AUTH_ADMITTED_FIELDS if k not in payload]
        if missing:
            return f"AUTH PAYLOAD LACKS {', '.join(missing)}"
        ts = payload["TIMESTAMP"]
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts != ts or ts in (float("inf"), float("-inf")):
            return "AUTH TIMESTAMP IS NOT A NUMBER"
    return None


# Commandes dont la charge est un objet (None toléré là où le serveur lisait déjà « PAYLOAD or {} »)
OBJECT_PAYLOADS = frozenset({"SAVE_STATS_METRIC", "SYSTEM_INFOS", "SAVE_THREAD_STATUS", "SAVE_LOGS", "UPDATE_STATUS",
                             "GET_RELEASE_CHUNK", "GET_IPERF3V_CHUNK"})
OPTIONAL_PAYLOADS = frozenset({"SAVE_LOGS", "UPDATE_STATUS", "GET_RELEASE_CHUNK"})
STATS_FIELDS = ("timestamp", "if_pct_usage_rx", "if_pct_usage_tx", "mem_pct_free", "cpu_pct_usage")


def message_error(message):
    """Raison pour laquelle un message d'une session authentifiée est inexploitable (pas de commande, charge du
    mauvais type, champ obligatoire absent), None s'il est acceptable. La session fautive est fermée, jamais le serveur."""
    command = message.get("COMMAND")
    if not isinstance(command, str):
        return "MESSAGE WITHOUT A COMMAND"
    payload = message.get("PAYLOAD")
    if command in OBJECT_PAYLOADS and not isinstance(payload, dict) and not (payload is None and command in OPTIONAL_PAYLOADS):
        return f"{clean(command)} PAYLOAD IS NOT AN OBJECT"
    if command == "SAVE_STATS_METRIC":
        absent = [k for k in STATS_FIELDS if k not in payload]
        if absent:
            return f"SAVE_STATS_METRIC PAYLOAD LACKS {', '.join(absent)}"
        if any(isinstance(payload[k], (dict, list)) for k in STATS_FIELDS):
            return "SAVE_STATS_METRIC VALUES ARE NOT SCALARS"
    return None


def authorized_points(points, uid):
    """(points gardés, nombre rejetés) : seuls les points SYNTRAF dont l'étiquette SERVER est uid ; un point
    SYNTRAF_PMTU est en plus celui d'un sens de SA paire (SRC et DST sont SERVER et CLIENT, l'un vers l'autre)."""
    if not isinstance(points, list):
        return [], 1
    kept = [p for p in points if isinstance(p, dict) and isinstance(p.get("measurement"), str)
            and p["measurement"] in CLIENT_MEASUREMENTS
            and isinstance(p.get("tags"), dict) and p["tags"].get("SERVER") == uid
            and (p["measurement"] != "SYNTRAF_PMTU" or _own_direction(p["tags"]))]
    return kept, len(points) - len(kept)


def _own_direction(tags):
    src, dst, server, client = (tags.get(k) for k in ("SRC", "DST", "SERVER", "CLIENT"))
    return (all(isinstance(v, str) for v in (src, dst, server, client)) and src != dst
            and {src, dst} == {server, client})


def clean(text, limit=CLEAN_MAX):
    """Texte venu du réseau, sûr pour un journal : caractères de contrôle remplacés, longueur bornée."""
    text = re.sub(r"[\x00-\x1f\x7f]", "?", str(text))
    return text if len(text) <= limit else text[:limit] + "…"


class ConnectionLimiter:
    def __init__(self, max_total=MAX_CONNECTIONS, max_per_ip=MAX_CONNECTIONS_PER_IP):
        self.max_total, self.max_per_ip = max_total, max_per_ip
        self._by_ip = {}
        self._total = 0
        self._lock = threading.Lock()

    def acquire(self, ip):
        with self._lock:
            if self._total >= self.max_total or self._by_ip.get(ip, 0) >= self.max_per_ip:
                return False
            self._total += 1
            self._by_ip[ip] = self._by_ip.get(ip, 0) + 1
            return True

    def release(self, ip):
        with self._lock:
            if self._by_ip.get(ip):
                self._by_ip[ip] -= 1
                self._total -= 1
                if not self._by_ip[ip]:
                    del self._by_ip[ip]
