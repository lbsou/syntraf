import json
import threading
import uuid

STATS_METRICS = ("if_pct_usage_rx", "if_pct_usage_tx", "mem_pct_free", "cpu_pct_usage")
STATS_HISTORY = 100  # points gardés par courbe de la page Clients

class cc_client:
    _status = "UNKNOWN"
    _status_since = "UNKNOWN"
    _status_explanation = "UNKNOWN"
    _bool_dynamic_client = False
    _client_uid = "UNKNOWN"
    _ip_address = ""
    _tcp_port = "UNKNOWN"
    _system_stats = {}
    _system_infos = {}
    _clock_skew_in_seconds = -1
    _syntraf_version = ""
    _thread_status = {}
    metrics_buffer = None
    public_key = None          # clé publique présentée à la dernière authentification
    public_key_sha256 = None   # son empreinte (pour l'épingler depuis la webui)
    release_id = None          # release annoncée par le client à son authentification (None : version trop ancienne)
    update_failed = None       # dernière release abandonnée par son superviseur (retour arrière)
    platform = None            # plateforme annoncée à l'authentification (bundle iperf3v à lui proposer)
    iperf3_version = None      # version de son iperf3 effectif (None : sonde qui ne l'annonce pas)
    update_status = None       # dernier compte rendu de mise à jour ({"RELEASE", "STATE", "MESSAGE", "AT"})  # mesures en attente d'envoi chez le client, rapportées avec ses statistiques système
    system_stats_seq = 0       # numéro du dernier point reçu des courbes (page Clients : seulement les nouveaux)

    def __init__(self, status, status_since, status_explanation, bool_dynamic_client, client_uid, tcp_port=0,
                 ip_address=""):
        self._status = status
        self._status_since = status_since
        self._status_explanation = status_explanation
        self._bool_dynamic_client = bool_dynamic_client
        self._client_uid = client_uid
        self._ip_address = ip_address
        self._tcp_port = tcp_port
        # Propres à chaque client : en attribut de classe, ces dictionnaires étaient partagés par les clients créés
        # en cours de route (déclarés à chaud), et asjson() ne les renvoyait pas
        self._system_stats = {}
        self._system_infos = {}
        self._thread_status = {}
        # propre à cet objet : un curseur d'un autre objet (serveur redémarré) ne correspond jamais
        self._stats_epoch = uuid.uuid4().hex[:12]
        # le serveur web et les sessions des sondes sont de vrais fils (gevent sans monkey.patch_all) : un point
        # s'ajoute aux 4 courbes et à leur numéro d'un bloc, et la page Clients les copie d'un bloc
        self._stats_lock = threading.Lock()

    def add_system_stats(self, timestamp, values):
        """Un point de chaque courbe (CPU, mémoire, réseau) ; STATS_HISTORY points gardés par courbe."""
        point = {metric: (timestamp, values[metric]) for metric in STATS_METRICS}  # KeyError avant tout ajout
        with self._stats_lock:
            for metric in STATS_METRICS:
                points = self._system_stats.setdefault(metric, [])
                del points[:max(0, len(points) - STATS_HISTORY + 1)]
                points.append(point[metric])
            self.system_stats_seq += 1

    def clear_system_stats(self):
        """Courbes vidées (déconnexion) : la page Clients les efface à sa requête suivante."""
        with self._stats_lock:
            for metric in STATS_METRICS:
                self._system_stats[metric] = []

    def system_stats_since(self, cursor):
        """Points des courbes que la page n'a pas encore : (points par courbe, curseur, tout l'historique ?).

        cursor : celui de la réponse précédente (« objet:numéro »), ou None. Tout l'historique est renvoyé, et
        remplace celui de la page, quand le curseur est absent, illisible, d'un autre objet (serveur redémarré), en
        avance, ou trop ancien pour les points gardés ; aussi quand les courbes ont été vidées (déconnexion).
        Courbes et numéro copiés sous le verrou des ajouts : jamais un point à moitié ajouté."""
        with self._stats_lock:
            stats = {k: list(v) for k, v in list(self._system_stats.items())}
            seq = self.system_stats_seq
        epoch = self._stats_epoch
        new = None
        if isinstance(cursor, str) and epoch and cursor.startswith(epoch + ":"):
            tail = cursor[len(epoch) + 1:]
            # chiffres ASCII seulement (« ² ».isdigit() est vrai, int() le refuse) et longueur bornée (int() refuse
            # au-delà de 4300 chiffres) : un curseur illisible donne tout l'historique, pas une erreur
            if tail.isascii() and tail.isdigit() and len(tail) <= 20:
                new = seq - int(tail)
        if new is None or new < 0 or any(new >= len(v) for v in stats.values()):
            return stats, f"{epoch}:{seq}", True
        return {k: v[len(v) - new:] if new else [] for k, v in stats.items()}, f"{epoch}:{seq}", False

    # make it serializable so it can be returned by the WEBAPI
    def asjson(self, history=True):
        """history=False : sans les courbes, les informations système ni les fils (page Clients, chaque seconde)."""
        o_dict = self.__dict__
        j_dump = {}
        j_dump['status'] = self._status
        # Avec son fuseau : la webui l'affiche à l'heure du navigateur (le serveur tourne souvent en UTC).
        since = self._status_since
        j_dump['status_since'] = since.astimezone().isoformat(timespec="seconds") if hasattr(since, "astimezone") else since
        j_dump['status_explanation'] = self._status_explanation
        j_dump['bool_dynamic_client'] = self._bool_dynamic_client
        j_dump['client_uid'] = self._client_uid
        j_dump['ip_address'] = self._ip_address
        j_dump['clock_skew_in_seconds'] = self._clock_skew_in_seconds
        from lib import st_clock
        est = st_clock.estimate_of(self) or {}
        j_dump['clock_offset_ms'], j_dump['clock_drift_ppm'] = est.get("offset_ms"), est.get("drift_ppm")
        j_dump.update(st_clock.sync_state_of(self))  # horloge SYNTRAF de la sonde (latence aller simple)
        j_dump['syntraf_version'] = self._syntraf_version

        if not history:
            return json.dumps(j_dump, default=str)

        # Not connected client
        if '_system_stats' in o_dict:
            j_dump['system_stats'] = o_dict['_system_stats']

        # Not connected client
        if '_system_infos' in o_dict:
            j_dump['system_infos'] = o_dict['_system_infos']

        # Not connected client
        if '_thread_status' in o_dict:
            j_dump['thread_status'] = o_dict['_thread_status']

        # status_since est un datetime : default=str le rend en « AAAA-MM-JJ HH:MM:SS »
        return json.dumps(j_dump, default=str)

    def asdict(self):
        return {"STATUS": self.status, "STATUS_SINCE": self.status_since, "STATUS_EXPLANATION": self.status_explanation,
                "CLIENT_UID": self.client_uid, "IP_ADDRESS": self.ip_address, "TCP_PORT": self.tcp_port,
                "CLOCK_SKEW": self.clock_skew_in_seconds, "SYNTRAF_VERSION": self.syntraf_version}

    def get_thread_status(self):
        return self._thread_status

    def set_thread_status(self, value):
        self._thread_status = value

    def get_system_infos(self):
        return self._system_infos

    def set_system_infos(self, value):
        self._system_infos = value

    def get_syntraf_version(self):
        return self._syntraf_version

    def set_syntraf_version(self, value):
        self._syntraf_version = value

    def get_clock_skew_in_seconds(self):
        return self._clock_skew_in_seconds

    def set_clock_skew_in_seconds(self, value):
        self._clock_skew_in_seconds = value

    def get_system_stats(self):
        return self._system_stats

    def set_system_stats(self, value):
        self._system_stats = value

    def get_status_since(self):
        return self._status_since

    def set_status_since(self, value):
        self._status_since = value

    def get_status_explanation(self):
        return self._status_explanation

    def set_status_explanation(self, value):
        self._status_explanation = value

    def get_bool_dynamic_client(self):
        return self._bool_dynamic_client

    def set_bool_dynamic_client(self, value):
        self._bool_dynamic_client = value

    def get_status(self):
        return self._status

    def set_status(self, value):
        self._status = value

    def get_client_uid(self):
        return self._client_uid

    def set_client_uid(self, value):
        self._client_uid = value

    def get_ip_address(self):
        return self._ip_address

    def set_ip_address(self, value):
        self._ip_address = value

    def get_tcp_port(self):
        return self._tcp_port

    def set_tcp_port(self, value):
        self._tcp_port = value

    status = property(get_status, set_status)
    status_since = property(get_status_since, set_status_since)
    status_explanation = property(get_status_explanation, set_status_explanation)
    bool_dynamic_client = property(get_bool_dynamic_client, set_bool_dynamic_client)
    client_uid = property(get_client_uid, set_client_uid)
    ip_address = property(get_ip_address, set_ip_address)
    tcp_port = property(get_tcp_port, set_tcp_port)
    system_stats = property(get_system_stats, set_system_stats)
    system_infos = property(get_system_infos, set_system_infos)
    clock_skew_in_seconds = property(get_clock_skew_in_seconds, set_clock_skew_in_seconds)
    syntraf_version = property(get_syntraf_version, set_syntraf_version)