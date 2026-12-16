# SYNTRAF GLOBAL IMPORT
import lib.st_process_and_thread
from lib.st_crypto import *
from lib.st_struct import cl_ifreq
from lib.st_process_and_thread import *
from lib.st_read_toml import read_conf
from lib.st_conf_validation import valid_dir_rsa_keypair, validate_ipv4
from lib.st_obj_cc_client import cc_client
from lib.st_cc_commands import (queue_client_ip_update, next_command, dynamic_client_uids, ForgetScheduler, enqueue,
                                replace_action)
from lib.st_sockutil import recv_exact, recv_message, ProtocolViolation
from lib import st_addresses
from lib import st_channel_guard as guard
from lib import st_identity
from lib import st_preauth
from lib.st_files import open_private, write_private_atomic
from lib.st_config_diff import edges_to_restart, reuse_keys
from lib.st_iperf3_credentials import load_or_create
from lib import st_db_write, st_enrollment, st_log_forward, st_log_store, st_nat, st_release, st_syslog, st_updater
from lib import st_iperf3_bundle
from lib import st_probe_status
from lib import st_flow_watch
import base64
import itertools

import errno
import socket
# SYNTRAF SERVER IMPORT
if not CompilationOptions.client_only:
    from gevent.pool import Pool
    from lib.st_influxdb import *  # import ssl after monkey patch because of urllib3

from lib.st_conf_validation import generate_client_config_mesh

# BUILTIN IMPORT
from socketserver import TCPServer, ThreadingMixIn, StreamRequestHandler
import logging
import sys
import time
import threading
import json
from json import JSONEncoder
import select
from lib import st_struct
import platform
import traceback
import pathlib
import os
import inspect
import os.path
import re
import struct
from datetime import datetime
from copy import copy, deepcopy
from ctypes import *

# PACKAGE IMPORT
import ssl  # import ssl after monkey patch
import json
import psutil

server_log = logging.getLogger("syntraf." + "lib.st_server")
client_log = logging.getLogger("syntraf." + "lib.st_client")





#################################################################################
###  SOCKET RCV
#################################################################################
def sock_rcv(sckt, max_bytes=guard.MAX_MESSAGE_BYTES, deadline=None, min_rate=None):
    """Message suivant (dict) ; None si la connexion se ferme. Taille bornée (max_bytes) et échéance facultative
    (prolongée selon la taille du message si min_rate est donné) : ProtocolViolation au-delà (voir
    lib/st_channel_guard.py)."""
    try:
        data = recv_message(sckt, max_bytes, deadline, min_rate)
        if data is None: return None
        try:
            result = json.loads(data)
        except (ValueError, RecursionError) as exc:  # JSON invalide, octets non UTF-8, imbrication démesurée
            raise ProtocolViolation(f"invalid JSON message ({type(exc).__name__})") from exc
        if not isinstance(result, dict):  # « null » passait pour une connexion fermée ; les autres plantaient plus loin
            raise ProtocolViolation(f"message is not a JSON object ({type(result).__name__})")
        return result

    except Exception as exc:
        raise exc


# Un message du serveur doit arriver en entier dans ce délai (plus que le délai d'un recv), prolongé de taille / débit
# minimal : un morceau de release (256 Kio, ~350 ko en base64) dépassait 60 s sous ~47 kbit/s utiles. 1000 octets/s
# (8 kbit/s) : en deçà, le pair est coupé comme avant.
CLIENT_MESSAGE_DEADLINE_S = 60
CLIENT_MIN_RATE_BYTES_S = 1000


def client_rcv(ssl_conn):
    """sock_rcv côté sonde, avec une échéance globale par message : le délai du socket ne borne que chaque recv(), et un
    serveur qui envoie un octet de temps en temps gardait la sonde indéfiniment sur un seul message."""
    timeout = ssl_conn.gettimeout() if hasattr(ssl_conn, "gettimeout") else None
    try:
        return sock_rcv(ssl_conn, deadline=time.monotonic() + CLIENT_MESSAGE_DEADLINE_S,
                        min_rate=CLIENT_MIN_RATE_BYTES_S)
    finally:
        if hasattr(ssl_conn, "settimeout"):
            ssl_conn.settimeout(timeout)  # l'échéance a pu abaisser le délai du socket


#################################################################################
###  SOCKET SENDALL
#################################################################################
def sock_send(sckt, payload, command, clock_t2=None):
    """clock_t2 (serveur, réponse à AWAITING_COMMAND) : joint les instants de réception (T2) et de réponse (T3, lu
    juste avant la sérialisation) et l'époque du serveur, dont la sonde tire son horloge SYNTRAF (lib/st_clock.py)."""
    try:
        message = {'COMMAND': command, 'PAYLOAD': payload}
        if clock_t2 is not None:
            from lib import st_clock
            message['CLOCK'] = {"T2": clock_t2, "T3": st_clock.server_now(), "EPOCH": st_clock.SERVER_EPOCH}
        encoded_payload = json.dumps(message, ensure_ascii=False, default=str).encode("utf-8")
        data_size = struct.pack(">l", len(encoded_payload))

        # Une seule écriture : en deux, Nagle retient la seconde jusqu'à l'accusé différé du pair (~40 ms par échange)
        sckt.sendall(data_size + encoded_payload)
        return True

    except Exception as exc:
        raise exc


def cpu_model_and_frequency():
    """Modèle et fréquence maximale du processeur, sans dépendance (remplace py-cpuinfo)."""
    model = ""
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as f:
            for line in f:
                key, _, value = line.partition(":")
                if key.strip() in ("model name", "Model", "Hardware", "cpu model") and value.strip():
                    model = value.strip()
                    break
    except OSError:
        pass
    if not model and platform.system() == "Darwin":
        try:
            import subprocess
            model = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True,
                                   timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            model = ""
    model = model or platform.processor() or platform.machine()
    try:
        freq = psutil.cpu_freq()
        frequency = f"{(freq.max or freq.current) / 1000:.4f} GHz" if freq and (freq.max or freq.current) else ""
    except Exception:  # noqa: BLE001 - absent sur certains systèmes et conteneurs
        frequency = ""
    return model, frequency


def get_system_infos():
    uname = platform.uname()
    python_version = platform.python_version()
    cpu_brand, cpu_frequency = cpu_model_and_frequency()
    cpu_count_logical = psutil.cpu_count(logical=True)
    cpu_count_physical = psutil.cpu_count(logical=False)
    memory_mb_physical = round(psutil.virtual_memory().total / 1024 / 1024)
    boot_time = datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S")
    system_infos = {'SYSTEM': uname.system, 'NODE_NAME': uname.node, 'RELEASE': uname.release, 'VERSION': uname.version,
                    'PROCESSOR': uname.processor, 'PYTHON_VERSION': python_version, 'CPU_LOGICAL': cpu_count_logical,
                    'CPU_PHYSICAL': cpu_count_physical, 'MEMORY_MB': memory_mb_physical, 'BOOT_TIME': boot_time,
                    'CPU_FREQUENCY': cpu_frequency, 'CPU_MODEL': cpu_brand, 'TIMEZONE': DefaultValues.TIMEZONE}
    return system_infos


# Erreurs de connexion qui disent « le serveur n'est pas joignable » (refus, délai, réseau ou hôte injoignable) : elles
# seules reportent l'échéance de confirmation d'une release en attente. Pas TLS, pas l'authentification, pas le protocole.
_NETWORK_ERRNOS = {getattr(errno, name) for name in ("ECONNREFUSED", "ETIMEDOUT", "ENETUNREACH", "EHOSTUNREACH",
                                                     "ENETDOWN", "EHOSTDOWN", "ENETRESET") if hasattr(errno, name)}


def _note_address(uid, address):
    """Adresse « vue en dernier » et son historique (lib/st_address_history.py) : affichage seulement, jamais une
    erreur pour la connexion."""
    try:
        from lib import st_address_history
        st_address_history.store().seen(uid, address)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).warning(f"ADDRESS OF {uid} NOT NOTED: {type(exc).__name__}: {exc}")


def _note_departure(uid):
    try:
        from lib import st_address_history
        st_address_history.store().left(uid)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).warning(f"DEPARTURE OF {uid} NOT NOTED: {type(exc).__name__}: {exc}")


def client_network_failure(exc):
    """La connexion a échoué au niveau RÉSEAU (le serveur n'a pas pu être atteint) ?"""
    if isinstance(exc, ssl.SSLError):  # sous-classe d'OSError : le serveur a répondu, ce n'est pas le réseau
        return False
    if isinstance(exc, (socket.gaierror, TimeoutError, ConnectionRefusedError)):
        return True
    return isinstance(exc, OSError) and exc.errno in _NETWORK_ERRNOS


PROBE_TIMEOUT_S = 5
PROBE_MIN_INTERVAL_S = 60
_last_raw_probe = None   # time.monotonic() de la dernière sonde TCP brute de ce processus


def client_server_unreachable(_config):
    """Sonde TCP brute et indépendante du code de connexion de la release : SERVER:SERVER_PORT tels qu'écrits dans la
    configuration, sans TLS ni code de session. True seulement si elle échoue elle aussi au niveau réseau : une release
    au code réseau défectueux (mauvais port, nom mal calculé) ne doit pas reporter elle-même son échéance."""
    try:
        host, port = _config['CLIENT']['SERVER'], int(_config['CLIENT']['SERVER_PORT'])
        with socket.create_connection((host, port), timeout=PROBE_TIMEOUT_S):
            return False
    except OSError as exc:
        return client_network_failure(exc)
    except (KeyError, TypeError, ValueError):
        return False


def client_hold_confirmation(_config=None):
    """Le serveur est injoignable (réseau) : la release en attente ne peut pas se confirmer, son échéance ne court pas
    (st_updater.hold_confirmation, au plus une fois par minute, au plus 24 h), si la sonde brute (_config donnée) le
    confirme. Sans effet hors du superviseur."""
    rid = os.environ.get(st_updater.ENV_RELEASE)
    if not rid or not os.environ.get(st_updater.ENV_CHILD):
        return
    base = str(DefaultValues.SYNTRAF_INSTALL_DIR)
    if not st_updater.hold_possible(base, rid):  # release confirmée, ou reportée il y a moins d'une minute
        return
    if _config is not None:
        global _last_raw_probe
        now = time.monotonic()
        if _last_raw_probe is not None and now - _last_raw_probe < PROBE_MIN_INTERVAL_S:
            return   # sonde brute au plus une fois par minute et par processus : sinon une connexion vide à chaque tentative
        _last_raw_probe = now
    if _config is not None and not client_server_unreachable(_config):
        client_log.warning("THE SERVER ANSWERS A PLAIN TCP CONNECTION: THE CONFIRMATION DEADLINE IS NOT POSTPONED")
        return
    try:
        if st_updater.hold_confirmation(base, rid):
            client_log.info(f"SERVER UNREACHABLE: CONFIRMATION DEADLINE OF RELEASE {rid} POSTPONED")
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la reconnexion
        client_log.warning(f"CONFIRMATION DEADLINE NOT POSTPONED: {type(exc).__name__}:{exc}")


def client_sck_init(_config):
    ssl_conn = None
    connected = False   # la connexion TCP + TLS est établie : une erreur ensuite n'est plus « réseau »
    try:
        # Résolution d'abord, une seule fois : un nom introuvable met fin à cette tentative (le watchdog réessaie
        # dans quelques secondes), au lieu d'une boucle sans fin et sans message qui ne laissait jamais le fil mourir.
        server_name = _config['CLIENT']['SERVER']
        try:
            server_ip_addr = socket.gethostbyname(server_name)
        except socket.gaierror as e:
            client_log.warning(f"ERROR RESOLVING THE NAME OF THE SERVER '{server_name}' : {e.strerror or e}")
            st_probe_status.STATUS.problem(f"server name not found: {server_name}")
            client_hold_confirmation(_config)
            sys.exit()
        if not validate_ipv4(server_ip_addr):
            client_log.warning(f"THE SERVER '{server_name}' RESOLVES TO '{server_ip_addr}', NOT AN IPV4 ADDRESS")
            st_probe_status.STATUS.problem(f"server name {server_name} is not an IPv4 address")
            sys.exit()

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        set_tcp_ka(s, client_log)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        # Validating if certificate hostname match
        context.check_hostname = False

        # We ask for the server certificate
        context.verify_mode = ssl.CERT_NONE

        # Wrapping the socket
        # Connexion TCP et poignée de main TLS séparées : seul un échec de la première est une panne réseau
        ssl_conn = context.wrap_socket(s, server_side=False, do_handshake_on_connect=False)

        client_log.info(f"TRYING TO CONNECT TO : {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']}")

        # CONNECT: short timeout so that a connection attempt started during an outage does not delay the
        # reconnection long after the network is back; then the control channel timeout applies.
        ssl_conn.settimeout(DefaultValues.CONTROL_CHANNEL_CONNECT_TIMEOUT)
        ssl_conn.connect((server_ip_addr, int(_config['CLIENT']['SERVER_PORT'])))
        connected = True
        ssl_conn.do_handshake()
        ssl_conn.settimeout(DefaultValues.CONTROL_CHANNEL_TIMEOUT)
        client_check_server_identity(_config, ssl_conn)

        if server_ip_addr != _config['CLIENT']['SERVER']:
            client_log.info(f"CONNECTED TO : {_config['CLIENT']['SERVER']}({server_ip_addr}):{_config['CLIENT']['SERVER_PORT']}")
        else:
            client_log.info(f"CONNECTED TO : {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']}")

    except (ConnectionRefusedError, ConnectionResetError) as exc:
        client_log.warning(
            f"ERROR CONNECTING TO {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']} : CONNECTION REFUSED")
        st_probe_status.STATUS.problem(f"connection refused by {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']}")
        if not connected and client_network_failure(exc):
            client_hold_confirmation(_config)
        sys.exit()
    except OSError as exc:
        # Any failure (unreachable, connect timeout...) ends this attempt: the watchdog retries shortly.
        # Continuing used to hand back an unconnected socket that then waited for nothing.
        reason = "NETWORK UNREACHABLE" if exc.errno == 101 else f"{type(exc).__name__.upper()}: {exc}"
        client_log.warning(f"ERROR CONNECTING TO {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']} : {reason}")
        where = f"{_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']}"
        st_probe_status.STATUS.problem(f"server {where} unreachable: {exc.strerror or exc}" if not connected
                                       else f"secure connection to {where} failed: {exc.strerror or exc}")
        if not connected and client_network_failure(exc):
            client_hold_confirmation(_config)
        sys.exit()
    except Exception as exc:
        client_log.error(f"client:{type(exc).__name__}:{exc}", exc_info=True)
        st_probe_status.STATUS.problem(f"connection failed: {type(exc).__name__}: {exc}")
        sys.exit()

    if ssl_conn is None:
        sys.exit()
    else:
        return ssl_conn


def client_connect_utime(_config):
    try:
        return datetime.now().timestamp()
    except Exception as exc:
        raise exc


def client_detect_type_if():
    pass
    # ifreq = struct.pack('16sh', 'wlan0', 0)
    # flags = struct.unpack('16sh', fcntl.ioctl(sockfd, SIOCGIFFLAGS, ifreq))[1]
    # ifreq.ifr_name = c_char_p("wlp4s0".encode('utf-8'))
    # "wlp4s0".encode('utf-8')
    # ifreq.ifr_name = create_string_buffer(b"wlp4s0", IFNAMSIZ)

    # ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # IFNAMSIZ = 16
    # SIOCGIWNAME = 0x8B01
    # ifreq = st_struct.cl_ifreq()
    #
    # ifreq.ifr_name = b"wlp4s0"
    # ifreq.ifr_slave = b"wlp4s0"
    # print(b"wlp4s0".hex())
    #
    # if sys.platform == "linux":
    #     try:
    #         info = fcntl.ioctl(ss, SIOCGIWNAME, ifreq)
    #         print(info)
    #         print("wireless")
    #     except Exception as exc:
    #         print(exc)
    #         print("not wireless")


_RUNNING_RELEASE = []


def running_release():
    """Release de la version qui tourne : désignée par le superviseur, sinon calculée depuis le code en place."""
    if not _RUNNING_RELEASE:
        rid = os.environ.get(st_updater.ENV_RELEASE)
        if not rid:
            try:
                rid = st_release.release_id(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_VERSION)
            except OSError:
                rid = DefaultValues.SYNTRAF_VERSION
        _RUNNING_RELEASE.append(rid)
    return _RUNNING_RELEASE[0]


def last_failed_release():
    try:
        failed = st_updater.read_state(str(DefaultValues.SYNTRAF_INSTALL_DIR))["failed"]
        return failed[-1] if failed else None
    except Exception:  # noqa: BLE001
        return None


CONFIRM_RETRY_S = 10             # confirmation non écrite (state.json verrouillé : antivirus) : nouvel essai
_confirm_retry_at = None         # monotonic() du prochain essai ; None = rien à retenter


def client_confirm_release():
    """La version démarrée a rejoint le serveur et reçu sa config : elle devient définitive (plus de retour arrière).
    Une écriture refusée (Windows : state.json ouvert par un antivirus) ne fait pas tomber la session : un WARNING,
    puis client_retry_confirmation réessaie dans la boucle de session (CONFIRM_GRACE_S laisse 600 s)."""
    global _confirm_retry_at
    rid = os.environ.get(st_updater.ENV_RELEASE)
    if not rid:
        return
    try:
        confirmed = st_updater.confirm(str(DefaultValues.SYNTRAF_INSTALL_DIR), rid)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la session
        if _confirm_retry_at is None:
            client_log.warning(f"RELEASE {rid} NOT CONFIRMED YET ({type(exc).__name__}:{exc}); RETRYING EVERY "
                               f"{CONFIRM_RETRY_S} S")
        _confirm_retry_at = time.monotonic() + CONFIRM_RETRY_S
        return
    if _confirm_retry_at is not None:
        client_log.info(f"RELEASE {rid} CONFIRMATION WRITTEN AFTER A RETRY")
    _confirm_retry_at = None
    if confirmed:
        client_log.info(f"RELEASE {rid} CONFIRMED")


def client_retry_confirmation():
    """Boucle de session : retente la confirmation qui n'a pas pu s'écrire, au plus toutes les CONFIRM_RETRY_S."""
    if _confirm_retry_at is not None and time.monotonic() >= _confirm_retry_at:
        client_confirm_release()


def client_command_update(_config, ssl_conn, received_data):
    """Télécharge la release annoncée par le serveur (par morceaux), la vérifie, l'installe à côté de la version en
    place, puis demande au superviseur de basculer. Un compte rendu est envoyé au serveur dans tous les cas."""
    info = received_data.get('PAYLOAD') or {}
    rid, expected_sha256 = info.get('RELEASE'), info.get('SHA256')
    try:
        size = int(info.get('SIZE') or 0)
    except (TypeError, ValueError):  # hors de tout try, la session s'arrêtait sur une traceback sans compte rendu
        client_log.error(f"UPDATE REFUSED: INVALID SIZE {guard.clean(info.get('SIZE'))}")
        try:
            sock_send(ssl_conn, {"RELEASE": rid, "STATE": "FAILED", "MESSAGE": "invalid release size"}, "UPDATE_STATUS")
        except OSError:
            pass
        return
    # Nom sûr (il entre dans des chemins) et signature de la clé du serveur épinglée : sinon rien n'est installé
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,80}", str(rid or "")) or ".." in str(rid):
        client_log.error(f"UPDATE REFUSED: INVALID RELEASE NAME {guard.clean(rid)}")
        return
    if not st_identity.verify_release(_config['CLIENT'].get('_SERVER_PUBLIC_PEM', ""), rid, expected_sha256, size,
                                      info.get('SIGNATURE')):
        client_log.error(f"UPDATE TO {rid} REFUSED: THE RELEASE IS NOT SIGNED BY THE PINNED SERVER KEY")
        try:
            sock_send(ssl_conn, {"RELEASE": rid, "STATE": "FAILED", "MESSAGE": "release not signed by the server"},
                      "UPDATE_STATUS")
        except OSError:
            pass
        return
    base = str(DefaultValues.SYNTRAF_INSTALL_DIR)
    # Release déjà en service, ou déjà installée et en attente de bascule (UPDATE mis deux fois en file) : stage()
    # supprime le dossier de la release avant de la réextraire, donc celui de la version qui tourne, ou que le
    # superviseur s'apprête à démarrer. Rien n'est retéléchargé ; la bascule est seulement redemandée si elle attend.
    if rid == running_release():
        client_log.info(f"UPDATE TO RELEASE {rid} IGNORED: IT IS THE RELEASE ALREADY RUNNING")
        try:  # sans compte rendu, la page Mises à jour du serveur reste en attente
            sock_send(ssl_conn, {"RELEASE": rid, "STATE": "UP_TO_DATE", "MESSAGE": "already running this release"},
                      "UPDATE_STATUS")
        except OSError:
            pass
        return
    state = st_updater.read_state(base)
    if state["current"] == rid and (state["pending"] or {}).get("id") == rid:
        client_log.info(f"UPDATE TO RELEASE {rid} IGNORED: ALREADY INSTALLED, SWITCHING")
        try:
            st_updater.request_restart(base)
            report = {"RELEASE": rid, "STATE": "STAGED", "MESSAGE": "already installed, switching"}
        except OSError as exc:
            # Sans bascule demandée, un STAGED laisserait la page Mises à jour en « SWITCHING » sans fin
            client_log.error(f"SWITCH TO RELEASE {rid} NOT REQUESTED: {exc}")
            report = {"RELEASE": rid, "STATE": "FAILED", "MESSAGE": f"switch not requested: {exc}"[:500]}
        try:
            sock_send(ssl_conn, report, "UPDATE_STATUS")
        except OSError:
            pass
        return
    client_log.info(f"UPDATE TO RELEASE {rid} REQUESTED BY THE SERVER")
    path = os.path.join(base, "releases", f"download-{rid}.tar.gz")
    switched = False
    try:
        if not os.environ.get(st_updater.ENV_CHILD):
            raise st_updater.UpdateError("SYNTRAF is not started through its supervisor (syntraf.py run by the "
                                         "service): it cannot switch versions")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        offset = 0
        with open(path, "wb") as f:
            while True:
                sock_send(ssl_conn, {"RELEASE": rid, "OFFSET": offset}, "GET_RELEASE_CHUNK")
                answer = client_rcv(ssl_conn)
                payload = (answer or {}).get('PAYLOAD') or {}
                if (answer or {}).get('COMMAND') != "RELEASE_CHUNK" or payload.get('ERROR'):
                    raise st_updater.UpdateError(payload.get('ERROR') or "unexpected answer while downloading")
                data = base64.b64decode(payload['DATA'])
                f.write(data)
                offset += len(data)
                if payload.get('EOF') or offset > size:
                    break
        target = st_updater.stage(base, path, expected_sha256, rid, python=sys.executable,
                                  force=bool(info.get('FORCE')))
        try:
            note = client_iperf3v_for_release(_config, ssl_conn, info.get('IPERF3V'), target)
        except (ProtocolViolation, socket.timeout) as exc:
            # Le code est installé : il bascule quand même (le rattrapage apportera iperf3v) ; la session, désalignée,
            # se ferme ensuite
            switched = True
            st_updater.request_restart(base)
            try:
                sock_send(ssl_conn, {"RELEASE": rid, "STATE": "STAGED", "MESSAGE": (
                    f"installed, switching; iperf3v download interrupted: {type(exc).__name__}")[:500]}, "UPDATE_STATUS")
            except OSError:
                pass
            raise
        message = "installed, switching" + (f"; {note}" if note else "")
        switched = True  # la release est installée : la bascule est demandée même si le compte rendu se perd
        try:
            sock_send(ssl_conn, {"RELEASE": rid, "STATE": "STAGED", "MESSAGE": message[:500]}, "UPDATE_STATUS")
        except OSError as exc:
            client_log.warning(f"RELEASE {rid} INSTALLED, REPORT NOT SENT ({type(exc).__name__}): SWITCHING ANYWAY")
        client_log.info(f"RELEASE {rid} INSTALLED, ASKING THE SUPERVISOR TO SWITCH")
        st_updater.request_restart(base)
    except (ProtocolViolation, socket.timeout) as exc:
        # Lecture interrompue au milieu d'un morceau (échéance, taille, JSON, silence) : le reste du morceau est encore
        # dans le tube, la lecture suivante le prendrait pour une longueur. La session se ferme (la sonde se
        # reconnecte) ; le fichier partiel est supprimé plus bas.
        client_log.error(f"UPDATE TO RELEASE {rid} INTERRUPTED: THE STREAM IS NO LONGER ALIGNED, CLOSING THE SESSION")
        if not switched:  # code installé, seul iperf3v manque : compte rendu déjà envoyé (STAGED)
            try:  # le sens d'émission est encore aligné : le serveur apprend pourquoi la release n'est pas installée
                sock_send(ssl_conn, {"RELEASE": rid, "STATE": "FAILED",
                                     "MESSAGE": f"download interrupted: {type(exc).__name__}: {exc}"[:500]}, "UPDATE_STATUS")
            except OSError:
                pass
        raise
    except Exception as exc:
        client_log.error(f"UPDATE TO RELEASE {rid} FAILED: {exc}")
        sock_send(ssl_conn, {"RELEASE": rid, "STATE": "FAILED", "MESSAGE": str(exc)[:500]}, "UPDATE_STATUS")
    finally:
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------------- iperf3v livré par la mise à jour
def client_iperf3_identity(_config):
    """Plateforme (bundle iperf3v à proposer) et version de l'iperf3 effectif, annoncées à l'authentification.
    La version n'est relue que si le binaire change (un --version à chaque connexion coûterait)."""
    binary = (_config.get('GLOBAL') or {}).get('IPERF3_BINARY_PATH')
    client = _config.setdefault('CLIENT', {})
    if client.get('_IPERF3_VERSION_OF') != binary or '_IPERF3_VERSION' not in client:
        client['_IPERF3_VERSION'] = st_iperf3_bundle.binary_version(binary) if binary and binary != "DISABLE" else None
        client['_IPERF3_VERSION_OF'] = binary
    return {"PLATFORM": st_iperf3_bundle.platform_name(), "IPERF3_VERSION": client['_IPERF3_VERSION']}


def client_note_acceptance(_config, received_data):
    """Offre de bundle iperf3v jointe à l'acceptation (None : serveur sans bundle ou d'une version antérieure)."""
    payload = (received_data or {}).get('PAYLOAD')
    offer = payload.get('IPERF3V') if isinstance(payload, dict) else None
    _config.setdefault('CLIENT', {})['_IPERF3V_OFFER'] = offer if isinstance(offer, dict) else None
    # Ce que le serveur sait recevoir ; sans charge ou sans cette liste : serveur plus ancien (il rejetterait SYNTRAF_PMTU)
    caps = payload.get('CAPABILITIES') if isinstance(payload, dict) else None
    _config['CLIENT']['_SERVER_CAPABILITIES'] = [c for c in caps if isinstance(c, str)] if isinstance(caps, list) else []
    if 'TARGETS' not in _config['CLIENT']['_SERVER_CAPABILITIES'] and _config.get('TARGETS'):
        # serveur plus ancien, sans les cibles : il rejetterait chaque SYNTRAF_TARGET (un avertissement par envoi)
        from lib import st_target_scheduler
        _config['TARGETS'] = []
        st_target_scheduler.MANAGER.clear()
        client_log.info("TARGETS STOPPED: THE SERVER DOES NOT HANDLE THEM")


def client_release_dir():
    """Dossier de la release en service, désignée par le superviseur (comme au chargement de la configuration), ou
    None (code de l'installation, hors superviseur)."""
    if not os.environ.get(st_updater.ENV_CHILD):
        return None
    return st_iperf3_bundle.running_release_dir(DefaultValues.SYNTRAF_INSTALL_DIR, os.environ.get(st_updater.ENV_RELEASE))


def _iperf3_managed(_config):
    g = _config.get('GLOBAL') or {}
    return st_iperf3_bundle.is_managed(g.get('_IPERF3_CONFIGURED', g.get('IPERF3_BINARY_PATH')),
                                       DefaultValues.SYNTRAF_INSTALL_DIR)


def _valid_iperf3v_offer(_config, offer):
    """L'offre si elle vise cette plateforme, est bien formée et signée par la clé épinglée du serveur ; sinon None."""
    platform = st_iperf3_bundle.platform_name()
    try:
        version, sha256, size = offer['VERSION'], offer['SHA256'], offer['SIZE']
        if platform is None or offer.get('PLATFORM') != platform or isinstance(size, bool) or not isinstance(size, int) \
                or not 0 < size <= st_iperf3_bundle.MAX_BUNDLE_BYTES or not re.fullmatch(r"[0-9a-f]{64}", str(sha256)) \
                or not re.fullmatch(r"[A-Za-z0-9.+-]{1,40}", str(version)):
            return None
        if not st_identity.verify_release(_config['CLIENT'].get('_SERVER_PUBLIC_PEM', ""),
                                          st_iperf3_bundle.message_name(version, platform), sha256, size,
                                          offer.get('SIGNATURE')):
            return None
    except Exception:  # noqa: BLE001 - offre illisible : ignorée
        return None
    return {"PLATFORM": platform, "VERSION": version, "SHA256": sha256, "SIZE": size}


def client_iperf3v_fetch(_config, ssl_conn, offer, release_dir):
    """Télécharge le bundle (par morceaux) et l'installe dans release_dir ; renvoie le chemin du binaire. Le fichier
    téléchargé est toujours supprimé. Interruption au milieu d'un morceau : ProtocolViolation / socket.timeout
    remontent (la session se ferme, comme pour la release)."""
    folder = os.path.join(str(DefaultValues.SYNTRAF_INSTALL_DIR), "releases")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"download-iperf3v-{offer['SHA256'][:12]}-{os.getpid()}.tar.gz")
    try:
        offset = 0
        with open(path, "wb") as f:
            while True:
                sock_send(ssl_conn, {"PLATFORM": offer['PLATFORM'], "SHA256": offer['SHA256'], "OFFSET": offset},
                          "GET_IPERF3V_CHUNK")
                answer = client_rcv(ssl_conn)
                if answer is None:  # session fermée : une coupure du flux, pas un bundle refusé
                    raise ProtocolViolation("the session closed while downloading iperf3v")
                payload = answer.get('PAYLOAD') or {}
                if answer.get('COMMAND') != "IPERF3V_CHUNK" or payload.get('ERROR'):
                    raise st_iperf3_bundle.BundleError(payload.get('ERROR') or "unexpected answer while downloading iperf3v")
                data = base64.b64decode(payload['DATA'])
                f.write(data)
                offset += len(data)
                if payload.get('EOF') or offset >= offer['SIZE'] or not data:
                    break
        return st_iperf3_bundle.install(path, release_dir, offer['SHA256'], offer['VERSION'])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def client_iperf3v_for_release(_config, ssl_conn, offer, target):
    """Bundle rangé dans la release qui vient d'être installée (target), avant la bascule : copié depuis la release
    en service si c'est le même, sinon téléchargé. Renvoie None, ou une note pour le compte rendu si le bundle n'a pas
    pu être posé (la release bascule quand même, avec le binaire de l'installation)."""
    offer = offer or _config.get('CLIENT', {}).get('_IPERF3V_OFFER')
    if not offer or not _iperf3_managed(_config):
        return None
    valid = _valid_iperf3v_offer(_config, offer)
    if valid is None:
        client_log.warning("iperf3v BUNDLE NOT INSTALLED WITH THE RELEASE: INVALID OR UNSIGNED OFFER")
        return "iperf3v not delivered: invalid or unsigned bundle offer"
    try:
        running_dir = client_release_dir()
        if running_dir and st_iperf3_bundle.copy_from(running_dir, target, valid['SHA256']):
            return None
        client_iperf3v_fetch(_config, ssl_conn, valid, target)
        client_log.info(f"iperf3v {valid['VERSION']} INSTALLED WITH THE RELEASE")
        return None
    except (ProtocolViolation, socket.timeout):
        raise
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la mise à jour du code
        client_log.warning(f"iperf3v BUNDLE NOT INSTALLED WITH THE RELEASE: {type(exc).__name__}: {exc}")
        return f"iperf3v not delivered: {exc}"[:200]


def client_iperf3v_catch_up(_config, ssl_conn):
    """À la connexion : la release en service n'a pas le bundle annoncé par le serveur (première montée depuis une
    version qui ne le posait pas, échec précédent, nouvel iperf3v) → il est téléchargé dans son dossier, puis le
    superviseur relance SYNTRAF, qui prend ce binaire. True si une relance est demandée."""
    release_dir = client_release_dir()
    if release_dir is None or not _iperf3_managed(_config):
        return False
    offer = _config.get('CLIENT', {}).get('_IPERF3V_OFFER')
    valid = _valid_iperf3v_offer(_config, offer) if offer else None
    if valid is None:
        return False
    cur = st_iperf3_bundle.current(release_dir)
    if (cur and cur['sha256'] == valid['SHA256']) or st_iperf3_bundle.is_failed(release_dir, valid['SHA256']):
        return False  # déjà en place, ou déjà en échec ici : pas de retéléchargement à chaque connexion
    try:
        client_iperf3v_fetch(_config, ssl_conn, valid, release_dir)
    except (ProtocolViolation, socket.timeout):
        client_log.error("iperf3v DOWNLOAD INTERRUPTED: THE STREAM IS NO LONGER ALIGNED, CLOSING THE SESSION")
        raise
    except Exception as exc:  # noqa: BLE001 - la sonde garde son iperf3
        st_iperf3_bundle.mark_failed(release_dir, valid['SHA256'], f"{type(exc).__name__}: {exc}")
        client_log.warning(f"iperf3v {valid['VERSION']} NOT INSTALLED (not retried for this bundle): "
                           f"{type(exc).__name__}: {exc}")
        return False
    client_log.info(f"iperf3v {valid['VERSION']} INSTALLED, ASKING THE SUPERVISOR TO RESTART SYNTRAF")
    st_updater.request_restart(str(DefaultValues.SYNTRAF_INSTALL_DIR))
    return True


def client_token(_config):
    """Jeton à présenter : le jeton propre remis par le serveur (fichier), sinon le jeton partagé de la config.
    Après un refus du jeton propre, une tentative se fait avec le jeton partagé : si la clé du client est épinglée,
    le serveur l'accepte et lui remet son nouveau jeton (rotation faite pendant son absence)."""
    client = _config['CLIENT']
    path = client.get('_TOKEN_FILE')
    if path and not client.get('_USE_SHARED_TOKEN') and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            own = f.read().strip()
        if own:
            return own
    return client['TOKEN']


def client_command_tcp_test(_config, received_data, dict_data_to_send_to_server):
    """Test TCP planifié par le serveur : vérifié, puis lancé dans un fil à part à l'heure dite."""
    from lib import st_tcp_tests, st_outage
    command = received_data.get('PAYLOAD') or {}
    problem = st_tcp_tests.command_problem(command)
    if problem:
        client_log.warning(f"TCP TEST REFUSED: {guard.clean(problem)}")
        return
    st_tcp_tests.run_command(_config, command, dict_data_to_send_to_server, lambda q, p: st_outage.enqueue(
        q, p, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE))


def client_command_host_selftest(_config, received_data, dict_data_to_send_to_server):
    """Auto-test du poste demandé depuis le diagnostic : iperf3 en boucle locale (lib/st_host_selftest.py)."""
    from lib import st_host_selftest, st_outage
    command = received_data.get('PAYLOAD') or {}
    problem = st_host_selftest.command_problem(command)
    if problem:
        client_log.warning(f"HOST SELF-TEST REFUSED: {guard.clean(problem)}")
        return
    st_host_selftest.run_command(_config, command, dict_data_to_send_to_server, lambda q, p: st_outage.enqueue(
        q, p, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE))


def client_command_host_selftest_stop(_config, received_data, dict_data_to_send_to_server):
    """Arrêt de l'auto-test du poste demandé depuis le diagnostic : son client iperf3 est interrompu, le résultat
    (partiel) part STOPPED ; un tir inconnu de ce processus ou déjà fini (résultat peut-être perdu) est répondu tout
    de suite, STOPPED sans mesure."""
    from lib import st_host_selftest, st_outage
    payload = received_data.get('PAYLOAD')
    run_id = payload.get("RUN_ID") if isinstance(payload, dict) else None
    if not st_host_selftest.RUN_ID_RE.fullmatch(str(run_id or "")):
        client_log.warning("HOST SELF-TEST STOP REFUSED: bad run id")
        return
    state = st_host_selftest.stop_run(run_id)
    client_log.info(f"HOST SELF-TEST {run_id} STOP: {state.upper()}")
    if state in ("unknown", "finished"):
        st_outage.enqueue(dict_data_to_send_to_server, st_host_selftest.stopped_point(_config, run_id),
                          DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE)


def client_command_path_trace(_config, received_data, dict_data_to_send_to_server):
    """Trace du chemin vers une autre sonde, demandée par le serveur : vérifiée, puis lancée dans un fil à part."""
    from lib import st_paths, st_outage
    command = received_data.get('PAYLOAD') or {}
    problem = st_paths.command_problem(command)
    if problem:
        client_log.warning(f"PATH TRACE REFUSED: {guard.clean(problem)}")
        return
    st_paths.run_command(_config['CLIENT'].get('CLIENT_UID', ''), command, dict_data_to_send_to_server,
                         lambda q, p: st_outage.enqueue(q, p, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE))


def client_command_targets(_config, received_data, dict_data_to_send_to_server):
    """Liste des cibles externes de la sonde, envoyée par le serveur (lib/st_targets.py) : planifiée aussitôt."""
    from lib import st_target_scheduler, st_outage
    items = st_target_scheduler.clean_items((received_data.get('PAYLOAD') or {}).get('TARGETS'))
    _config['TARGETS'] = items
    st_target_scheduler.MANAGER.sync(_config, dict_data_to_send_to_server, lambda q, p: st_outage.enqueue(
        q, p, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE))
    client_log.info(f"TARGETS RECEIVED: {len(items)}")


def client_command_target_run(_config, received_data):
    """« Run now » d'une cible externe, demandé depuis l'interface."""
    from lib import st_target_scheduler
    uid = str((received_data.get('PAYLOAD') or {}).get('UID', ''))
    if not st_target_scheduler.MANAGER.run_now(uid):
        client_log.warning(f"TARGET RUN REFUSED: {guard.clean(uid)} UNKNOWN")


def client_target_greeting(_config):
    """Types de cibles que la sonde sait exécuter (MNAT et iperf3 seulement s'ils sont présents), pour l'AUTH."""
    from lib import st_target_runners, st_target_mnat, st_target_iperf3
    g = _config.get('GLOBAL') or {}
    try:
        st_target_mnat.register(g.get('MNAT_PATH'))
        st_target_iperf3.register(g.get('IPERF3_BINARY_PATH'))
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la connexion
        client_log.warning(f"TARGET TYPES NOT ALL DETECTED: {type(exc).__name__}:{exc}")
    return {"TARGET_TYPES": sorted(st_target_runners.RUNNERS)}


def client_command_reach(_config, received_data, dict_data_to_send_to_server, role):
    """Test d'accessibilité entrante demandé par le serveur (lib/st_reach.py) : ouvrir ses ports un instant (listen)
    ou essayer de joindre ceux d'une autre sonde (check). Vérifié, puis lancé dans un fil à part."""
    from lib import st_reach, st_outage
    command = received_data.get('PAYLOAD') or {}
    problem = st_reach.listen_problem(command) if role == "listen" else st_reach.check_problem(command)
    if problem:
        client_log.warning(f"REACHABILITY TEST REFUSED: {guard.clean(problem)}")
        return
    st_reach.run_command(_config['CLIENT'].get('CLIENT_UID', ''), role, command, dict_data_to_send_to_server,
                         lambda q, p: st_outage.enqueue(q, p, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE))


def client_command_set_token(_config, received_data):
    """Le serveur remet au client son jeton propre : il est gardé dans un fichier lisible par le seul propriétaire."""
    path = _config['CLIENT'].get('_TOKEN_FILE')
    token = (received_data.get('PAYLOAD') or {}).get('TOKEN')
    if not path or not token:
        return
    write_private_atomic(path, token)  # atomique et forcé sur disque ; aucun temporaire laissé en cas d'échec
    _config['CLIENT']['_USE_SHARED_TOKEN'] = False
    client_log.info("OWN TOKEN RECEIVED FROM THE SERVER AND SAVED")


def client_forget_stale_token(_config):
    """Jeton propre refusé puis jeton partagé accepté : le serveur (épinglé) ne connaît plus ce jeton (configuration
    restaurée, jeton retiré). Le fichier est supprimé, sinon chaque nouveau processus de la sonde (redémarrage, bascule
    de release) serait refusé une fois. Si le serveur lui connaît un jeton, il le remet aussitôt (SET_TOKEN)."""
    path = _config['CLIENT'].get('_TOKEN_FILE')
    try:
        if path:
            os.remove(path)
            client_log.info("OWN TOKEN NO LONGER KNOWN BY THE SERVER: FORGOTTEN, THE SHARED TOKEN IS USED")
    except FileNotFoundError:
        pass
    except OSError as exc:
        client_log.warning(f"STALE OWN TOKEN NOT REMOVED: {type(exc).__name__}: {exc}")


SAFE_UID_RE = re.compile(r"[A-Za-z0-9_-]{4,50}\Z")  # \Z : « $ » acceptait un saut de ligne final


def client_command_set_uid(_config, received_data):
    """Le serveur a renommé ce client : le nouveau nom est gardé dans un fichier (il l'emporte sur CLIENT_UID de la
    configuration au prochain démarrage) et utilisé dès la reconnexion."""
    path = _config['CLIENT'].get('_UID_FILE')
    uid = str((received_data.get('PAYLOAD') or {}).get('UID') or "")
    if not path or not SAFE_UID_RE.match(uid):
        client_log.error(f"INVALID NAME RECEIVED FROM THE SERVER: '{uid}'")
        return False
    write_private_atomic(path, uid)
    client_log.warning(f"RENAMED BY THE SERVER: '{_config['CLIENT']['CLIENT_UID']}' IS NOW '{uid}'")
    _config['CLIENT']['CLIENT_UID'] = uid
    return True


def client_apply_uid_file(_config):
    """Nom remis par le serveur (renommage) : il remplace CLIENT_UID de la configuration."""
    path = _config['CLIENT'].get('_UID_FILE')
    if not path or not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        uid = f.read().strip()
    if SAFE_UID_RE.match(uid) and uid != _config['CLIENT'].get('CLIENT_UID'):
        client_log.warning(f"CLIENT_UID '{uid}' GIVEN BY THE SERVER ({path}) REPLACES "
                           f"'{_config['CLIENT'].get('CLIENT_UID')}' OF THE CONFIGURATION")
        _config['CLIENT']['CLIENT_UID'] = uid


def client_check_server_identity(_config, ssl_conn):
    """Le serveur doit présenter la clé attendue (CLIENT.SERVER_CERT_SHA256, sinon celle épinglée à la première
    connexion) : sinon la connexion est abandonnée avant d'envoyer le moindre jeton (homme du milieu)."""
    der = ssl_conn.getpeercert(binary_form=True)
    pin_file = _config['CLIENT'].get('_SERVER_PIN_FILE') or os.path.join(
        os.path.dirname(os.path.abspath(_config['CLIENT'].get('_TOKEN_FILE') or "x")), "syntraf_server_pin")
    pin = st_identity.ServerPin(pin_file, _config['CLIENT'].get('SERVER_CERT_SHA256', ""))
    try:
        state = pin.check(der)
    except st_identity.IdentityError as exc:
        client_log.error(f"{exc}: NOT THE SYNTRAF SERVER (OR ITS KEY CHANGED: SET CLIENT.SERVER_CERT_SHA256, "
                         f"OR DELETE {pin_file} IF THE CHANGE IS EXPECTED). CONNECTION ABANDONED")
        ssl_conn.close()
        sys.exit()
    fp = st_identity.spki_sha256(der)
    if state == "PINNED":
        client_log.warning(f"SERVER KEY PINNED ON FIRST CONNECTION: {fp} (COMPARE IT WITH THE SERVER PAGE; "
                           f"SET CLIENT.SERVER_CERT_SHA256 TO FIX IT FROM THE START)")
    _config['CLIENT']['_SERVER_FP'] = fp
    _config['CLIENT']['_SERVER_PUBLIC_PEM'] = st_identity.public_key_pem_of_cert(der)


def client_key_proof(_config):
    """Preuve de possession de la clé du client (signature), ou None si sa clé privée est introuvable."""
    path = _config['CLIENT'].get('CLIENT_X509_PRIVATE_KEY')
    fp = _config['CLIENT'].get('_SERVER_FP')
    if not path or not fp or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return st_identity.auth_proof(f.read(), _config['CLIENT']['CLIENT_UID'], fp)


# Capacités annoncées au serveur : LIVE_CONFIG, configuration reçue en direct (NEWCONFIG) sans reconnexion ;
# FLOW_SWITCHES, connecteur sans iperf3 (IPERF3 = false) ou sans echo (ECHO = false) — lib/st_disabled_flows.py
CLIENT_CAPABILITIES = ("LIVE_CONFIG", "FLOW_SWITCHES", "TARGETS",  # TARGETS : cibles externes (st_targets)
                       "HOST_SELFTEST",  # auto-test du poste (st_host_selftest)
                       "HOST_SELFTEST_V2")  # auto-test : durée choisie (1 h), arrêt, détail par seconde


def client_no_inbound_greeting(_config):
    """Annonce « aucune connexion entrante » (CLIENT.NO_INBOUND) ; rien sinon (charge inchangée pour un ancien serveur)."""
    return {'NO_INBOUND': True} if st_nat.config_no_inbound(_config.get('CLIENT')) else {}


def client_send_auth(_config, client_utime, ssl_conn):
    try:
        # Sending TOKEN and UID for authentication, timestamp and version
        client_log.debug(f"SENDING GREETING PAYLOAD TO SERVER")
        token = client_token(_config)
        used_own_token = token != _config['CLIENT']['TOKEN']
        payload_greetings = {'TOKEN': token, 'CLIENT_UID': _config['CLIENT']['CLIENT_UID'],
                             'TIMESTAMP': client_utime, 'SYNTRAF_CLIENT_VERSION': DefaultValues.SYNTRAF_VERSION,
                             'PUBLIC_KEY': _config['CLIENT']['PUBLIC_KEY'],
                             'SYNTRAF_RELEASE': running_release(), 'UPDATE_FAILED': last_failed_release(),
                             'LOCAL_ADDRESSES': st_nat.local_ipv4_addresses(), 'PROOF': client_key_proof(_config),
                             # avec leur sous-réseau : le serveur choisit l'adresse de chaque paire (lib/st_addresses.py)
                             'LOCAL_INTERFACES': st_addresses.local_interfaces(),
                             'CAPABILITIES': list(CLIENT_CAPABILITIES)}
        payload_greetings.update(client_iperf3_identity(_config))  # plateforme et iperf3 : bundle iperf3v à proposer
        payload_greetings.update(client_target_greeting(_config))  # cibles externes exécutables ici
        payload_greetings.update(client_no_inbound_greeting(_config))  # sortant seulement (installée sans admin)

        sock_send(ssl_conn, payload_greetings, "AUTH")
        received_data = client_rcv(ssl_conn)

        if not received_data is None:
            if received_data['COMMAND'] == "AUTH_FAILED":
                reason = received_data['PAYLOAD']
                if reason == "PENDING APPROVAL":
                    client_log.warning("WAITING FOR AN ADMINISTRATOR TO APPROVE THIS CLIENT ON THE SERVER")
                    st_probe_status.STATUS.set_state(
                        "refused", problem="waiting for an administrator to approve this probe on the server")
                else:
                    client_log.info(f"AUTHENTICATION FAILED, REASON GIVEN BY SERVER : {reason}")
                    st_probe_status.STATUS.set_state("refused", problem=f"refused by the server: {reason}")
                # Jeton propre refusé : la prochaine tentative se fera avec le jeton partagé de la config
                _config['CLIENT']['_USE_SHARED_TOKEN'] = used_own_token and reason == "INVALID TOKEN"
                return False
            else:
                client_log.info(f"AUTHENTICATION SUCCESSFULL")
                if not used_own_token and _config['CLIENT'].get('_USE_SHARED_TOKEN'):
                    client_forget_stale_token(_config)
                client_note_acceptance(_config, received_data)
                return True

    except Exception as exc:
        raise exc


def client_receive_configuration(_config, ssl_conn, threads_n_processes, config_file_path, cli_parameters):
    # If successful, receiving configuration!
    client_log.debug(f"WAITING FOR CONFIGURATION")
    client_apply_configuration(_config, client_rcv(ssl_conn), threads_n_processes, config_file_path, cli_parameters)


def client_apply_configuration(_config, received_data, threads_n_processes, config_file_path, cli_parameters):
    """Configuration envoyée par le serveur, à la connexion ou en direct (commande NEWCONFIG) : seuls les flux qui
    changent sont arrêtés ; les nouveaux démarrent au prochain passage de la surveillance."""
    try:
        # Todo, no received data
        if not received_data is None:
            # If no config for this client
            if received_data['PAYLOAD'] is None:
                client_log.warning(f"THE SERVER DOES NOT HAVE CONFIG FOR THIS NODE FOR NOW")
            else:
                client_log.info(f"NEW CONFIG RECEIVED FROM SERVER")

                # Keep our current key for an identical edge: a connector key contains a hash of the destination IP,
                # which a DIFFCONFIG updates without renaming the key.
                for edge_type in ('LISTENERS', 'CONNECTORS'):
                    received_data['PAYLOAD'][edge_type] = reuse_keys(_config.get(edge_type),
                                                                     received_data['PAYLOAD'][edge_type])

                # PROJ-A
                # If there is no changes, don't restart!
                read_success, disk_config = read_conf(config_file_path)
                if read_success:
                    update_config(received_data, disk_config)
                    valid_dir_rsa_keypair(disk_config)
                    #valid_dir_logs(disk_config)
                    disk_config['GLOBAL']['LOGDIR'] = cli_parameters.log_dir

                    #client_log.debug(_config)
                    #client_log.debug(disk_config)

                    if disk_config == _config:
                        client_log.debug("SAME SAME SAME SAME")
                    else:
                        client_log.debug("DIFF DIFF DIFF DIFF")

                # Stop only the listeners and connectors that changed (all of them if the iperf3 credentials changed
                # with IPERF3_AUTH): a reconnection to the server must not interrupt the measurements.
                new_config = {'LISTENERS': received_data['PAYLOAD']['LISTENERS'],
                              'CONNECTORS': received_data['PAYLOAD']['CONNECTORS'],
                              'CLIENT': {'IPERF3_USERNAME': received_data['PAYLOAD']['CLIENT']['IPERF3_USERNAME'],
                                         'IPERF3_PASSWORD': received_data['PAYLOAD']['CLIENT']['IPERF3_PASSWORD'],
                                         'IPERF3_HASH': received_data['PAYLOAD']['CLIENT']['IPERF3_PASSWORD_HASH']},
                              'GLOBAL': {'IPERF3_AUTH': _config['GLOBAL'].get('IPERF3_AUTH')}}
                listeners_to_stop, connectors_to_stop = edges_to_restart(_config, new_config)
                client_log.info(f"NEW CONFIG: RESTARTING {len(listeners_to_stop)} LISTENER(S) AND {len(connectors_to_stop)} CONNECTOR(S)")
                from lib.st_process_and_thread import (terminate_listener_and_childs, terminate_connector_and_childs,
                                                       EDGES_LOCK)

                def stop_changed_edges():
                    for thr in list(threads_n_processes):
                        if thr.syntraf_instance_type == "LISTENER" and thr.name in listeners_to_stop:
                            thr.close()  # kill first: reading the stderr of a live iperf3 would block
                            terminate_listener_and_childs(threads_n_processes, thr.name, thr, _config)
                        elif thr.syntraf_instance_type == "CONNECTOR" and thr.name in connectors_to_stop:
                            thr.close()
                            terminate_connector_and_childs(threads_n_processes, thr.name, thr, _config)

                # The new configuration is applied BEFORE the flows that change are stopped: the watchdog runs in
                # another thread, and between the stop and the update it would restart the flow from the OLD
                # configuration (an orphan iperf3 for a removed flow, or one with the old parameters).
                # Le verrou EDGES_LOCK tient jusqu'à la fin des arrêts : save_credentials écrit sur disque entre les deux,
                # et la surveillance lancerait sinon le nouveau flux pendant que l'ancien tourne encore.
                with EDGES_LOCK:
                    client_log.debug(f"UPDATING LOCAL CONFIG WITH CONFIG SENT BY SERVER")
                    update_config(received_data, _config)
                    try:
                        # Saving RSA keypair for iperf3 authentication (before the restart: the new iperf3 reads it)
                        client_log.debug(f"SAVING IPERF3 RSA KEYPAIR")
                        save_credentials(received_data, _config)
                    finally:
                        stop_changed_edges()

                client_log.info(
                    f"CONFIG WILL LOAD IN LESS THAN {_config['GLOBAL']['WATCHDOG_CHECK_RATE']} seconds (see : WATCHDOG_CHECK_RATE)")
        else:
            client_log.info(f"RECEIVED DATA IS NONE")
    except Exception as exc:
        raise exc


def client_send_system_infos(ssl_conn):
    try:
        client_log.debug(f"SENDING SYSTEM INFOS TO SERVER")
        system_infos = get_system_infos()
        sock_send(ssl_conn, system_infos, "SYSTEM_INFOS")
    except Exception as exc:
        raise exc


# Recul quand le serveur répond NOK (sa base d'écriture est en panne) : le même lot repartait chaque seconde, avec une
# erreur journalisée à chaque fois. 1 s, 2 s, 4 s… 60 s ; remis à zéro par un OK ou une nouvelle connexion.
# L'état est gardé dans la configuration de la sonde (comme _TOKEN_FILE), pas dans une variable de module.
METRICS_RETRY_MAX_S = 60


def _metrics_retry(_config):
    return _config['CLIENT'].setdefault('_METRICS_RETRY', {"delay": 0.0, "until": 0.0})


def _mono():
    return time.monotonic()


def client_send_metrics(_config, ssl_conn, dict_data_to_send_to_server):
    try:
        retry = _metrics_retry(_config)
        if _mono() < retry["until"]:
            return True  # le serveur vient de refuser ce lot : on lui laisse le temps (les mesures restent en file)
        # If we have some metric to save, send them to the server
        # We send a dictionnary to the server in which the key is a hash of the payload, and the payload are the metrics
        # Ounce we receive a ack, the payload will contain a list of all the hashes that were correctly written to disk.
        # Then we delete those key/value pair in our local dictionnary and print a count of how much of the data sent was written.

        client_log.debug(f"AMOUNT OF METRICS TO SEND TO SERVER: {len(dict_data_to_send_to_server)}")
        if len(dict_data_to_send_to_server) >= 1:
            # we need to extract hash and values as two different list.
            # the server will write as bulk, so once he confirmed everything is written, we can use the list of hash to remove thoses elements from "dict_data_to_send_to_server"
            # We extract the dictionary at the same time so that there is no insertion of metrics in between
            # Par lots de CLIENT_METRICS_PER_MESSAGE, les plus anciennes d'abord : le reste part aux passages suivants
            dict_data_to_send_to_server_as_array = list(itertools.islice(
                dict_data_to_send_to_server.items(), DefaultValues.CLIENT_METRICS_PER_MESSAGE))
            keys_of_metrics_to_send_to_server = [x[0] for x in dict_data_to_send_to_server_as_array]
            values_of_metrics_to_send_to_server = [x[1] for x in dict_data_to_send_to_server_as_array]

            sock_send(ssl_conn, values_of_metrics_to_send_to_server, "SAVE_METRIC")
            client_log.debug(
                f"METRICS DICTIONARY SENT WITH {len(values_of_metrics_to_send_to_server)} METRIC(S), WAITING FOR CONFIRMATION")
            received_data = client_rcv(ssl_conn)
            if received_data:
                client_log.debug(
                    f"JUST RECEIVED THE FOLLOWING ANSWER FROM THE SERVER : {received_data['COMMAND']}:{received_data['PAYLOAD']}")
                if received_data['PAYLOAD'] == "OK":
                    retry.update(delay=0.0, until=0.0)
                    st_probe_status.STATUS.delivered()
                    client_log.debug((
                        f"SERVER CONFIRMED THAT {len(values_of_metrics_to_send_to_server)} METRIC(S) HAS BEEN WRITEN TO DATABASE"))
                    # removing metrics from local queue as the server has acknowledged having written them to disk
                    for id in keys_of_metrics_to_send_to_server:
                        # if the dict has attain max length define (DEFAULT_WRITE_QUEUE_BUFFER_DEPTH), it is possible the id is no longer there.
                        # pop avec défaut : un autre fil peut la retirer entre un test « in » et le pop (KeyError)
                        dict_data_to_send_to_server.pop(id, None)

                elif received_data['PAYLOAD'] == "NOK":
                    retry["delay"] = min(max(retry["delay"] * 2, 1.0), METRICS_RETRY_MAX_S)
                    retry["until"] = _mono() + retry["delay"]
                    client_log.error(f"SERVER WAS UNABLE TO WRITE METRICS TO DATABASE: NEXT TRY IN "
                                     f"{retry['delay']:.0f} S")
            else:
                # connexion fermée par le serveur (redémarrage...) : les mesures restent en file, renvoyées ensuite
                client_log.warning(
                    f"CONNECTION TO {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']} LOST: "
                    f"{len(dict_data_to_send_to_server)} MEASUREMENT(S) KEPT FOR THE NEXT CONNECTION")
                return False
        return True
    except Exception as exc:
        raise exc


def client_send_heartbeat(ssl_conn):
    try:
        sock_send(ssl_conn, "", "HEARTBEAT")
    except Exception as exc:
        raise exc


def client_send_system_stats(ssl_conn, obj_stats, dict_data_to_send_to_server=None):
    # We send the system stats to the server
    # Custom classes are not serializable, so dumping obj_stats properties into a dict
    # metrics_buffer : nombre de mesures en attente d'envoi au serveur (arriéré affiché par la webui du serveur)
    try:
        if obj_stats.hasdata:
            payload = obj_stats.as_dict()
            if dict_data_to_send_to_server is not None:
                payload["metrics_buffer"] = len(dict_data_to_send_to_server)
            sock_send(ssl_conn, payload, "SAVE_STATS_METRIC")
            obj_stats.hasdata = False
            #client_log.debug(f"SYSTEM STATS SENT TO SERVER")
        #else:
            #client_log.debug(f"NO SYSTEM STATS TO SEND TO SERVER")
    except Exception as exc:
        raise exc


def client_send_logs(ssl_conn):
    """Envoie au serveur les lignes de journal en attente (voir st_log_forward), par lots."""
    handler = st_log_forward.HANDLER
    if handler is None:
        return
    lines, dropped = handler.drain()
    if lines or dropped:
        try:
            sock_send(ssl_conn, {"LINES": lines, "DROPPED": dropped}, "SAVE_LOGS")
        except BaseException:
            handler.requeue(lines, dropped)  # envoi échoué (serveur parti) : renvoyées à la prochaine connexion
            raise


def client_awaiting_command(ssl_conn):
    try:
        # We give the chance to the server to send us an action
        #client_log.debug(f"BEFORE ASKING FOR COMMAND TO THE SERVER")
        # Horodaté : le serveur en tire l'écart de notre horloge (lib/st_clock.py)
        from lib import st_clock
        t1, m1 = time.time(), time.monotonic()
        sock_send(ssl_conn, st_clock.CLIENT.request(t1), "AWAITING_COMMAND")
        #client_log.debug(f"AFTER ASKING FOR COMMAND TO THE SERVER")

        # Receiving the answer
        #client_log.debug(f"BEFORE RECEIVING COMMAND OR NOP FROM THE SERVER")
        received_data = client_rcv(ssl_conn)
        m4 = time.monotonic()
        st_clock.CLIENT.replied(t1, time.time())
        clock = received_data.get('CLOCK') if isinstance(received_data, dict) else None
        if isinstance(clock, dict):  # serveur récent : instants de sa référence (horloge SYNTRAF, lib/st_clock.py)
            st_clock.SYNC.add(m1, clock.get('T2'), clock.get('T3'), m4, clock.get('EPOCH'))
        #client_log.debug(f"AFTER RECEIVING COMMAND OR NOP FROM THE SERVER")
    except Exception as exc:
        raise exc

    return received_data


def client_command_reconnect(ssl_conn):
    """
    This function is called when a client receive the COMMAND "RECONNECT_CLIENT".
    It close the current socket, then exit the client thread.
    At the next watchdog loop, the client thread will be respawned and the client will reconnect.
    :param ssl_conn: The current ssl socket
    """
    try:
        client_log.info("RECEIVED A REQUEST FROM THE SERVER TO DISCONNECT")
        ssl_conn.shutdown(socket.SHUT_RDWR)
        ssl_conn.close()
        client_log.info("DISCONNECTED")
        sys.exit()
    except Exception as exc:
        raise exc


def client_command_restart(ssl_conn):
    """
    This function is called when a client receive the COMMAND "RESTART_CLIENT".
    It remove the pid lock file, close the current socket and restart the syntraf master process
    It restart differently if it's inside a bundle or not.
    :param ssl_conn: The current ssl socket
    """
    try:
        client_log.info("RECEIVED A REQUEST FROM THE SERVER TO RESTART")

        # shutting down socket
        ssl_conn.shutdown(socket.SHUT_RDWR)
        ssl_conn.close()

        # remove pid file
        pid_file_path = DefaultValues.SYNTRAF_PID_FILE
        pid_file = pathlib.Path(pid_file_path)
        pid_file.unlink(missing_ok=True)

        # Sous le superviseur : il relance SYNTRAF (EXIT_RESTART). Pas d'execv : sous Windows, il lancerait un
        # nouveau processus enfant de celui-ci, tué avec lui par le job object (lib/st_children.py).
        from lib import st_updater
        if os.environ.get(st_updater.ENV_CHILD):
            from lib import st_children
            if not st_children.supervisor_alive():
                # personne pour relancer : la sonde reste en marche, et se reconnecte (connexion fermée ci-dessus)
                client_log.error("RESTART REQUESTED, BUT THE SUPERVISOR IS GONE: RECONNECTING INSTEAD")
                return
            os._exit(st_updater.EXIT_RESTART)

        # if we are inside a pyinstaller bundle
        if getattr(sys, 'frozen', False):
            os.execv(sys.executable, sys.argv)
        # Windows only for now
        else:
            os.execl(sys.executable, 'python', *sys.argv)
    except Exception as exc:
        raise exc


def client_send_thread_status(ssl_conn, threads_n_processes):
    # We send the threads status to the server
    # Custom classes are not serializable, so dumping st_obj_process_n_thread properties into a dict
    try:
        thread_status = {}
        for thr in threads_n_processes:
            if not thr.syntraf_instance_type == "READ_LOG":
                thread_status[thr.name + thr.syntraf_instance_type] = thr.asjson()

        sock_send(ssl_conn, thread_status, "SAVE_THREAD_STATUS")
        #client_log.debug(f"THREAD STATUS SENT TO SERVER")
    except Exception as exc:
        raise exc


def client_command_diffconfig(_config, received_data, threads_n_processes):
    try:
        client_log.info("RECEIVED A REQUEST TO UPDATE LOCAL CONFIG WITH A DIFFCONFIG")

        # A dynamic client just connected, we need to add his IP address to the local config
        if received_data['PAYLOAD']['ELEMENT'] == "CLIENT_IP":
            # In case there was no CONNECTORS associated with that client, there is no IP to update.
            if 'CONNECTORS' in _config:
                for connector_key, connector in _config['CONNECTORS'].items():
                    # If a CONNECTOR config match the client_uid, change the destination_address for the one we just received.
                    # If we receive a valid IP we do not need to restart the connector, the next loop will launch the process for the first time
                    # But if we are setting it to the default IP for dynamic client "0.0.0.0", process_and_thread will not start a CONNECTOR when there is that IP assigned. We will take care to terminate the actual CONNECTOR.
                    if re.match(
                            r"^.{40}_MEMBER_OF_GROUP_.+_CONNECTING_TO_" + received_data['PAYLOAD']['CLIENT_UID'] + "$",
                            connector_key):
                        _config['CONNECTORS'][connector_key]['DESTINATION_ADDRESS'] = received_data['PAYLOAD']['IP_ADDRESS']
                        client_log.info(
                            f"CONNECTOR: '{connector_key}' DESTINATION IP ADDRESS UPDATED WITH '{received_data['PAYLOAD']['IP_ADDRESS']}'")

                        # If we are reverting to unknown dynamic IP client, we should terminate the associated CONNECTOR
                        if received_data['PAYLOAD']['IP_ADDRESS'] == "0.0.0.0":
                            for thr in threads_n_processes:
                                if thr.syntraf_instance_type == "CONNECTOR" and connector_key in thr.name:
                                    client_log.info(f"CONNECTOR: '{connector_key}' TERMINATED BECAUSE IP ADDRESS IS NOW UNKNOWN (CLIENT IS NOT CONNECTED TO SERVER ANYMORE)'")
                                    thr.close()
                                    from lib.st_process_and_thread import terminate_connector_and_childs
                                    terminate_connector_and_childs(threads_n_processes, connector_key, thr, _config)
    except Exception as exc:
        raise exc


def _flow_edges(generated):
    generated = generated or {}
    return {k: generated.get(k) or {} for k in ("LISTENERS", "CONNECTORS")}


def server_push_address_change(_config, generated, dict_of_clients, commands, uid, why="NEW ADDRESSES"):
    """Une sonde a annoncé d'autres adresses : flux régénérés ; seuls les pairs dont un flux change d'adresse
    reçoivent leur configuration (en direct, ou par reconnexion pour une sonde ancienne). Renvoie leurs UID."""
    import copy as _copy
    before = {u: _copy.deepcopy(_flow_edges(v)) for u, v in generated.items()}
    generate_client_config_mesh(_config, generated)
    pushed = []
    for peer, cfg in generated.items():
        if peer == uid or _flow_edges(cfg) == before.get(peer, _flow_edges(None)):
            continue
        client = dict_of_clients.get(peer)
        if client is None or getattr(client, "status", None) != "CONNECTED":
            continue
        if "LIVE_CONFIG" in (getattr(client, "capabilities", None) or ()):
            replace_action(commands, peer, {"ACTION": "NEWCONFIG"})  # la dernière suffit
        else:
            enqueue(commands, peer, {"ACTION": "RECONNECT_CLIENT"})
        pushed.append(peer)
    if pushed:
        server_log.info(f"CONTEXT: {uid} - {why}: CONFIGURATION SENT TO {sorted(pushed)}")
    return sorted(pushed)


def note_capabilities(_config, generated, dict_of_clients, commands, uid, capabilities):
    """Une sonde vient d'annoncer ses capacités : si elle gagne ou perd FLOW_SWITCHES (lib/st_disabled_flows.py), les
    flux sont régénérés et les pairs dont la configuration change la reçoivent ; elle-même la reçoit à sa connexion.
    Renvoie les UID des pairs servis."""
    from lib import st_disabled_flows
    able = st_disabled_flows.CAPABILITY in (capabilities or ())
    if able == (uid in st_disabled_flows.CAPABLE):
        return []
    (st_disabled_flows.CAPABLE.add if able else st_disabled_flows.CAPABLE.discard)(uid)
    if not st_disabled_flows.capability_matters(_config, uid):
        return []  # aucune règle qu'elle seule sait appliquer : la génération ne change pas, rien à régénérer ni pousser
    return server_push_address_change(_config, generated, dict_of_clients, commands, uid, why="FLOW SWITCHES")


def note_no_inbound(_config, generated, dict_of_clients, commands, uid, announced):
    """Une sonde vient d'annoncer (ou non) qu'elle ne reçoit aucune connexion (lib/st_nat.py) : si cela change, flux
    régénérés et pairs servis, comme pour FLOW_SWITCHES ; elle-même reçoit sa configuration à sa connexion.
    `announced` qui n'est pas exactement True vaut False. Renvoie les UID des pairs servis."""
    announced = announced is True
    if announced == (uid in st_nat.NO_INBOUND):
        return []
    (st_nat.NO_INBOUND.add if announced else st_nat.NO_INBOUND.discard)(uid)
    return server_push_address_change(_config, generated, dict_of_clients, commands, uid, why="OUTBOUND ONLY")


# Server side: clients declared without IP (set when the server starts), and the delayed forgetting of their IP
DYNAMIC_UIDS = set()
DYNAMIC_IP_FORGET = ForgetScheduler()


#################################################################################
###  MESH CLIENT SOCKET
#################################################################################
def client(_config, stop_thread, dict_data_to_send_to_server, threads_n_processes, obj_stats, config_file_path, cli_parameters):

    address = "0.0.0.0"
    ssl_conn = None
    # Jeton propre remis par le serveur : à côté du fichier de configuration
    _config['CLIENT'].setdefault('_TOKEN_FILE', os.path.join(os.path.dirname(os.path.abspath(config_file_path)),
                                                             "syntraf_client_token"))
    _config['CLIENT'].setdefault('_UID_FILE', os.path.join(os.path.dirname(os.path.abspath(config_file_path)),
                                                           "syntraf_client_uid"))
    _config['CLIENT'].setdefault('_SERVER_PIN_FILE', os.path.join(os.path.dirname(os.path.abspath(config_file_path)),
                                                                  "syntraf_server_pin"))
    client_apply_uid_file(_config)
    _metrics_retry(_config).update(delay=0.0, until=0.0)  # nouvelle connexion : le serveur a peut-être été réparé
    # État lu par l'icône de la zone de notification (lib/st_probe_status.py) : raison de la fin de session
    session_open, ended = False, None
    try:
        st_probe_status.STATUS.set_state("connecting")
        ssl_conn = client_sck_init(_config)
        session_open = True
        client_utime = client_connect_utime(_config)
        successful_auth = client_send_auth(_config, client_utime, ssl_conn)

        if not successful_auth:
            ssl_conn.close()
            return
        st_probe_status.STATUS.set_state("connected")

        client_receive_configuration(_config, ssl_conn, threads_n_processes, config_file_path, cli_parameters)
        client_confirm_release()
        client_iperf3v_catch_up(_config, ssl_conn)
        client_send_system_infos(ssl_conn)

        current_obj_process_n_thread = None
        while not current_obj_process_n_thread:
            if stop_thread[0]: break
            current_obj_process_n_thread = lib.st_process_and_thread.get_obj_process_n_thread(threads_n_processes, "CLIENT")
            time.sleep(1)

        while True:
            # Update last activity
            current_obj_process_n_thread.last_activity = datetime.now()

            if stop_thread[0]: break

            client_send_heartbeat(ssl_conn)

            client_retry_confirmation()

            client_send_thread_status(ssl_conn, threads_n_processes)

            if not client_send_metrics(_config, ssl_conn, dict_data_to_send_to_server): break

            client_send_system_stats(ssl_conn, obj_stats, dict_data_to_send_to_server)

            client_send_logs(ssl_conn)

            received_data = client_awaiting_command(ssl_conn)

            if not received_data is None:
                if received_data['COMMAND'] == "RECONNECT_CLIENT":
                    client_command_reconnect(ssl_conn)

                if received_data['COMMAND'] == "RESTART_CLIENT":
                    client_command_restart(ssl_conn)

                elif received_data['COMMAND'] == "SET_TOKEN":
                    client_command_set_token(_config, received_data)

                elif received_data['COMMAND'] == "SET_UID":
                    if client_command_set_uid(_config, received_data):
                        client_command_reconnect(ssl_conn)  # se représente sous son nouveau nom

                elif received_data['COMMAND'] == "UPDATE":
                    client_command_update(_config, ssl_conn, received_data)

                elif received_data['COMMAND'] == "TCP_TEST":
                    client_command_tcp_test(_config, received_data, dict_data_to_send_to_server)

                elif received_data['COMMAND'] == "PATH_TRACE":
                    client_command_path_trace(_config, received_data, dict_data_to_send_to_server)

                elif received_data['COMMAND'] == "HOST_SELFTEST":
                    client_command_host_selftest(_config, received_data, dict_data_to_send_to_server)

                elif received_data['COMMAND'] == "HOST_SELFTEST_STOP":
                    client_command_host_selftest_stop(_config, received_data, dict_data_to_send_to_server)

                elif received_data['COMMAND'] == "TARGETS":
                    client_command_targets(_config, received_data, dict_data_to_send_to_server)

                elif received_data['COMMAND'] == "TARGET_RUN":
                    client_command_target_run(_config, received_data)

                elif received_data['COMMAND'] in ("REACH_LISTEN", "REACH_CHECK"):
                    client_command_reach(_config, received_data, dict_data_to_send_to_server,
                                         "listen" if received_data['COMMAND'] == "REACH_LISTEN" else "check")

                # Flux changés (pause d'une sonde, groupe modifié…) : nouvelle configuration, sans reconnexion
                elif received_data['COMMAND'] == "NEWCONFIG":
                    client_apply_configuration(_config, received_data, threads_n_processes, config_file_path,
                                               cli_parameters)

                # We just received a specific part of the configuration that we should change locally.
                elif received_data['COMMAND'] == "DIFFCONFIG":
                    client_command_diffconfig(_config, received_data, threads_n_processes)

                #client_log.debug(f"SLEEPING FOR {DefaultValues.CONTROL_CHANNEL_HEARTBEAT} SECOND(S)")
                time.sleep(DefaultValues.CONTROL_CHANNEL_HEARTBEAT)
                # client_log.debug(f"SLEEP IS OVER")

            else:
                # Réponse vide : le serveur a fermé la connexion. Continuer rejouait la boucle, sans pause, sur un
                # socket fermé ; la session se termine et le watchdog reconnecte.
                client_log.warning(f"CONNECTION CLOSED BY THE SERVER {_config['CLIENT']['SERVER']}:"
                                   f"{_config['CLIENT']['SERVER_PORT']}: RECONNECTING")
                ended = "connection closed by the server"
                break

    except socket.timeout as exc:
        client_log.error(f"SOCKET TIMEOUT: {address}: CLOSING CONNECTION")
        ended = "no answer from the server (timeout)"
    except OSError as exc:
        ended = f"connection lost: {exc.strerror or exc}"
        if exc.errno == 32:  # BROKEN PIPE, THE OTHER END HAS GONE AWAY
            client_log.warning(f"BROKEN PIPE: {address}: CLOSING CONNECTION")
        # CONNECTION RESET BY PEER
        elif exc.errno == 104:
            client_log.warning(f"CONNECTION RESET BY PEER: {address}: CLOSING CONNECTION")
        elif exc.errno == 113:
            client_log.error(f"NO ROUTE TO HOST: {address}: CLOSING CONNECTION")
        # CONNECTION TIMEOUT
        elif exc.errno == 110:
            client_log.error(f"CONNECTION TIMEOUT: {address}: CLOSING CONNECTION")
        # FOR WINDOWS [WinError 10053] #An established connection was aborted by the software in your host machine
        elif exc.errno == 10053:
            client_log.error(f"CONNECTION ABORTED: {address}: CLOSING CONNECTION")
        # FOR WINDOWS [WinError 10054]
        elif exc.errno == 10054:
            client_log.warning(f"CONNECTION RESET BY PEER: {address}: CLOSING CONNECTION")
        elif exc.errno == 10057:  # FOR WINDOWS [WinError 10057]
            client_log.error(f"{type(exc).__name__.upper()}:{exc.errno}: {address}: CLOSING CONNECTION")
        elif exc.errno == 8:
            client_log.error(f"INVALID SSL CONNECTION. SERVER PROBABLY TERMINATED THE CONNECTION.")
        else:
            client_log.error(f"UNHANDLED OSError (st_mesh:client): {address}: {type(exc).__name__}: {exc} (errno {exc.errno})")
    except json.JSONDecodeError as exc:
        client_log.error(f"JSON DECODING FAILED FOR STRING")
        ended = "invalid message from the server"
    except ProtocolViolation as exc:
        client_log.error(f"INVALID MESSAGE FROM THE SERVER: {exc}")
        ended = "invalid message from the server"
    except ConnectionResetError as exc:
        client_log.error(f"CONNECTION TO {_config['CLIENT']['SERVER']}:{_config['CLIENT']['SERVER_PORT']} LOST")
        ended = "connection lost"
    except Exception as exc:
        client_log.error(f"client:{type(exc).__name__}:{exc}", exc_info=True)
        ended = f"session error: {type(exc).__name__}: {exc}"
    finally:
        try:
            # une session refusée garde la raison du refus (pas « no answer… » d'une fin de session ensuite)
            if session_open and ended is not None and st_probe_status.STATUS.snapshot()["state"] != "refused":
                st_probe_status.STATUS.problem(ended)
            # échec de la connexion elle-même (réseau) : il remplace un refus affiché ; fin d'une session refusée : non
            st_probe_status.STATUS.set_state("disconnected", failed=not session_open)
        except Exception:  # noqa: BLE001 - l'état de l'icône ne doit jamais gêner la reconnexion
            pass
        try:
            ssl_conn.close()
        except Exception as e:
            pass


def validate_clock_skew(_config, received_data, obj_client):
    """
    This function compare the time between the server and the client.
    The objective is to show a warning to the user.
    Unsynchronized client will lead to graph not being aligned and make the comparison difficult.
    Plus, iperf3 with RSA does not like clock skew. There is a workaround by setting IPERF3_TIME_SKEW_THRESHOLD,
    but it's preferable to just sync the clock.
    :param _config: The TOML config file (nested dict)
    :param received_data: The payload we just received from the client containing the systems stats metric
    :param obj_client: The object representing the current client
    """
    server_utime = datetime.now().timestamp()
    client_utime = received_data['PAYLOAD']['TIMESTAMP']
    clock_skew = server_utime - client_utime
    obj_client.clock_skew_in_seconds = clock_skew
    if abs(clock_skew) > int(_config['GLOBAL']['IPERF3_TIME_SKEW_THRESHOLD']):
        server_log.warning(
            f"CONTEXT: {obj_client.client_uid} - CLOCK SKEW BETWEEN CLIENT AND SERVER IS TOO GREAT '{clock_skew} SECONDS'. WARNING : IF THE SAME SKEW HAPPEN BETWEEN NODES, THE IPERF3 CONTROL CHANNEL WILL FAIL. IF YOU CANNOT TIME SYNC THE NODES, YOU CAN ADJUST THE CLOCK OF THE NODES OR CHANGE THE VAR 'IPERF3_TIME_SKEW_THRESHOLD'")


_KEY_PROOF_NONCES = st_identity.NonceCache()
_SERVER_IDENTITY = {}
_SERVER_CONFIG = {}  # configuration du serveur, posée à son démarrage (signature des releases)
_UNPROVEN_WARNED = set()


def server_identity(_config=None):
    """(empreinte, clé privée PEM) du certificat du canal de contrôle, lus une fois."""
    if not _SERVER_IDENTITY:
        srv = (_config or _SERVER_CONFIG.get('config') or {}).get('SERVER', {})
        with open(srv['SERVER_X509_CERTIFICATE'], "rb") as f:
            _SERVER_IDENTITY['fp'] = st_identity.spki_sha256(st_identity.pem_to_der(f.read()))
        with open(srv['SERVER_X509_PRIVATE_KEY'], encoding="utf-8") as f:
            _SERVER_IDENTITY['key'] = f.read()
    return _SERVER_IDENTITY['fp'], _SERVER_IDENTITY['key']


def server_sign_release(_config, update):
    try:
        _, key = server_identity(_config)
        return st_identity.sign_release(key, update.get("RELEASE"), update.get("SHA256"), update.get("SIZE") or 0)
    except Exception as exc:  # noqa: BLE001 - sans signature, le client refusera la release : signalé ici
        server_log.error(f"UNABLE TO SIGN RELEASE {update.get('RELEASE')}: {type(exc).__name__}: {exc}")
        return ""


def server_check_key_proof(_config, payload, decision):
    """Le client prouve qu'il détient la clé qu'il présente (signature liée à ce serveur, horodatée, à usage
    unique). Absente : client d'une version antérieure, accepté avec un avertissement, sauf si
    SERVER.REQUIRE_KEY_PROOF l'exige. Invalide : refusé."""
    proof = payload.get('PROOF')
    uid = str(payload.get('CLIENT_UID') or "")
    if proof:
        try:
            fp, _ = server_identity(_config)
        except Exception as exc:  # noqa: BLE001
            server_log.error(f"UNABLE TO READ THE CONTROL CERTIFICATE TO CHECK KEY PROOFS: {exc}")
            return decision
        if st_identity.check_auth_proof(payload.get('PUBLIC_KEY') or "", uid, fp, proof, _KEY_PROOF_NONCES):
            return decision
        return st_enrollment.Decision(False, "INVALID KEY PROOF", None)
    if _config.get('SERVER', {}).get('REQUIRE_KEY_PROOF'):
        return st_enrollment.Decision(False, "KEY PROOF REQUIRED (UPDATE THE CLIENT)", None)
    if uid not in _UNPROVEN_WARNED:
        _UNPROVEN_WARNED.add(uid)
        server_log.warning(f"CONTEXT: {guard.clean(uid)} - DOES NOT PROVE IT HOLDS ITS KEY (OLDER CLIENT): UPDATE IT, "
                           f"THEN ENABLE SERVER.REQUIRE_KEY_PROOF")
    return decision


def authenticate_server_client(_config, data, obj_client, sckt, enrollment=None, dict_of_commands_for_network_clients=None):
    """Décide de l'admission d'un client (voir st_enrollment.authorize) : clé épinglée, jeton propre, jetons partagés,
    demandes en attente. Remet son jeton propre à un client épinglé qui s'est présenté avec un jeton partagé."""
    ip_addr = sckt.getpeername()[0]
    payload = data['PAYLOAD']
    # Ce que le serveur savait de la sonde avant ce contact : repères de redémarrage, mise à jour, retour arrière
    previous = {"status": getattr(obj_client, "status", None), "release": getattr(obj_client, "release_id", None),
                "update_failed": getattr(obj_client, "update_failed", None)}
    obj_client.public_key_sha256 = st_enrollment.fingerprint(payload.get('PUBLIC_KEY'))
    obj_client.public_key = payload.get('PUBLIC_KEY')
    obj_client.release_id = payload.get('SYNTRAF_RELEASE')
    obj_client.update_failed = payload.get('UPDATE_FAILED')
    note_probe_iperf3(obj_client, payload)
    obj_client.nat_detected = st_nat.nat_detected(ip_addr, payload.get('LOCAL_ADDRESSES'))
    decision = st_enrollment.authorize(_config, payload, ip_addr,
                                       enrollment if isinstance(enrollment, st_enrollment.Enrollment) else None)
    if decision.accepted:
        decision = server_check_key_proof(_config, payload, decision)
    if decision.accepted and guard.auth_payload_error(data, admitted=True):
        # admise mais incomplète (ni horodatage, ni version...) : refusée AVANT tout effet (jeton et nom mis en file,
        # événements, « AUTHENTICATION SUCCESSFUL »)
        server_log.error(f"AUTHENTICATION REFUSED FROM IP '{ip_addr}' WITH CLIENT UID '{guard.clean(obj_client.client_uid)}': "
                         f"INVALID AUTH PAYLOAD")
        return False, "INVALID AUTH PAYLOAD"
    if decision.accepted:
        from lib import st_lifecycle
        uid = decision.rename_to or payload.get('CLIENT_UID')
        for event, summary in st_lifecycle.events(guard.clean(uid), previous, {
                "release": payload.get('SYNTRAF_RELEASE'), "update_failed": payload.get('UPDATE_FAILED')}):
            st_lifecycle.record(event, guard.clean(uid), summary)
    if decision.accepted and decision.rename_to:
        # Client renommé pendant son absence : admis sous son nouveau nom, qu'on lui remet
        server_log.warning(f"CONTEXT: {decision.rename_to} - PRESENTED ITS PREVIOUS NAME '{guard.clean(payload['CLIENT_UID'])}': "
                           f"GIVING IT ITS NEW NAME")
        payload['CLIENT_UID'] = decision.rename_to
        obj_client.client_uid = decision.rename_to
        if dict_of_commands_for_network_clients is not None:
            enqueue(dict_of_commands_for_network_clients, decision.rename_to,
                    {"ACTION": "SET_UID", "UID": decision.rename_to})
    if decision.accepted:
        server_log.info(f"AUTHENTICATION SUCCESSFUL FROM IP '{ip_addr}' WITH CLIENT_UID '{payload['CLIENT_UID']}'")
        obj_client.status = "CONNECTED"
        obj_client.status_since = datetime.now()
        if decision.deliver_token and dict_of_commands_for_network_clients is not None:
            server_log.info(f"CONTEXT: {payload['CLIENT_UID']} - HANDING OVER ITS OWN TOKEN")
            enqueue(dict_of_commands_for_network_clients, payload['CLIENT_UID'],
                    {"ACTION": "SET_TOKEN", "TOKEN": decision.deliver_token})
        return True, ""
    level = server_log.warning if decision.reason == "PENDING APPROVAL" else server_log.error
    level(f"AUTHENTICATION REFUSED FROM IP '{ip_addr}' WITH CLIENT UID '{guard.clean(obj_client.client_uid)}': {decision.reason}")
    return False, decision.reason


def send_config(dict_by_node_generated_config, client_uid, sckt, _config):
    bool_we_have_config_for_this_client = False
    try:
        # Now we can send the configuration of this mesh client
        # First, do we have something to send?
        # Then, IF THE IP ADDRESS AND THE UID ARE EQUAL, WE CAN SEND THIS CONFIGURATION!
        if dict_by_node_generated_config:
            for server_client in _config.get('SERVER_CLIENT', []):
                if server_client['UID'] == client_uid:
                    if server_client['UID'] in dict_by_node_generated_config:
                        dict_by_node_generated_config[server_client['UID']]['CLIENT'] = {
                            "RSA_KEY_LISTENERS": _config['SERVER']['RSA_KEY_LISTENERS'].decode(),
                            "RSA_KEY_CONNECTORS": _config['SERVER']['RSA_KEY_CONNECTORS'].decode(),
                            "IPERF3_USERNAME": _config['SERVER']['IPERF3_USERNAME'],
                            "IPERF3_PASSWORD": _config['SERVER']['IPERF3_PASSWORD'],
                            "IPERF3_PASSWORD_HASH": _config['SERVER']['IPERF3_PASSWORD_HASH']}
                        dict_by_node_generated_config[server_client['UID']]['GLOBAL'] = {
                            "IPERF3_TIME_SKEW_THRESHOLD": _config['GLOBAL']['IPERF3_TIME_SKEW_THRESHOLD'],
                            "IPERF3_CONNECT_TIMEOUT": _config['GLOBAL'].get(
                                'IPERF3_CONNECT_TIMEOUT', DefaultValues.DEFAULT_IPERF3_CONNECT_TIMEOUT),
                            "LATENCY": _config['GLOBAL'].get('LATENCY', DefaultValues.DEFAULT_LATENCY),
                            "LATENCY_PORT": _config['GLOBAL'].get('LATENCY_PORT', DefaultValues.DEFAULT_LATENCY_PORT),
                            "LOG_FORWARD_LEVEL": _config['GLOBAL'].get('LOG_FORWARD_LEVEL', st_log_forward.DEFAULT_LEVEL)}
                        sock_send(sckt, dict_by_node_generated_config[server_client['UID']], "NEWCONFIG")
                        bool_we_have_config_for_this_client = True
    except Exception as exc:
        server_log.error(f"Handler:handle:{type(exc).__name__}:{exc}", exc_info=True)

    return bool_we_have_config_for_this_client


def server_save_metric(obj_client, conn_db, received_data, address, sckt):
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - RECEIVED A COMMAND TO SAVE METRICS")
    try:
        results_of_write_operation_on_multiple_db = []
        # Qualité perçue : MOS de la voix (modèle E) selon le codec du profil de chaque mesh group
        try:
            from lib import st_quality
            st_quality.enrich(received_data['PAYLOAD'], _SERVER_CONFIG.get('config'))
            from lib import st_tcp_tests
            st_tcp_tests.record(received_data['PAYLOAD'])  # derniers résultats des tests TCP, pour l'interface
            from lib import st_host_selftest
            st_host_selftest.record(received_data['PAYLOAD'])  # auto-test du poste, pour le diagnostic
        except Exception as exc:  # noqa: BLE001 - un plus : n'empêche jamais l'écriture des mesures
            server_log.debug(f"MOS NOT COMPUTED: {type(exc).__name__}:{exc}")
        try:  # traces du chemin : rangées à part, seul un résumé numérique va dans la base
            from lib import st_paths
            received_data['PAYLOAD'] = st_paths.receive(received_data['PAYLOAD'], reporter=obj_client.client_uid)
        except Exception as exc:  # noqa: BLE001
            server_log.warning(f"PATH RESULTS NOT FILED: {type(exc).__name__}:{exc}")
        try:  # cibles externes : dernier résultat rangé, DETAIL retiré, points non attribués rejetés
            from lib import st_targets_server
            received_data['PAYLOAD'] = st_targets_server.receive_safely(received_data['PAYLOAD'],
                                                                        _SERVER_CONFIG.get('config'),
                                                                        obj_client.client_uid)
        except Exception as exc:  # noqa: BLE001
            server_log.warning(f"TARGET RESULTS NOT FILED: {type(exc).__name__}:{exc}")
        try:  # tests d'accessibilité : rangés à part, rien dans la base
            from lib import st_reach
            received_data['PAYLOAD'] = st_reach.receive(received_data['PAYLOAD'], reporter=obj_client.client_uid)
        except Exception as exc:  # noqa: BLE001
            server_log.warning(f"REACHABILITY RESULTS NOT FILED: {type(exc).__name__}:{exc}")
        server_log.debug(f"CONTEXT: {obj_client.client_uid} - SAVING METRICS TO {len(conn_db)} DATABASE(S)")
        results_of_write_operation_on_multiple_db = st_db_write.write_to_databases(
            conn_db, received_data['PAYLOAD'], address, obj_client.client_uid)

        result = "FAIL"
        if "OK" in results_of_write_operation_on_multiple_db and "ERROR" not in results_of_write_operation_on_multiple_db:
            result = "FULL"
        elif "OK" in results_of_write_operation_on_multiple_db and "ERROR" in results_of_write_operation_on_multiple_db:
            result = "PARTIAL"
            server_log.warning(f"SERVER WAS NOT ABLE TO SAVE METRICS TO ALL DATABASES'")

        # For now, if data is written to at least one database, allow the client to empty his cache.
        # In the future, we could get more sophisticated and resend the data to specific database
        if result == "FULL" or result == "PARTIAL":
            server_log.debug(
                f"CONTEXT: {obj_client.client_uid} - {len(received_data['PAYLOAD'])} METRICS FOR CLIENT {obj_client.client_uid} WRITTEN TO DATABASE")
            server_log.debug(f"CONTEXT: {obj_client.client_uid} - SENDING ACK TO CLIENT")
            sock_send(sckt, "OK", "ACK")
            server_log.debug(f"CONTEXT: {obj_client.client_uid} - ACK SENT TO CLIENT")
        else:
            server_log.error(
                f"CONTEXT: {obj_client.client_uid} - UNABLE TO WRITE {len(received_data['PAYLOAD'])} METRICS FOR CLIENT {obj_client.client_uid}")
            sock_send(sckt, "NOK", "ACK")
    except Exception as exc:
        server_log.error(
            f"CONTEXT: {obj_client.client_uid} - UNABLE TO WRITE {len(received_data['PAYLOAD'])} METRICS FOR CLIENT {obj_client.client_uid}")
        sock_send(sckt, "NOK", "ACK")


def server_auth(received_data, obj_client, _config, address, dict_of_commands_for_network_clients, sckt,
                _dict_by_node_generated_config, dict_of_client_pending_acceptance, threads_n_processes,
                dict_of_clients=None):
    obj_client.client_uid = received_data['PAYLOAD']['CLIENT_UID']

    server_log.debug(
        f"CONTEXT: {guard.clean(obj_client.client_uid)} - NEW CONNECTION, SOURCE_IP : '{address}'")

    # Admission : clé épinglée, jeton propre ou partagé, demande en attente (dict_of_client_pending_acceptance est
    # l'objet st_enrollment.Enrollment du serveur)
    is_authenticated, rejection_explanation = authenticate_server_client(
        _config, received_data, obj_client, sckt, dict_of_client_pending_acceptance, dict_of_commands_for_network_clients)

    if is_authenticated and guard.auth_payload_error(received_data, admitted=True):
        # admise mais incomplète (ni horodatage, ni version...) : inexploitable plus loin, refusée proprement
        is_authenticated, rejection_explanation = False, "INVALID AUTH PAYLOAD"

    if is_authenticated:
        obj_client.status = "CONNECTED"
        obj_client.status_explanation = "AUTHENTICATION SUCCESSFUL"
        obj_client.status_since = datetime.now()

        server_send_acceptance(sckt, _config, getattr(obj_client, "platform", None))

    else:
        obj_client.status = rejection_explanation
        obj_client.status_explanation = "AUTHENTICATION FAILED"
        obj_client.status_since = datetime.now()

        sock_send(sckt, rejection_explanation, "AUTH_FAILED")

        return False

    # Adresses annoncées (interfaces avec leur sous-réseau) et adresse vue : avant toute régénération des flux
    addresses_changed = st_addresses.LEARNED.record(obj_client.client_uid,
                                                    received_data['PAYLOAD'].get('LOCAL_INTERFACES'),
                                                    obj_client.ip_address)
    _note_address(obj_client.client_uid, obj_client.ip_address)
    regenerated = False

    for server_client in _config.get('SERVER_CLIENT', []):
        if server_client['UID'] == obj_client.client_uid:

            # If this is a dynamic IP client (declared without IP; its IP may still be known from a recent connection)
            if server_client['UID'] in DYNAMIC_UIDS:
                # So that we can track that this is a dynamic client and rollback the ip when disconnection occur.
                obj_client.bool_dynamic_client = True
                # Back before its IP was forgotten: the other clients kept their connectors, nothing to announce
                DYNAMIC_IP_FORGET.cancel(obj_client.client_uid)
                if server_client['IP_ADDRESS'] == obj_client.ip_address:
                    break

                server_log.debug(
                    f"CONTEXT: {obj_client.client_uid} - THIS CLIENT HAS DYNAMIC IP, UPDATING LOCAL CONFIG AND PUSHING TO OTHER CLIENTS")

                # Updating the client object with the ip address he's coming from
                server_client['IP_ADDRESS'] = obj_client.ip_address

                # We need to regenerate the config, we pass the _dict_by_node_generated_config variable to avoid the webui and process_and_thread to continue to use the old memory pointer
                _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map = generate_client_config_mesh(
                    _config, _dict_by_node_generated_config)

                # Telling to every other client to update their config. The update is appended to their
                # pending commands, never replacing them: another dynamic client may have just been announced.
                # Chaque pair reçoit l'adresse par laquelle il la joint (même réseau : son adresse interne)
                queue_client_ip_update(_config, dict_of_commands_for_network_clients, obj_client.client_uid,
                                       obj_client.ip_address,
                                       address_for=lambda peer, me=server_client: st_addresses.choose(peer, me)[0])
                regenerated = True

    if addresses_changed and not regenerated:
        try:
            server_push_address_change(_config, _dict_by_node_generated_config, dict_of_clients or {},
                                       dict_of_commands_for_network_clients, obj_client.client_uid)
        except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la connexion de la sonde
            server_log.error(f"CONTEXT: {obj_client.client_uid} - ADDRESSES NOT APPLIED: {type(exc).__name__}:{exc}")

    # Show an alert in the log when the clock skew is too great
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - STARTING VALIDATION OF CLOCK SKEW")
    validate_clock_skew(_config, received_data, obj_client)
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - VALIDATION OF CLOCK SKEW COMPLETED")

    # Capacités annoncées : une sonde qui sait couper l'iperf3 ou l'echo d'un connecteur reçoit les flux désactivés
    # sous leur forme complète (avant l'envoi de sa configuration)
    obj_client.capabilities = {str(c) for c in (received_data['PAYLOAD'].get('CAPABILITIES') or [])
                               if isinstance(c, str)}
    # Types de cibles externes qu'elle sait exécuter (None : sonde plus ancienne, lib/st_targets.py)
    types = received_data['PAYLOAD'].get('TARGET_TYPES')
    obj_client.target_types = [t for t in types if isinstance(t, str)][:32] if isinstance(types, list) else None
    try:
        note_capabilities(_config, _dict_by_node_generated_config, dict_of_clients or {},
                          dict_of_commands_for_network_clients, obj_client.client_uid, obj_client.capabilities)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la connexion de la sonde
        server_log.error(f"CONTEXT: {obj_client.client_uid} - FLOW SWITCHES NOT APPLIED: {type(exc).__name__}:{exc}")
    # Sortant seulement annoncé par la sonde (installée sans droits admin) : aucun port d'écoute chez elle
    try:
        note_no_inbound(_config, _dict_by_node_generated_config, dict_of_clients or {},
                        dict_of_commands_for_network_clients, obj_client.client_uid,
                        received_data['PAYLOAD'].get('NO_INBOUND'))
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la connexion de la sonde
        server_log.error(f"CONTEXT: {obj_client.client_uid} - OUTBOUND ONLY NOT APPLIED: {type(exc).__name__}:{exc}")

    # Send the config to the client
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - SENDING CONFIG TO THE CLIENT")
    bool_we_have_config_for_this_client = send_config(_dict_by_node_generated_config, obj_client.client_uid, sckt, _config)

    obj_client.syntraf_version = received_data['PAYLOAD']['SYNTRAF_CLIENT_VERSION']

    # No config for this client!
    if not bool_we_have_config_for_this_client:
        sock_send(sckt, None, "NEWCONFIG")
        server_log.info(f"CONTEXT: {obj_client.client_uid} - NO CONFIG FOR THIS CLIENT'")

        obj_client.status = "CONNECTED (PASSIVE)"
        obj_client.status_explanation = "NO CONFIG FOR THIS CLIENT"
        obj_client.status_since = datetime.now()

    return True


def server_save_stats_metric(obj_client, received_data):
    """
    Insert system stats metric we just received from the client into corresponding obj_client.system_stats dictionary
    It will eventually be read by the API for the WEBUI
    It is called everytime the client send stats which should be quite often
    :param obj_client: The object representing the current client
    :param received_data: The payload we just received from the client containing the systems stats metric
    """
    # Mesures en attente d'envoi chez le client (None : client d'une version qui ne le rapporte pas)
    obj_client.metrics_buffer = received_data['PAYLOAD'].get('metrics_buffer')
    # Charge du poste (CPU, mémoire, carte réseau) : publiée sur /metrics et affichée sur la carte en direct
    from lib import st_host_stats
    st_host_stats.record(obj_client, received_data['PAYLOAD'])

    # Courbes de la page Clients (100 points gardés, numérotés : la page ne demande que les nouveaux)
    obj_client.add_system_stats(received_data['PAYLOAD']['timestamp'], received_data['PAYLOAD'])


RELEASE_CHUNK_BYTES = 256 * 1024


def adopt_session_fields(known, obj):
    """La fiche du client (dict_of_clients) prend ce que sa session vient d'apprendre à l'authentification.
    Le statut en DERNIER (B308) : d'autres fils lisent la fiche (cibles, état) ; CONNECTED avec les types de cibles de
    la session précédente ou sans eux (pendant l'écriture de st_release_memory), elle passait pour une sonde trop
    ancienne et ses alertes de cibles se refermaient puis se rouvraient au redémarrage du serveur."""
    known.bool_dynamic_client = obj.bool_dynamic_client
    known.clock_skew_in_seconds = obj.clock_skew_in_seconds
    known.syntraf_version = obj.syntraf_version
    # clé présentée à l'authentification : nécessaire pour l'épingler (Secure)
    known.public_key = obj.public_key
    known.public_key_sha256 = obj.public_key_sha256
    if known.release_id != obj.release_id:
        known.update_status = None  # compte rendu d'une autre release : périmé
    known.release_id = obj.release_id
    # gardée sur disque : après un redémarrage du serveur, une mise à jour peut l'attendre avant son retour (B227)
    from lib import st_release_memory
    st_release_memory.memory().remember(known.client_uid, obj.release_id)
    known.update_failed = obj.update_failed
    known.nat_detected = getattr(obj, "nat_detected", None)
    known.capabilities = getattr(obj, "capabilities", set())
    known.target_types = getattr(obj, "target_types", None)  # cibles externes qu'elle sait exécuter (None : ancienne)
    # bundle iperf3v à proposer (UPDATE) et version affichée sur la page Mises à jour
    known.platform = getattr(obj, "platform", None)
    known.iperf3_version = getattr(obj, "iperf3_version", None)
    known.status_since = obj.status_since
    known.status_explanation = obj.status_explanation
    known.status = obj.status


def note_probe_iperf3(obj_client, payload):
    """Plateforme (bundle iperf3v à lui proposer) et version de l'iperf3 effectif annoncées par la sonde ; None pour
    une sonde qui ne les annonce pas (version plus ancienne) ou une valeur inconnue."""
    platform = payload.get('PLATFORM')
    obj_client.platform = platform if isinstance(platform, str) and platform in st_iperf3_bundle.PLATFORMS else None
    version = payload.get('IPERF3_VERSION')
    obj_client.iperf3_version = guard.clean(version)[:40] if isinstance(version, str) and version else None


def server_iperf3v_offer(_config, platform):
    """Bundle iperf3v de cette plateforme ({PLATFORM, VERSION, SHA256, SIZE, SIGNATURE}, signé par la clé du serveur
    comme une release), ou None (plateforme inconnue, aucun bundle)."""
    if not isinstance(platform, str) or platform not in st_iperf3_bundle.PLATFORMS:
        return None
    try:
        _, index = st_iperf3_bundle.server_index(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_INSTALL_DIR)
        entry = (index or {}).get("bundles", {}).get(platform)
        if not entry:
            return None
        _, key = server_identity(_config)
        name = st_iperf3_bundle.message_name(index["version"], platform)
        return {"PLATFORM": platform, "VERSION": index["version"], "SHA256": entry["sha256"], "SIZE": entry["size"],
                "SIGNATURE": st_identity.sign_release(key, name, entry["sha256"], entry["size"])}
    except Exception as exc:  # noqa: BLE001 - sans offre, la sonde garde son iperf3 : jamais bloquant
        server_log.error(f"iperf3v BUNDLE NOT OFFERED ({platform}): {type(exc).__name__}: {exc}")
        return None


def server_send_acceptance(sckt, _config, platform):
    """Acceptation de la sonde : les capacités du serveur (CAPABILITIES : "PMTU" = il accepte les points SYNTRAF_PMTU,
    sinon la sonde ne sonde pas la MTU) et l'offre de son bundle iperf3v s'il y en a un. Une sonde plus ancienne ne lit
    que la commande ; une acceptation sans charge vient d'un serveur plus ancien."""
    offer = server_iperf3v_offer(_config, platform)
    payload = {"CAPABILITIES": ["PMTU", "TARGETS"]}  # TARGETS : il accepte les points SYNTRAF_TARGET
    if offer:
        payload["IPERF3V"] = offer
    sock_send(sckt, payload, "AUTHENTICATION SUCCESSFUL")


def server_send_iperf3v_chunk(sckt, payload):
    """Morceau d'un bundle iperf3v du serveur, désigné par sa plateforme et son empreinte."""
    try:
        platform, sha256, offset = payload.get('PLATFORM'), payload.get('SHA256'), payload.get('OFFSET', 0)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            sock_send(sckt, {"ERROR": "invalid offset"}, "IPERF3V_CHUNK")
            return
        directory, index = st_iperf3_bundle.server_index(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_INSTALL_DIR)
        entry = (index or {}).get("bundles", {}).get(platform) if isinstance(platform, str) else None
        if not entry or entry["sha256"] != sha256:
            sock_send(sckt, {"ERROR": "this server does not distribute this iperf3v bundle"}, "IPERF3V_CHUNK")
            return
        with open(os.path.join(directory, entry["file"]), "rb") as f:
            f.seek(offset)
            data = f.read(RELEASE_CHUNK_BYTES)
        sock_send(sckt, {"DATA": base64.b64encode(data).decode("ascii"), "EOF": offset + len(data) >= entry["size"]},
                  "IPERF3V_CHUNK")
    except Exception as exc:  # noqa: BLE001
        server_log.error(f"server_send_iperf3v_chunk:{type(exc).__name__}:{exc}")
        sock_send(sckt, {"ERROR": "the server could not read the iperf3v bundle"}, "IPERF3V_CHUNK")


def server_send_release_chunk(sckt, payload):
    """Morceau de la release intégrée du serveur (la seule qu'il distribue)."""
    try:
        info = st_release.builtin(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_INSTALL_DIR,
                                  DefaultValues.SYNTRAF_VERSION)
        if payload.get('RELEASE') != info['id']:
            sock_send(sckt, {"ERROR": f"this server distributes release {info['id']} only"}, "RELEASE_CHUNK")
            return
        offset = int(payload.get('OFFSET') or 0)
        with open(info['path'], "rb") as f:
            f.seek(offset)
            data = f.read(RELEASE_CHUNK_BYTES)
        sock_send(sckt, {"OFFSET": offset, "DATA": base64.b64encode(data).decode(),
                         "EOF": offset + len(data) >= info['size']}, "RELEASE_CHUNK")
    except Exception as exc:
        server_log.error(f"server_send_release_chunk:{type(exc).__name__}:{exc}")
        sock_send(sckt, {"ERROR": "the server could not read its release"}, "RELEASE_CHUNK")


def server_save_update_status(obj_client, payload):
    obj_client.update_status = dict(payload, AT=datetime.now().astimezone().isoformat(timespec="seconds"))
    log_fn = server_log.error if payload.get('STATE') == "FAILED" else server_log.info
    log_fn(f"CONTEXT: {obj_client.client_uid} - UPDATE TO {guard.clean(payload.get('RELEASE'))}: "
           f"{guard.clean(payload.get('STATE'))} {guard.clean(payload.get('MESSAGE', ''), 400)}")


_LAST_LOG_PURGE = [0.0]


def server_save_logs(_config, client_uid, received_data):
    """Écrit les lignes de journal reçues d'un client sous LOGDIR/clients/<UID>/ (rotation comme les journaux du
    serveur) ; au plus une fois par heure, supprime les fichiers plus vieux que LOG_RETENTION_DAYS."""
    g = _config.get('GLOBAL', {})
    try:
        max_bytes = int(g.get('LOG_MAX_SIZE_PER_FILE_MB', DefaultValues.DEFAULT_LOG_MAX_SIZE_PER_FILE_MB)) * 1024 * 1024
        backups = int(g.get('LOG_FILE_TO_KEEP', DefaultValues.DEFAULT_LOG_FILE_TO_KEEP))
        payload = received_data.get('PAYLOAD') or {}
        # une ligne reçue sur plusieurs lignes ne peut pas forger d'entrée : ses suites sont décalées
        raw = payload.get('LINES') if isinstance(payload.get('LINES'), list) else []
        lines = "".join(st_log_store.contained(line) for line in raw).splitlines()
        # Chaque étape est indépendante : un disque plein (OSError 28) ou un dossier en lecture seule fait échouer
        # l'écriture du fichier, mais ni le renvoi au collecteur syslog ni la purge (qui libère la place) n'en dépendent
        try:
            st_log_store.append(g.get('LOGDIR', ''), client_uid, lines, int(payload.get('DROPPED') or 0),
                                max_bytes, backups)
        except OSError as exc:
            server_log.error(f"server_save_logs: LOG LINES OF {client_uid} NOT WRITTEN TO '{g.get('LOGDIR', '')}':"
                             f"{type(exc).__name__}:{exc}")
        try:
            st_syslog.FORWARDER.forward_client_lines(client_uid, lines)
        except Exception as exc:
            server_log.error(f"server_save_logs: LOG LINES OF {client_uid} NOT FORWARDED:{type(exc).__name__}:{exc}")
        if g.get('LOG_RETENTION_DAYS') and time.time() - _LAST_LOG_PURGE[0] > 3600:
            _LAST_LOG_PURGE[0] = time.time()
            removed = st_log_store.purge_older_than(g.get('LOGDIR', ''), int(g['LOG_RETENTION_DAYS']))
            if removed:
                server_log.info(f"LOG RETENTION: {len(removed)} FILE(S) OLDER THAN {g['LOG_RETENTION_DAYS']} DAYS REMOVED")
    except Exception as exc:
        server_log.error(f"server_save_logs:{type(exc).__name__}:{exc}")


def server_awaiting_commands(client_uid, dict_of_commands_for_network_clients, sckt, generated=None, _config=None,
                             clock_t2=None):
    """
    Read a dictionary of pending command and send them to the client
    :param client_uid: The uid of the client we are serving
    :param dict_of_commands_for_network_clients: A dictionary of all the pending command. It's organized by client_uid and each command are a sub dictionnary that contain mandatorily the key "ACTION"
    :param sckt: The current socket connected to the client
    """
    def send(payload, command):  # instants du serveur joints à chaque réponse (horloge SYNTRAF des sondes)
        if clock_t2 is None:
            return sock_send(sckt, payload, command)
        return sock_send(sckt, payload, command, clock_t2=clock_t2)

    # The client reads exactly one answer per AWAITING_COMMAND: hand out at most one action, the oldest.
    # The others stay queued for the next polls.
    sent_an_action = False
    action = next_command(dict_of_commands_for_network_clients, client_uid)
    if action is None:  # arrêt d'auto-test demandé : tenu par son carnet (survit à un redémarrage du serveur)
        try:
            from lib import st_host_selftest
            stop_id = st_host_selftest.next_stop(client_uid)
        except Exception as exc:  # noqa: BLE001 - le carnet ne doit jamais couper la session d'une sonde
            server_log.warning(f"HOST SELF-TEST STOP OF {client_uid} NOT CHECKED: {type(exc).__name__}: {exc}")
            stop_id = None
        if stop_id:
            action = {"ACTION": "HOST_SELFTEST_STOP", "RUN_ID": stop_id}
    if action is not None:
        server_log.info(f"SENDING THE ACTION '{action['ACTION']}' TO THE CLIENT {client_uid}")  # jamais le contenu (jeton)
        if action['ACTION'] == "RECONNECT_CLIENT":
            send("", "RECONNECT_CLIENT")
            sent_an_action = True
        elif action['ACTION'] == "RESTART_CLIENT":
            send("", "RESTART_CLIENT")
            sent_an_action = True
        elif action['ACTION'] == "UPDATE":
            update = {k: action[k] for k in ("RELEASE", "SHA256", "SIZE", "FORCE") if k in action}
            update["SIGNATURE"] = server_sign_release(None, update)
            if action.get("IPERF3V"):  # bundle iperf3v de la plateforme de la sonde, déjà signé (ignoré si ancienne)
                update["IPERF3V"] = action["IPERF3V"]
            send(update, "UPDATE")
            sent_an_action = True
        elif action['ACTION'] == "SET_TOKEN":
            send({"TOKEN": action['TOKEN']}, "SET_TOKEN")
            sent_an_action = True
        elif action['ACTION'] == "SET_UID":
            send({"UID": action['UID']}, "SET_UID")
            sent_an_action = True
        elif action['ACTION'] == "TCP_TEST":  # test TCP planifié (lib/st_tcp_tests.py)
            send({k: v for k, v in action.items() if k != "ACTION"}, "TCP_TEST")
            sent_an_action = True
        elif action['ACTION'] == "HOST_SELFTEST":  # auto-test du poste (lib/st_host_selftest.py)
            from lib import st_host_selftest
            if st_host_selftest.still_wanted(client_uid, action.get("RUN_ID")):  # envoi réservé (sent_at posé)
                send({k: v for k, v in action.items() if k != "ACTION"}, "HOST_SELFTEST")
                sent_an_action = True
            else:  # demande expirée ou arrêtée : la sonde n'en saura rien, le serveur l'a close
                server_log.info(f"HOST SELF-TEST OF {client_uid} DROPPED: STOPPED, OR REQUESTED MORE THAN "
                                f"{st_host_selftest.SEND_SLACK_S} S AGO")
        elif action['ACTION'] == "HOST_SELFTEST_STOP":  # arrêt de l'auto-test (sondes HOST_SELFTEST_V2)
            send({"RUN_ID": action.get("RUN_ID")}, "HOST_SELFTEST_STOP")
            sent_an_action = True
        elif action['ACTION'] == "NEWCONFIG":  # flux changés : la configuration du moment, sans reconnexion
            sent_an_action = generated is not None and _config is not None and                 send_config(generated, client_uid, sckt, _config)
        elif action['ACTION'] == "PATH_TRACE":  # trace du chemin vers une autre sonde (lib/st_paths.py)
            send({k: v for k, v in action.items() if k != "ACTION"}, "PATH_TRACE")
            sent_an_action = True
        elif action['ACTION'] in ("TARGETS", "TARGET_RUN"):  # cibles externes (lib/st_targets_server.py)
            send({k: v for k, v in action.items() if k != "ACTION"}, action['ACTION'])
            sent_an_action = True
        elif action['ACTION'] in ("REACH_LISTEN", "REACH_CHECK"):  # test d'accessibilité (lib/st_reach.py)
            send({k: v for k, v in action.items() if k != "ACTION"}, action['ACTION'])
            sent_an_action = True
        elif action['ACTION'] == "UPDATED_CONFIG" and action.get('ELEMENT') == "CLIENT_IP":
            send(action, "DIFFCONFIG")
            sent_an_action = True
        else:
            server_log.warning(f"CONTEXT: {client_uid} - UNKNOWN ACTION DROPPED: {guard.clean(action.get('ACTION'))}")

    # The client is waiting for a command, if we don't have any, we should send a NOP to unblock it.
    if not sent_an_action:
        server_log.debug(f"CONTEXT: {client_uid} - SENDING A NOP")
        send("", "NOP")
        server_log.debug(f"CONTEXT: {client_uid} - NOP SENT")


def server_preauth_drop(ip):
    """Connexion coupée avant même l'AUTH : répété, c'est presque toujours une sonde qui ne reconnaît pas la clé du
    serveur (serveur réinstallé). Écrit une fois toutes les 10 minutes par adresse, avec la marche à suivre."""
    if st_preauth.DROPS.record(ip, time.time()):
        server_log.warning(st_preauth.hint(ip))


def server_track_clock(obj_client, payload, t2):
    """Écart et dérive de l'horloge de la sonde, à chaque demande de commande (lib/st_clock.py)."""
    try:
        from lib import st_clock
        st_clock.tracker(obj_client).exchange(payload, t2, time.time())
        st_clock.keep_sync_state(obj_client, payload)
        est = st_clock.estimate_of(obj_client)
        if est is not None:
            obj_client.clock_skew_in_seconds = est["offset_ms"] / 1000.0
    except Exception as exc:  # noqa: BLE001 - une mesure en moins, jamais une sonde déconnectée
        server_log.debug(f"CLOCK NOT TRACKED: {type(exc).__name__}:{exc}")


def server_save_system_infos(obj_client, received_data):
    """
    Assign the system_infos we just received from the client to the corresponding obj_client. It will eventually be read by the API for the WEBUI
    It is called only one time just after the authentication
    :param obj_client: The object representing the current client
    :param received_data: The payload we just received from the client containing the systems informations
    """
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - RECEIVED A COMMAND TO SAVE SYSTEM INFOS")
    obj_client.system_infos = received_data['PAYLOAD']


def server_forget_dynamic_client_ip(obj_client, _config, dict_of_commands_for_network_clients):
    """
    When a client does not have a static IP configured in the config file, it is assigned with a default "0.0.0.0" IP.
    When then syntraf client thread spawner see this, it will not launch the iperf3 CONNECTOR thread until he receive
    a COMMAND to update the IP to something else. When the client with dynamic IP disconnect, we replace the IP by
    "0.0.0.0" again and inform the other client so that no CONNECTOR are launch for nothing.
    :param obj_client: The object representing the current client
    :param _config: The TOML config file (nested dict)
    :param dict_of_commands_for_network_clients: A dictionary of all the pending command. It's organized by client_uid
    and each command are a sub dictionnary that contain mandatorily the key "ACTION"
    """
    # Rollback ip_address to the default
    if obj_client.bool_dynamic_client:
        for server_client in _config.get('SERVER_CLIENT', []):
            if server_client['UID'] == obj_client.client_uid:
                server_client['IP_ADDRESS'] = "0.0.0.0"

        # Telling every client to update their config, as this client is gone and his real IP is no longer kown for sure.
        # It will trigger on the client, a termination of the running CONNECTORS associated with that IP and prevent it from restarting because "0.0.0.0" is use as a condition in
        # process_and_thread to not launch a CONNECTOR
        queue_client_ip_update(_config, dict_of_commands_for_network_clients, obj_client.client_uid, "0.0.0.0")


def server_save_thread_status(obj_client, received_data):
    server_log.debug(f"CONTEXT: {obj_client.client_uid} - RECEIVED A COMMAND TO SAVE THREAD STATUS")
    obj_client.thread_status = received_data['PAYLOAD']


# Chaque connexion au canal de contrôle porte un numéro ; la fiche d'une sonde retient celui de sa session en cours
_SESSIONS = itertools.count(1)


def session_is_current(obj_client, session) -> bool:
    """La fiche de la sonde appartient-elle encore à cette session ?

    Une sonde qui change de réseau (portable) se reconnecte depuis sa nouvelle adresse avant que le serveur ne voie
    mourir l'ancienne session. Quand celle-ci finissait (SOCKET TIMEOUT), elle marquait la sonde déconnectée et faisait
    oublier son adresse, alors que la nouvelle session mesurait : état « déconnectée » avec des données qui arrivent,
    pairs privés de destination (100 % de pertes vers elle)."""
    return getattr(obj_client, "session", session) == session


def _explain(obj_client, session, reason):
    """Raison de fin de session, montrée seulement si la fiche est encore celle de cette session."""
    if session_is_current(obj_client, session):
        obj_client.status_explanation = reason


class Handler(StreamRequestHandler):
    def handle(self):
        address = self.client_address
        sckt = self.connection
        _config = self.server._config

        threading.current_thread().name = f"CONTROL CHANNEL CLIENT:{address}"

        dict_of_commands_for_network_clients = self.server.dict_of_commands_for_network_clients
        dict_of_clients = self.server.dict_of_clients
        conn_db = self.server.conn_db
        _dict_by_node_generated_config = self.server.dict_by_node_generated_config
        dict_of_client_pending_acceptance = self.server.dict_of_client_pending_acceptance
        threads_n_processes = self.server.threads_n_processes

        current_thread = threading.current_thread()
        log.debug(current_thread)

        uid = address[0]
        session = next(_SESSIONS)
        # obj : LA fiche de cette session, gardée ici. Elle est aussi rangée dans dict_of_clients (sous l'IP avant
        # l'authentification, sous le nom ensuite), mais ne doit jamais y être relue : deux connexions de la même IP
        # (sondes derrière un même NAT) partagent la clé, et un renommage déplace la fiche.
        obj = cc_client(status="CONNECTING", status_since=datetime.now(),
                        status_explanation="NOT YET AUTHENTICATED", client_uid="UNKNOWN",
                        bool_dynamic_client=False, tcp_port=address[1], ip_address=address[0])
        obj.session = session
        obj = obj

        # Avant une authentification réussie : AUTH seulement, message court, avant l'échéance
        authenticated = False
        auth_seen = False  # une sonde qui raccroche avant même de s'identifier : voir lib/st_preauth.py
        auth_deadline = time.monotonic() + guard.AUTH_DEADLINE_S
        try:
            sckt.settimeout(guard.AUTH_DEADLINE_S)
            sckt.do_handshake()
            set_tcp_ka(sckt, server_log)  # rétablit le délai de lecture normal
            while True:
                # Même sans client déclaré (installation neuve) : la première sonde doit pouvoir s'inscrire
                limit = guard.max_message_bytes(authenticated)
                deadline = None if authenticated else auth_deadline
                received_data = sock_rcv(sckt, limit, deadline)

                if received_data is None:
                    received_data = sock_rcv(sckt, limit, deadline)

                if received_data is None:
                    server_log.debug(f"CONTEXT: {obj.client_uid} - INVALID DATA RECEIVED")
                    _explain(obj, session, "CONNECTION RESET BY PEER")
                    server_log.warning(f"CONNECTION RESET BY PEER: {address[0]}: CLOSING CONNECTION")
                    if not auth_seen:
                        server_preauth_drop(address[0])
                    break
                else:
                    # Log the command that was received
                    command = received_data.get('COMMAND') if isinstance(received_data, dict) else None
                    server_log.debug(
                        f"CONTEXT: {obj.client_uid} - RECEIVED {guard.clean(command)}")
                    if not guard.allowed(command, authenticated):
                        server_log.warning(f"{address[0]}: COMMAND {guard.clean(command)} "
                                           f"BEFORE AUTHENTICATION: CLOSING CONNECTION")
                        _explain(obj, session, "COMMAND BEFORE AUTHENTICATION")
                        break

                    if authenticated:
                        bad_message = guard.message_error(received_data)
                        if bad_message:
                            raise ProtocolViolation(bad_message)

                    if received_data['COMMAND'] == "AUTH" and authenticated:
                        # Une seule authentification par session : la seconde effaçait la fiche du client
                        server_log.warning(f"CONTEXT: {obj.client_uid} - AUTH ALREADY DONE IN THIS SESSION: "
                                           f"CLOSING CONNECTION")
                        _explain(obj, session, "PROTOCOL VIOLATION")
                        break

                    if received_data['COMMAND'] == "AUTH":
                        auth_seen = True
                        bad_auth = guard.auth_payload_error(received_data)
                        if bad_auth:
                            raise ProtocolViolation(bad_auth)
                        st_preauth.DROPS.forget(address[0])

                        if not server_auth(received_data, obj, _config,
                                           obj.ip_address, dict_of_commands_for_network_clients, sckt,
                                           _dict_by_node_generated_config, dict_of_client_pending_acceptance, threads_n_processes,
                                           dict_of_clients=dict_of_clients):
                            return

                        # Now that we know the identity of the client connecting, we can update the dictionary of client objects
                        new_uid = obj.client_uid
                        if new_uid not in dict_of_clients:
                            # Déclaré depuis le démarrage (page Clients, approbation, renommage)
                            dict_of_clients[new_uid] = cc_client(status="UNKNOWN", status_since=datetime.now(),
                                                                 status_explanation="NEVER CONNECTED",
                                                                 client_uid=new_uid, bool_dynamic_client=False)
                        known = dict_of_clients[new_uid]
                        known.client_uid = new_uid
                        # la fiche appartient désormais à cette session, AVANT son passage à CONNECTED : une session
                        # plus ancienne qui finirait ensuite (sonde qui a changé de réseau) ne doit plus y toucher
                        known.session = session
                        adopt_session_fields(known, obj)
                        known.ip_address = address[0]
                        known.tcp_port = address[1]
                        if dict_of_clients.get(uid) is obj:  # une autre connexion de la même IP a pu prendre la clé
                            dict_of_clients.pop(uid)
                        uid, obj = new_uid, known
                        authenticated = True

                    elif received_data['COMMAND'] == "SAVE_METRIC":
                        # Un client n'écrit que ce qu'il mesure (étiquette SERVER = son nom)
                        kept, dropped = guard.authorized_points(received_data.get('PAYLOAD'),
                                                                obj.client_uid)
                        if dropped:
                            server_log.warning(f"CONTEXT: {obj.client_uid} - {dropped} POINT(S) "
                                               f"REJECTED: NOT MEASURED BY THIS CLIENT")
                        received_data['PAYLOAD'] = kept
                        st_flow_watch.WATCH.record(kept)  # alerte « pas de données » (lib/st_flow_watch.py)
                        server_save_metric(obj, conn_db, received_data,
                                           obj.ip_address, sckt)

                    elif received_data['COMMAND'] == "SAVE_STATS_METRIC":
                        server_save_stats_metric(obj, received_data)

                    elif received_data['COMMAND'] == "SAVE_THREAD_STATUS":
                        server_save_thread_status(obj, received_data)

                    elif received_data['COMMAND'] == "SYSTEM_INFOS":
                        server_save_system_infos(obj, received_data)

                    elif received_data['COMMAND'] == "AWAITING_COMMAND":
                        t2 = time.time()
                        from lib import st_clock
                        server_awaiting_commands(obj.client_uid, dict_of_commands_for_network_clients,
                                                 sckt, _dict_by_node_generated_config, _config,
                                                 clock_t2=st_clock.server_now())
                        server_track_clock(obj, received_data.get('PAYLOAD'), t2)

                    elif received_data['COMMAND'] == "GET_RELEASE_CHUNK":
                        server_send_release_chunk(sckt, received_data.get('PAYLOAD') or {})

                    elif received_data['COMMAND'] == "GET_IPERF3V_CHUNK":
                        server_send_iperf3v_chunk(sckt, received_data.get('PAYLOAD') or {})

                    elif received_data['COMMAND'] == "UPDATE_STATUS":
                        server_save_update_status(obj, received_data.get('PAYLOAD') or {})

                    elif received_data['COMMAND'] == "SAVE_LOGS":
                        server_save_logs(_config, obj.client_uid, received_data)

                    elif received_data['COMMAND'] == "HEARTBEAT":
                        pass

                    else:
                        server_log.warning(f"CONTEXT: {obj.client_uid} - UNKNOWN COMMAND: {guard.clean(received_data['COMMAND'])}")

        except ProtocolViolation as exc:
            _explain(obj, session, "PROTOCOL VIOLATION")
            server_log.warning(f"{address[0]}: {exc}"
                               f"{'' if authenticated else ' BEFORE AUTHENTICATION'}: CLOSING CONNECTION")
        except socket.timeout as exc:
            server_log.warning(f"SOCKET TIMEOUT: {address[0]}: CLOSING CONNECTION")
            _explain(obj, session, "SOCKET TIMEOUT")
        except json.JSONDecodeError as exc:
            server_log.error(f"JSON DECODING FAILED FOR STRING")
        except OSError as exc:
            if exc.errno == 32:  # BROKEN PIPE, THE OTHER END HAS GONE AWAY
                _explain(obj, session, "BROKEN PIPE")
                server_log.warning(f"BROKEN PIPE: {address[0]}: CLOSING CONNECTION")
            # CONNECTION RESET BY PEER
            elif exc.errno == 104:
                _explain(obj, session, "CONNECTION RESET BY PEER")
                server_log.warning(f"CONNECTION RESET BY PEER: {address[0]}: CLOSING CONNECTION")
                if not auth_seen:
                    server_preauth_drop(address[0])
            elif exc.errno == 113:
                _explain(obj, session, "NO ROUTE TO HOST")
                server_log.error(f"NO ROUTE TO HOST: {address[0]}: CLOSING CONNECTION")
            # CONNECTION TIMEOUT
            elif exc.errno == 110:
                _explain(obj, session, "CONNECTION TIMEOUT")
                server_log.error(f"CONNECTION TIMEOUT: {address[0]}: CLOSING CONNECTION")
            # FOR WINDOWS [WinError 10053] #An established connection was aborted by the software in your host machine
            elif exc.errno == 10053:
                _explain(obj, session, "CONNECTION ABORTED")
                server_log.error(f"CONNECTION ABORTED: {address[0]}: CLOSING CONNECTION")
            # FOR WINDOWS [WinError 10054]
            elif exc.errno == 10054:
                _explain(obj, session, "CONNECTION RESET BY PEER")
                server_log.warning(f"CONNECTION RESET BY PEER: {address[0]}: CLOSING CONNECTION")
            elif exc.errno == 10057:  # FOR WINDOWS [WinError 10057]
                _explain(obj, session, "SOCKET IS NOT CONNECTED")
                server_log.error(
                    f"{type(exc).__name__.upper()}:{exc.errno}: {address[0]}: CLOSING CONNECTION")
            else:
                _explain(obj, session, "UNKNOWN OSError")
                # e.g. a TLS handshake that failed because the client vanished in the middle of it
                server_log.error(f"UNHANDLED OSError (st_mesh:handle): {address[0]}: "
                                 f"{type(exc).__name__}: {exc} (errno {exc.errno})")
        except Exception as exc:
            _explain(obj, session, "UNKNOWN")
            server_log.error(f"Handler:handle:{type(exc).__name__}:{exc}", exc_info=True)

        finally:
            # The socket on the other end is probably closed
            current = session_is_current(obj, session)
            if current:
                server_log.warning(f"CLIENT: {address[0]} DISCONNECTED")
            else:
                server_log.info(f"CONTEXT: {obj.client_uid} - OLD SESSION FROM {address[0]} CLOSED, "
                                f"A NEWER SESSION IS ACTIVE: STATUS AND ADDRESS KEPT")

            try:
                # If this is a dynamic client, forget its ip address, but only if it has not come back within the
                # grace delay: after a short outage it is usually back with the same IP, and the other clients'
                # connectors resume by themselves.
                if current and obj.bool_dynamic_client:
                    obj_gone, token = obj, DYNAMIC_IP_FORGET.schedule(obj.client_uid)

                    def forget_if_not_back(obj_gone=obj_gone, token=token):
                        # Revérifié à l'échéance : une nouvelle session, authentifiée pendant que celle-ci mourait,
                        # a pu prendre la fiche après l'annulation de l'oubli (server_auth)
                        if DYNAMIC_IP_FORGET.should_forget(obj_gone.client_uid, token) and \
                                session_is_current(obj_gone, session):
                            server_log.info(f"CONTEXT: {obj_gone.client_uid} - NOT BACK AFTER {DefaultValues.DYNAMIC_IP_FORGET_GRACE} S, FORGETTING ITS IP")
                            server_forget_dynamic_client_ip(obj_gone, _config, dict_of_commands_for_network_clients)

                    timer = threading.Timer(DefaultValues.DYNAMIC_IP_FORGET_GRACE, forget_if_not_back)
                    timer.daemon = True
                    timer.start()

                # Updating the status
                # We don't want to overwrite a reason for failed authentication, so we overwrite only when the client was connected
                if current and session_is_current(obj, session) and "CONNECTED" in obj.status:  # revérifiée
                    _note_departure(obj.client_uid)
                    obj.status = "DISCONNECTED"
                    obj.status_since = datetime.now()

                # Reinitializing stats array so that the sparklines graphes does not appear in the webui
                if current:
                    obj.clear_system_stats()

                sckt.close()

            except Exception as e:
                server_log.error(
                    f"AN ERROR OCCURRED WHILE FREEING RESOURCE FOR THE CLIENT: {obj.client_uid}/{address[0]}")


class SSL_TCPServer(TCPServer):
    def __init__(self,
                 server_address,
                 RequestHandlerClass,
                 certfile,
                 keyfile,
                 bind_and_activate=True,
                 ssl_version=ssl.PROTOCOL_TLSv1):
        TCPServer.__init__(self, server_address, RequestHandlerClass, bind_and_activate)
        self.certfile = certfile
        self.keyfile = keyfile
        self.ssl_version = ssl_version  # conservé pour compatibilité, non utilisé (comme avant)
        # ssl.wrap_socket a été supprimé en Python 3.12 : contexte serveur équivalent
        # (même certificat et clé, aucune vérification du certificat client).
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self.context.verify_mode = ssl.CERT_NONE


    limiter = guard.ConnectionLimiter()

    def process_request(self, request, client_address):
        # Connexions simultanées limitées, au total et par adresse : au-delà, fermée aussitôt
        if not self.limiter.acquire(client_address[0]):
            server_log.warning(f"{client_address[0]}: TOO MANY CONNECTIONS, REFUSED")
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.limiter.release(client_address[0])

    def get_request(self):
        newsocket, fromaddr = self.socket.accept()
        # Timeout + keepalive: a client that vanished is detected instead of blocking its thread forever.
        set_tcp_ka(newsocket, server_log)
        # The TLS handshake is done in the client's own thread (Handler.handle): a client stalled in the
        # middle of it must not block the accept loop for every other client.
        connstream = self.context.wrap_socket(newsocket,
                                              server_side=True,
                                              do_handshake_on_connect=False)
        return connstream, fromaddr

    def get_config(self):
        return self._config

class SSLnThreadingTCPServer(ThreadingMixIn, SSL_TCPServer):
    # Make sure all the client are close when server is closed
    daemon_threads = True


#################################################################################
###  MESH SERVER SOCKET LISTENER
###  http://www.gevent.org/api/gevent.server.html
###  http://www.gevent.org/api/gevent.baseserver.html#gevent.baseserver.BaseServer
###  https://github.com/veryhappythings/gevent-ssl-example/blob/master/stateful_server.py
###  https://dadruid5.com/2018/07/30/running-a-gevent-streamserver-in-a-thread-for-maximum-control/#:~:text=StreamServer%20Gevent%20maintains%20a%20server%20through%20gevent.server.StreamServer.%20This,pool%20for%20controlling%20the%20number%20of%20connections%20created%3A
###  https://stackoverflow.com/questions/21631799/how-can-i-pass-parameters-to-a-requesthandler
#################################################################################
def server(_config, threads_n_processes, stop_thread, dict_by_node_generated_config, obj_stats, conn_db,
           dict_of_commands_for_network_clients, dict_of_clients, dict_of_client_pending_acceptance):
    global DYNAMIC_UIDS
    _SERVER_CONFIG['config'] = _config
    # Union: if this thread is restarted, the IPs of connected dynamic clients are already filled in _config
    DYNAMIC_UIDS |= dynamic_client_uids(_config)

    # iperf3 authentication: rsa keypair and user/password, kept across server restarts (otherwise every
    # client has to restart all its iperf3 after a server restart)
    def generate_iperf3_credentials():
        gen_rsa_iperf3(server_log, _config)
        gen_user_pass_iperf3(server_log, _config)
        return {"username": _config['SERVER']['IPERF3_USERNAME'], "password": _config['SERVER']['IPERF3_PASSWORD'],
                "private_pem": _config['SERVER']['RSA_KEY_LISTENERS'].decode(),
                "public_pem": _config['SERVER']['RSA_KEY_CONNECTORS'].decode()}

    creds = load_or_create(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], generate_iperf3_credentials)
    _config['SERVER']['IPERF3_USERNAME'] = creds['username']
    _config['SERVER']['IPERF3_PASSWORD'] = creds['password']
    _config['SERVER']['RSA_KEY_LISTENERS'] = creds['private_pem'].encode()
    _config['SERVER']['RSA_KEY_CONNECTORS'] = creds['public_pem'].encode()
    _config['SERVER']['IPERF3_PASSWORD_HASH'] = gen_iperf3_password_hash(_config['SERVER']['IPERF3_USERNAME'],
                                                                         _config['SERVER']['IPERF3_PASSWORD'])
    server_address = (_config['SERVER']['BIND_ADDRESS'], int(_config['SERVER']['SERVER_PORT']))

    # Avoid "Address already in use" when restarting server
    TCPServer.allow_reuse_address = True

    try:
        # Validating if we need to wrap the socket with legit cert or self-signed
        self_signed_flag = True
        if 'SERVER_X509_SELFSIGNED' in _config['SERVER']:
            if _config['SERVER']['SERVER_X509_SELFSIGNED'] == "NO":
                self_signed_flag = False
        if not self_signed_flag:
                server_log.debug(f"CONTROL CHANNEL SERVER SOCKET CREATED")
                tcp_server = SSLnThreadingTCPServer(server_address, Handler,
                                                    keyfile=_config['SERVER']['SERVER_X509_PRIVATE_KEY'],
                                                    certfile=_config['SERVER']['SERVER_X509_CERTIFICATE'],
                                                    bind_and_activate=True)

                server_log.debug(
                    f"BINDING CONTROL CHANNEL SERVER SSL SOCKET TO '{_config['SERVER']['BIND_ADDRESS']}:{_config['SERVER']['SERVER_PORT']}' SUCCESSFUL")
                server_log.debug(f"CONTROL CHANNEL SERVER SSL SOCKET LISTENING")
        else:

                server_log.debug(f"CONTROL CHANNEL SERVER SOCKET CREATED")
                tcp_server = SSLnThreadingTCPServer(server_address, Handler,
                                                    keyfile=os.path.join(
                                                        DefaultValues.DEFAULT_SERVER_X509_SELFSIGNED_DIRECTORY,
                                                        "private_key_server.pem"),
                                                    certfile=os.path.join(
                                                        DefaultValues.DEFAULT_SERVER_X509_SELFSIGNED_DIRECTORY,
                                                        "certificate_server.pem"), bind_and_activate=True)

                server_log.debug(
                    f"BINDING CONTROL CHANNEL SERVER SSL SOCKET TO '{_config['SERVER']['BIND_ADDRESS']}:{_config['SERVER']['SERVER_PORT']}' SUCCESSFUL")
                server_log.debug(f"CONTROL CHANNEL SERVER SSL SOCKET LISTENING")

        tcp_server.dict_by_node_generated_config = dict_by_node_generated_config
        tcp_server.conn_db = conn_db
        tcp_server.dict_of_commands_for_network_clients = dict_of_commands_for_network_clients
        tcp_server.dict_of_clients = dict_of_clients
        tcp_server.dict_of_client_pending_acceptance = dict_of_client_pending_acceptance
        tcp_server._config = _config
        tcp_server.threads_n_processes = threads_n_processes
        tcp_server.serve_forever()

    except OSError as msg:
        server_log.error(
            f"UNABLE TO START SERVER ON '{_config['SERVER']['BIND_ADDRESS']}:{_config['SERVER']['SERVER_PORT']}' : {msg}")
        sys.exit()

    except Exception as exc:
        server_log.error(f"server:{type(exc).__name__}:{exc}", exc_info=True)
        print(traceback.format_exc())
        sys.exit()


def set_tcp_ka(sckt, log, timeout_s=None):
    sckt.settimeout(DefaultValues.CONTROL_CHANNEL_TIMEOUT if timeout_s is None else timeout_s)
    """
    Setting socket parameters
    SO_KEEPALIVE: activate keepalive
    TCP_KEEPCNT, Kernel 2.4 : overrides tcp_keepalive_probes
        Gets or sets the number of TCP keep alive probes that will be sent before the connection is terminated. It is illegal to set TCP_KEEPCNT to a value greater than 255. (Starting with Windows 10, version 1703.)
    TCP_KEEPIDLE, Kernel 2.4 : overrides tcp_keepalive_time
        Gets or sets the number of seconds a TCP connection will remain idle before keepalive probes are sent to the remote. (This option is available starting with Windows 10, version 1709.)
    TCP_KEEPINTVL, Kernel 2.4 : overrides tcp_keepalive_intvl
        Gets or sets the number of seconds a TCP connection will wait for a keepalive response before sending another keepalive probe. (This option is available starting with Windows 10, version 1709.)
    SIO_KEEPALIVE_VALS: WINDOWS ONLY
        enables or disables the per-connection setting of the TCP keep-alive option which specifies the TCP keep-alive timeout and interval.
        onoff;
        keepalivetime;
        keepaliveinterval;

    TCP_USER_TIMEOUT (rfc5482), Kernel 2.6.37 :

    https://man7.org/linux/man-pages/man7/tcp.7.html

    """

    # SO_TIMEOUT

    # Platform independent SO_KEEPALIVE
    keepalive_before = sckt.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
    sckt.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    keepalive_after = sckt.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
    log.debug(f"ENABLING SO_KEEPALIVE ON SOCKET. FROM '{keepalive_before}' to '{keepalive_after}'")

    # # Platform independent TCP_NODELAY
    # nodelay_before = sckt.getsockopt(socket.SOL_SOCKET, socket.TCP_NODELAY)
    # sckt.setsockopt(socket.SOL_SOCKET, socket.TCP_NODELAY, 1)
    # nodelay_after = sckt.getsockopt(socket.SOL_SOCKET, socket.TCP_NODELAY)
    # log.debug(f"ENABLING TCP_NODELAY ON SOCKET. FROM '{nodelay_before}' to '{nodelay_after}'")

    platform = sys.platform

    """
    The following values start the keepalive after 1 second (ka_after_idle_sec) of idleness,
    then sends a keepalive ping once every 2 seconds (ka_interval_sec),
    and closes the connection after 5 failed ping (ka_max_fails), or 10 seconds"
    """
    ka_after_idle_sec = 1
    ka_interval_sec = 2
    ka_max_fails = 5
    # Unacknowledged data for longer than this (ms) closes the connection: keepalive alone never fires
    # because the client always has data in flight.
    tcp_user_timeout = DefaultValues.CONTROL_CHANNEL_TIMEOUT * 1000

    if platform == "linux":
        ka_after_idle_sec_before = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE)
        ka_interval_sec_before = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL)
        ka_max_fails_before = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT)
        tcp_user_timeout_before = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)

        sckt.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, ka_after_idle_sec)
        sckt.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, ka_interval_sec)
        sckt.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, ka_max_fails)
        sckt.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, tcp_user_timeout)

        ka_after_idle_sec_after = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE)
        ka_interval_sec_after = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL)
        ka_max_fails_after = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT)
        tcp_user_timeout_after = sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)

        log.debug(
            f"MODIFYING TCP_USER_TIMEOUT ON SOCKET FROM '{tcp_user_timeout_before}' to '{tcp_user_timeout_after}'")
        log.debug(f"MODIFYING TCP_KEEPIDLE ON SOCKET FROM '{ka_after_idle_sec_before}' to '{ka_after_idle_sec_after}'")
        log.debug(f"MODIFYING TCP_KEEPINTVL ON SOCKET FROM '{ka_interval_sec_before}' to '{ka_interval_sec_after}'")
        log.debug(f"MODIFYING TCP_KEEPCNT ON SOCKET FROM '{ka_max_fails_before}' to '{ka_max_fails_after}'")

    # TODO
    elif platform == "darwin":
        pass
        # TCP_CONNECTIONTIMEOUT
        # TCP_RXT_CONNDROPTIME
        #     sends a keepalive ping once every 3 seconds (interval_sec)
        #     """
        #     # scraped from /usr/include, not exported by python's socket module
        #     TCP_KEEPALIVE = 0x10
        #     sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        #     sock.setsockopt(socket.IPPROTO_TCP, TCP_KEEPALIVE, interval_sec)

    elif platform == "win32":
        # Enable TCP socket keepalive with (on/off, keep alive time, keep alive interval)
        log.debug(f"MODIFYING TCP SOCKET PARAMETERS FOR WIN32.")
        log.debug(
            f"BEFORE: TCP_KEEPIDLE --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE)}, TCP_KEEPINTVL --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL)}, TCP_KEEPCNT --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT)}")
        sckt.ioctl(socket.SIO_KEEPALIVE_VALS, (1, ka_after_idle_sec * 1000, ka_interval_sec * 1000))
        log.debug(
            f"AFTER: TCP_KEEPIDLE --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE)}, TCP_KEEPINTVL --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL)}, TCP_KEEPCNT --> {sckt.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT)}")





def update_config(data, _config):
    # Updating config (LISTENERS AND CONNECTORS)
    new_config = {'LISTENERS': data['PAYLOAD']['LISTENERS'], 'CONNECTORS': data['PAYLOAD']['CONNECTORS']}

    # Updating CLIENT and GLOBAL config (must be careful, there is already config in this clause)
    _config['CLIENT']['IPERF3_USERNAME'] = data['PAYLOAD']['CLIENT']['IPERF3_USERNAME']
    _config['CLIENT']['IPERF3_PASSWORD'] = data['PAYLOAD']['CLIENT']['IPERF3_PASSWORD']
    _config['CLIENT']['IPERF3_HASH'] = data['PAYLOAD']['CLIENT']['IPERF3_PASSWORD_HASH']
    _config['GLOBAL']['IPERF3_TIME_SKEW_THRESHOLD'] = data['PAYLOAD']['GLOBAL']['IPERF3_TIME_SKEW_THRESHOLD']
    if data['PAYLOAD']['GLOBAL'].get('IPERF3_CONNECT_TIMEOUT'):  # absent : serveur d'une version antérieure
        _config['GLOBAL']['IPERF3_CONNECT_TIMEOUT'] = data['PAYLOAD']['GLOBAL']['IPERF3_CONNECT_TIMEOUT']
    for key in ('LATENCY', 'LATENCY_PORT'):  # mesure de la latence (TWAMP-Light), réglée par le serveur
        if key in data['PAYLOAD']['GLOBAL']:
            _config['GLOBAL'][key] = data['PAYLOAD']['GLOBAL'][key]
    # Journaux transmis au serveur, à partir du niveau qu'il demande (absent : serveur d'une version antérieure)
    if data['PAYLOAD']['GLOBAL'].get('LOG_FORWARD_LEVEL'):
        st_log_forward.install(data['PAYLOAD']['GLOBAL']['LOG_FORWARD_LEVEL'])
    _config.update(new_config)


def save_credentials(data, _config):
    write_private_atomic(os.path.join(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'private_key_iperf_client.pem'),
                         data['PAYLOAD']['CLIENT']['RSA_KEY_LISTENERS'].encode())

    # Atomique : le fichier était vidé avant d'encoder la nouvelle clé (échec = clé publique perdue)
    write_private_atomic(os.path.join(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'public_key_iperf_client.pem'),
                         data['PAYLOAD']['CLIENT']['RSA_KEY_CONNECTORS'].encode())

    try:
        write_private_atomic(os.path.join(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'credentials.csv'),
                             _config['CLIENT']['IPERF3_USERNAME'] + "," + _config['CLIENT']['IPERF3_HASH'])

    except Exception as exc:
        server_log.error(
            f"server(): AN ERROR OCCURED WHILE WRITING IPERF3 CREDENTIALS")


def is_valid_server_client(_config, uid, socket):
    for server_client in _config.get('SERVER_CLIENT', []):
        if server_client['UID'] == uid:
            return True
    return False
