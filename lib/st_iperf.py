from lib.st_global import DefaultValues
from lib.st_crypto import *
from lib.st_conf_validation import is_port_available, validate_ipv4
from lib.st_global import DefaultValues
from lib.st_process_and_thread import thread_read_log, thread_udp_hole, get_obj_process_n_thread, _discard
import subprocess
import sys
import logging
import os
import time
from datetime import datetime
import psutil
import warnings
import socket
import shlex

from cryptography.utils import CryptographyDeprecationWarning
warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

from lib import st_nat  # noqa: E402  (socket et struct seulement)

iperf3_connectors_log = logging.getLogger("syntraf." + "lib.st_iperf3_connectors")
iperf3_listeners_log = logging.getLogger("syntraf." + "lib.st_iperf3_listeners")


# ---------------------------------------------------------------------------- options de l'iperf3 installé
# La branche « keepalive » d'iperf3 (recommandée) a --cntl-ka ; un iperf3 officiel (Windows, distributions Linux)
# ne l'a pas, et un iperf3 compilé sans OpenSSL n'a pas l'authentification RSA. Passer une option inconnue fait
# échouer chaque flux : on lit une fois ce que l'iperf3 connaît.
FULL_FEATURES = frozenset({"cntl-ka", "auth"})
_FEATURES = {}


def parse_iperf3_features(help_text):
    features = set()
    if "--cntl-ka" in help_text:
        features.add("cntl-ka")
    if "--rsa-public-key-path" in help_text and "--authorized-users-path" in help_text:
        features.add("auth")
    if "--json-stream" in help_text:
        features.add("json-stream")
    return features


def iperf3_features(binary):
    """Options de cet iperf3 (lues dans son --help, une fois). Illisible : toutes supposées présentes."""
    if binary not in _FEATURES:
        try:
            out = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=10,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            text = (out.stdout or "") + (out.stderr or "")
        except (OSError, subprocess.SubprocessError, ValueError):
            text = ""
        features = parse_iperf3_features(text) if "Usage" in text or "usage" in text else set(FULL_FEATURES)
        _FEATURES[binary] = features
        if "cntl-ka" not in features:
            iperf3_connectors_log.warning(
                f"IPERF3 '{binary}' HAS NO --cntl-ka (NOT THE KEEPALIVE BRANCH): CONTROL CONNECTION KEEPALIVE "
                f"DISABLED, A NAT OR FIREWALL MAY CLOSE AN IDLE IPERF3 CONTROL CONNECTION")
        if "auth" not in features:
            iperf3_connectors_log.warning(
                f"IPERF3 '{binary}' HAS NO RSA AUTHENTICATION (BUILT WITHOUT OPENSSL): IT CANNOT TAKE PART IN "
                f"FLOWS WHEN IPERF3 AUTHENTICATION IS ENABLED")
    return _FEATURES[binary]


def connect_timeout_ms(config):
    """--connect-timeout d'iperf3 (ms), depuis GLOBAL.IPERF3_CONNECT_TIMEOUT (secondes, transmis par le serveur)."""
    value = str(config.get('GLOBAL', {}).get('IPERF3_CONNECT_TIMEOUT', "") or "").strip()
    seconds = int(value) if value.isdigit() and 1 <= int(value) <= 60 else int(DefaultValues.DEFAULT_IPERF3_CONNECT_TIMEOUT)
    return str(seconds * 1000)


def output_args(binary):
    """Sortie d'iperf3 : JSON ligne par ligne (--json-stream, iperf3 ≥ 3.17) si connu, sinon texte horodaté."""
    if "json-stream" in iperf3_features(binary):
        return ["--json-stream"]
    return ["-f", "k", "--timestamps='%F %T '"]


def keepalive_args(binary):
    """--cntl-ka : keepalive de la connexion de contrôle (KEEPIDLE/KEEPINTV/KEEPCNT), si cet iperf3 le connaît."""
    return ["--cntl-ka=10/1/5"] if "cntl-ka" in iperf3_features(binary) else []
HIGH_PRIORITY_CLASS = 0x00000080


# Client derrière un NAT (connecteur bidirectionnel) : le flux de retour arrive sur un port UDP que ce client a ouvert
# en sortie. Un datagramme vide envoyé depuis ce port vers le pair, toutes les KEEPALIVE_INTERVAL_S, garde la
# correspondance NAT ouverte (voir lib/st_nat.py). Avant : la boucle tournait sans rien envoyer (scapy commenté).
def udp_hole_punch(dst_ip, dst_port, iperf3_connector_obj_pnt, connector_key, threads_n_processes, exit_boolean):
    from lib import st_nat

    curr_thread = get_obj_process_n_thread(threads_n_processes, "UDP_HOLE", connector_key)
    curr_thread.packet_sent = 0
    curr_thread.pid = curr_thread.thread_obj.native_id

    # iperf3 démarré, puis port du flux de retour lu dans sa sortie (thread READ_LOG)
    while iperf3_connector_obj_pnt.subproc is None or not iperf3_connector_obj_pnt.bidir_src_port:
        if exit_boolean[0]:
            return
        time.sleep(1)
    iperf3_pid = iperf3_connector_obj_pnt.subproc.pid

    try:
        dst_ip = socket.gethostbyname(dst_ip)
    except OSError as exc:
        iperf3_connectors_log.error(f"UDP_HOLE FOR {connector_key}: CANNOT RESOLVE {dst_ip}: {exc}")
        return

    warned = False
    while not exit_boolean[0]:
        src_port = iperf3_connector_obj_pnt.bidir_src_port
        if not src_port:
            break  # iperf3 redémarre : un nouveau fil sera lancé avec lui
        try:
            st_nat.send_keepalive(iperf3_connector_obj_pnt.bidir_local_addr, src_port, dst_ip, dst_port)
            if warned:  # rétabli (par exemple après une coupure qui rejetait le trafic sortant)
                iperf3_connectors_log.warning(f"NAT KEEPALIVE FOR {connector_key} WORKS AGAIN")
                warned = False
            curr_thread.packet_sent += 1
            curr_thread.last_activity = datetime.now()
            iperf3_connectors_log.debug(f"NAT KEEPALIVE {connector_key}: {src_port} -> {dst_ip}:{dst_port}")
        except OSError as exc:
            if not warned:  # pas de socket brute (Windows, pas de CAP_NET_RAW) : le flux continu suffit souvent
                iperf3_connectors_log.warning(f"NAT KEEPALIVE UNAVAILABLE FOR {connector_key}: {exc}. THE RETURN STREAM "
                                              f"RELIES ON THE NAT KEEPING THE MAPPING WHILE TRAFFIC FLOWS IN")
                warned = True
        for _ in range(st_nat.KEEPALIVE_INTERVAL_S):
            if exit_boolean[0]:
                return
            time.sleep(1)

    iperf3_connectors_log.info(f"UDP_HOLE FOR {connector_key}, IPERF3 PROCESS ID: '{iperf3_pid}' TERMINATED")


def _abandoned(config, connector_key, flow):
    """Le connecteur a été fermé par NEWCONFIG, ou n'est plus dans la configuration, depuis que la surveillance l'a
    décidé : le lancement (hors EDGES_LOCK) ne doit plus avoir lieu."""
    return getattr(flow, "closing", False) or connector_key not in (config.get('CONNECTORS') or {})


def _stop_udp_hole(connector_key, threads_n_processes):
    """Arrête le fil de NAT keepalive d'un connecteur dont le lancement est abandonné."""
    for thr in list(threads_n_processes):
        if thr.syntraf_instance_type == "UDP_HOLE" and thr.name == connector_key:
            thr.exit_boolean[0] = True
            _discard(threads_n_processes, thr)


#################################################################################
### START AN IPERF3 CLIENT AS CHILD PROCESS
#################################################################################
def iperf3_client(config, connector_key, connector_value, threads_n_processes):
    try:
        iperf3_obj_proc_n_thread = get_obj_process_n_thread(threads_n_processes, "CONNECTOR", connector_key)
        if iperf3_obj_proc_n_thread is None:  # retiré (NEWCONFIG) avant le lancement : rien à lancer
            return
        if _abandoned(config, connector_key, iperf3_obj_proc_n_thread):
            return
        # Lue une seule fois : le lancement se fait hors EDGES_LOCK et NEWCONFIG peut remplacer CONNECTORS entre-temps
        # (KeyError journalisée en ERROR) ; l'abandon est revérifié avant le Popen.
        edge = (config.get('CONNECTORS') or {}).get(connector_key)
        if edge is None:
            _stop_udp_hole(connector_key, threads_n_processes)
            return

        # Le mot de passe va dans l'environnement du seul iperf3 : os.environ, modifié, serait hérité par tous les
        # sous-processus de la sonde (traceroute, tests TCP...)
        env_var = dict(os.environ, IPERF3_PASSWORD=config['CLIENT']['IPERF3_PASSWORD'])
        # print(_config['CLIENT']['IPERF3_PASSWORD'])
        # DEBUG
        # subprocess.call(shlex.split("echo %IPERF3_PASSWORD%"), shell=True, env=env_var)

        if edge['BIDIR']:
            bidir_arg = "--bidir"
            iperf3_connectors_log.debug(f"{connector_key} - BIDIRECTIONAL MODE ACTIVATED")
        else:
            bidir_arg = ""

        # Une seule tentative : cette fonction tourne dans la boucle de surveillance, que rien ne doit figer (une
        # destination qui ne se résout pas, ou qui n'est pas IPv4, bouclait ici sans fin ni message pour tous les flux).
        # Sans processus lancé, le prochain tour de surveillance réessaie.
        destination = edge['DESTINATION_ADDRESS']
        try:
            ip_address = socket.gethostbyname(destination)
        except OSError as exc:  # gaierror : EAI_AGAIN (échec temporaire) ou nom inconnu / adresse non IPv4
            iperf3_connectors_log.error(f"IPERF3 CLIENT FOR CONNECTOR '{connector_key}' NOT STARTED: CANNOT RESOLVE "
                                        f"'{destination}': {exc}. RETRYING AT THE NEXT WATCHDOG PASS")
            return
        if not validate_ipv4(ip_address):
            iperf3_connectors_log.error(f"IPERF3 CLIENT FOR CONNECTOR '{connector_key}' NOT STARTED: '{destination}' "
                                        f"RESOLVES TO '{ip_address}', NOT AN IPV4 ADDRESS")
            return

        args = []
        args.append(config['GLOBAL']['IPERF3_BINARY_PATH'])
        args.append("-u")
        args.extend(["-l", edge['PACKET_SIZE']])
        args.extend(["-c", ip_address])
        args.extend(["-t", "0"])
        args.extend(["-b", edge['BANDWIDTH']])
        args.append("--udp-counters-64bit")
        args.extend(["--connect-timeout=" + connect_timeout_ms(config)])
        args.extend(["--dscp", edge['DSCP']])
        args.extend(["--pacing-timer", str(edge['PACKET_PACING'])])
        args.extend(socket_buffer_args(edge))  # tampon UDP réglé par le mesh group (-w, appliqué aux deux bouts)
        args.extend(["-p", str(edge['PORT'])])
        args.extend(output_args(config['GLOBAL']['IPERF3_BINARY_PATH']))
        args.extend([a for a in (bidir_arg, "--forceflush") if a])  # pas d'argument vide sans --bidir

        ''' 
        --cntl-ka[=#/#/#] use control connection TCP keepalive - KEEPIDLE/KEEPINTV/KEEPCNT
        control connection Keepalive period should be larger than retry period (interval * count) 
        TCP_KEEPIDLE = Interval of Keepalive
        TCP_KEEPINTV = Interval of Retry
        TCP_KEEPCNT = Drop connection after that amount of lost keepalive
        '''
        args.extend(keepalive_args(config['GLOBAL']['IPERF3_BINARY_PATH']))

        if config['GLOBAL']['IPERF3_AUTH']:
            args.append("--username")
            args.append(config['CLIENT']['IPERF3_USERNAME'])
            args.append("--rsa-public-key-path")
            args.append(os.path.join(config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'public_key_iperf_client.pem'))

        #if config['CONNECTORS'][connector_key]['BIDIR']:
        #    args.append("--rcv-timeout")
        #    args.append(DefaultValues.DEFAULT_IPERF3_RCV_TIMEOUT)

        args = [str(a) for a in args]  # un serveur plus ancien envoie des entiers (PACKET_SIZE, BANDWIDTH, DSCP)
        arguments = " "
        arguments = arguments.join(args)
        # iperf3_listeners_log.error(arguments)

        #print(_config['CLIENT']['IPERF3_PASSWORD'])

        if st_nat.keepalive_wanted(edge):
            # Maintien NAT du flux de retour, seulement si le serveur le demande (éteint par défaut : lib/st_nat.py)
            thread_udp_hole(config, connector_key, connector_value, threads_n_processes, iperf3_obj_proc_n_thread)
            time.sleep(2)

        # Appelée hors EDGES_LOCK (voir launch_iperf3_client) : NEWCONFIG a pu retirer ce connecteur pendant l'attente
        # ci-dessus. Il peut encore le retirer entre ce test et le Popen : adopt() tue alors le processus.
        if _abandoned(config, connector_key, iperf3_obj_proc_n_thread):
            _stop_udp_hole(connector_key, threads_n_processes)
            iperf3_connectors_log.warning(f"IPERF3 CLIENT FOR CONNECTOR '{connector_key}' NOT STARTED: THE CONNECTOR "
                                          f"WAS REMOVED BY A NEW CONFIGURATION WHILE IT STARTED")
            return

        p = subprocess.Popen(args, close_fds=True, stderr=subprocess.PIPE, stdout=subprocess.PIPE, stdin=None, text=True, env=env_var, bufsize=1,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if not iperf3_obj_proc_n_thread.adopt(p):  # NEWCONFIG a retiré ce connecteur pendant le lancement
            iperf3_connectors_log.warning(f"IPERF3 CLIENT FOR CONNECTOR '{connector_key}' STOPPED AT ONCE: THE "
                                          f"CONNECTOR WAS REMOVED BY A NEW CONFIGURATION WHILE IT STARTED")
            return

        if p.poll() is None:
            iperf3_connectors_log.warning(f"IPERF3 CLIENT FOR CONNECTOR '{connector_key}' STARTED WITH SERVER {edge['DESTINATION_ADDRESS']}:{edge['PORT']} {arguments}")
        else:
            last_breath = p.communicate()[1]

            explanation = "UNKNOWN"
            if "unable to connect to server: No route to host" in last_breath:
                explanation = "CLIENT FIREWALL"
            iperf3_connectors_log.error(f"UNABLE TO START IPERF3 CLIENT FOR CONNECTOR '{connector_key}' : IPERF3 LAST BREATH : {last_breath}")
            iperf3_connectors_log.error(f"PROBABLE EXPLANATION: {explanation}")
            iperf3_connectors_log.error(f"IPERF3 CLIENT FOR {connector_key} TERMINATED")

    except Exception as exc:
        iperf3_connectors_log.error(f"iperf_client:{type(exc).__name__}:{exc}", exc_info=True)


def socket_buffer_args(edge):
    """["-w", tampon] si le connecteur en a un valide (revérifié par la sonde : la valeur devient un argument)."""
    from lib.st_conf_validation import validate_socket_buffer
    value = (edge or {}).get('SOCKET_BUFFER')
    return ["-w", value] if isinstance(value, str) and validate_socket_buffer(value) else []


def listener_bind_args(bind_address, local_addresses):
    """["-B", adresse] pour lier « iperf3 -s » à l'adresse par laquelle le pair joint cette sonde (le serveur la donne,
    lib/st_addresses.listener_bind) : ses réponses UDP partent alors par elle, pas par la route préférée (sonde à deux
    interfaces, W34650). Seulement si le poste a encore cette adresse : -B refuse toute autre adresse, et une adresse
    absente (portable qui a changé de réseau) ferait échouer iperf3. Sinon, 0.0.0.0 comme avant."""
    address = str(bind_address or "").strip()
    if not address or address == "0.0.0.0" or address not in local_addresses:
        return []
    return ["-B", address]


def _local_addresses():
    from lib import st_addresses
    return {a["address"] for a in st_addresses.local_interfaces()}


#################################################################################
### START AN IPERF3 SERVER AS CHILD PROCESS
#################################################################################
def iperf3_server(config, listener_key, listener_value, threads_n_processes):
    iperf3_obj_proc_n_thread = get_obj_process_n_thread(threads_n_processes, "LISTENER", listener_key)
    if iperf3_obj_proc_n_thread is None:  # retiré (NEWCONFIG) avant le lancement : rien à lancer
        return

    iperf3_listeners_log.debug(config['LISTENERS'][listener_key]['BIND_ADDRESS'])

    #if is_port_available(config['LISTENERS'][listener_key]['BIND_ADDRESS'], str(config['LISTENERS'][listener_key]['PORT'])):
    try:
        args = []
        args.append(config['GLOBAL']['IPERF3_BINARY_PATH'])
        args.append("-s")
        args.extend(["-i", config['LISTENERS'][listener_key]['INTERVAL']])
        args.append("--forceflush")
        args.extend(["--idle-timeout", DefaultValues.DEFAULT_IPERF3_SERVER_IDLE_TIMEOUT])
        args.extend(["--rcv-timeout", DefaultValues.DEFAULT_IPERF3_RCV_TIMEOUT])
        args.append("--one-off")
        args.extend(["-p", str(config['LISTENERS'][listener_key]['PORT'])])
        args.extend(listener_bind_args(config['LISTENERS'][listener_key].get('BIND_ADDRESS'), _local_addresses()))
        args.extend(output_args(config['GLOBAL']['IPERF3_BINARY_PATH']))

        ''' 
        --cntl-ka[=#/#/#] use control connection TCP keepalive - KEEPIDLE/KEEPINTV/KEEPCNT
        control connection Keepalive period should be larger than retry period (interval * count) 
        TCP_KEEPIDLE = Interval of Keepalive
        TCP_KEEPINTV = Interval of Retry
        TCP_KEEPCNT = Drop connection after that amount of lost keepalive
        '''
        args.extend(keepalive_args(config['GLOBAL']['IPERF3_BINARY_PATH']))

        if config['GLOBAL']['IPERF3_AUTH']:
            args.append("--rsa-private-key-path")
            args.append(os.path.join(config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'private_key_iperf_client.pem'))
            args.append("--authorized-users-path")
            args.append(os.path.join(config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], 'credentials.csv'))
            args.append("--time-skew-threshold")
            args.append(config['GLOBAL']['IPERF3_TIME_SKEW_THRESHOLD'])

        args = [str(a) for a in args]
        arguments = " "
        arguments = arguments.join(args)
        # iperf3_listeners_log.error(arguments)

        p = subprocess.Popen(args, close_fds=True, stderr=subprocess.PIPE, stdout=subprocess.PIPE, stdin=None, text=True, bufsize=1,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if not iperf3_obj_proc_n_thread.adopt(p):  # NEWCONFIG a retiré ce listener pendant le lancement
            iperf3_listeners_log.warning(f"IPERF3 SERVER FOR LISTENER '{listener_key}' STOPPED AT ONCE: THE "
                                         f"LISTENER WAS REMOVED BY A NEW CONFIGURATION WHILE IT STARTED")
            return

        if p.poll() is None:
            iperf3_listeners_log.warning(f"IPERF3 SERVER FOR LISTENER '{listener_key}' STARTED ON PORT {config['LISTENERS'][listener_key]['PORT']}")
            return p
        else:
            last_breath = p.communicate()[1]
            iperf3_listeners_log.error(f"UNABLE TO START IPERF3 SERVER FOR LISTENER '{listener_key}' : IPERF3 LAST BREATH : {last_breath}")

    except Exception as exc:
        iperf3_listeners_log.error(f"iperf_server:{type(exc).__name__}:{exc}", exc_info=True)
    # else:
    #     iperf3_listeners_log.error(f"iperf_server: port unavailable")
    #     sys.exit()

