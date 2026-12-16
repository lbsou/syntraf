#!/usr/bin/env python3
########################################
# Version 2023-02-16
# Louis-Berthier Soullière
# shadow131@hotmail.com
# Indentation of 4 spaces
########################################

# Démarrage supervisé (mise à jour à distance) : le processus lancé par le service ne fait que démarrer la version
# courante (installation en place, ou release installée dans releases/) et revenir à la précédente si une nouvelle
# version ne rejoint pas le serveur. Avant tout autre import : une release défectueuse ne doit pas l'empêcher.
# SYNTRAF_NO_SUPERVISOR=1 lance SYNTRAF directement (débogage).
if __name__ == "__main__":
    import os as _os
    import sys as _sys
    # pythonw.exe (sonde installée sans droits admin) : ni stdout ni stderr, et toute écriture console lèverait
    # AttributeError (print_sys à l'arrêt) ; le superviseur lance l'enfant avec le même interpréteur. La sortie va
    # dans <journaux>/console.log (-l), comme celle du lanceur syntraf-user.pyw : une trace de plantage reste lisible.
    if _sys.stdout is None or _sys.stderr is None:
        _args = _sys.argv[1:]
        _logs = _args[_args.index("-l") + 1] if "-l" in _args[:-1] else None
        try:
            _console = open(_os.path.join(_logs, "console.log"), "a", encoding="utf-8", buffering=1)
        except (OSError, TypeError):
            _console = open(_os.devnull, "w", encoding="utf-8")
        _sys.stdout = _sys.stdout or _console
        _sys.stderr = _sys.stderr or _console
    if not _os.environ.get("SYNTRAF_SUPERVISED") and _os.environ.get("SYNTRAF_NO_SUPERVISOR") != "1":
        _base = _os.path.dirname(_os.path.abspath(__file__))
        _sys.path.insert(0, _base)
        from lib import st_updater as _st_updater
        _sys.exit(_st_updater.supervise(_base, _sys.argv[1:]))

# SYNTRAF GLOBAL IMPORT
from lib.st_global import DefaultValues, CompilationOptions
# from lib.st_class_winsvc import SMWinservice

# BUILTIN IMPORT
import sys
import argparse
import atexit
from lib.st_latency import udp_server, udp_client


def tabulate(rows, tablefmt=None):
    """Tableau texte aligné (fichiers d'état sous proc/), comme le format « simple » de l'ancien paquet tabulate."""
    rows = [["" if c is None else str(c) for c in row] for row in rows]
    if not rows:
        return ""
    widths = [max((len(r[i]) for r in rows if i < len(r)), default=0) for i in range(max(map(len, rows)))]
    rule = "  ".join("-" * w for w in widths)
    body = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]
    return "\n".join([rule] + body + [rule]) + "\n"
import threading
import logging
import os
import time
from copy import deepcopy
import json
from lib.st_latency import tcp_ping

try:
    # SYNTRAF modules
    # from lib.st_mesh import *
    # from lib.st_global import *
    from lib.st_logging import *
    # from lib.st_conf_validation import *
    # from lib.st_iperf import *
    from lib.st_clean_close import *
    from lib.st_process_and_thread import *
    from lib.st_system_stats import system_stats

except Exception as exc:
    print("MISSING MODULE: " + str(exc))
    sys.exit(1)  # release incomplète : un plantage, que le superviseur compte (B233)

log = logging.getLogger("syntraf")


#################################################################################
### MAIN
#################################################################################
def run():
    # ready to forward TERM, INT and BREAK to handler
    signal_handler_init()
    if os.environ.get("SYNTRAF_SUPERVISED"):
        # Arrêt demandé par le superviseur par un fichier (service Windows sans console : pas de CTRL_BREAK)
        from lib import st_updater
        st_updater.start_stop_watcher()

    # READING ARGUMENTS
    parser = argparse.ArgumentParser()
    parser.add_argument('-c', "--config_file", action='store', dest='config_file',
                        help='You  must provide the path of a SYNTRAF config file', required=True)
    parser.add_argument('-l', "--log-dir", action='store', dest='log_dir',
                        help='You  must provide a directory for logging', required=True)
    # parser.add_argument('-r', "--reload", action='store_true',
    #                     help='Trigger the reload of configuration on already running SYNTRAF instance', required=False)
    parser.add_argument('-v', action='version', version=f'%(prog)s {DefaultValues.SYNTRAF_VERSION}')
    cli_parameters = parser.parse_args()

    # creating pid file var
    pid_file_path = DefaultValues.SYNTRAF_PID_FILE
    pid_file = pathlib.Path(pid_file_path)

    is_dir_create_on_fail(cli_parameters.log_dir, "LOG_DIR", False)

    print(f"SYNTRAF v{DefaultValues.SYNTRAF_VERSION}")

    '''
    At startup : 
        If pid file exist it's either because syntraf is already running or it did not clause gracefully
            check if process id exist with correct name, if it's the case, exit the starting syntraf instance, as only one instance can run at the same time.
            if it does not exist, syntraf has previously crashed, we need to remove the pid file, create a new one and start syntraf
            
    At shutdown :
        remove the pid file
        
    Reload flag :
        Running syntraf instance regularly check for the presence of his pid file. If the content is changed for "reload", it means someone asked for a reload. : syntraf.py -r
    '''
    try:
        if pid_file.is_file():
            # If syntraf is already running, exit
            try:
                with open(pid_file_path, 'r') as f:
                    pid = int(f.readline())
            except (OSError, ValueError):  # vide ou tronqué (arrêt brutal pendant son écriture) : périmé (B229)
                pid = None
            if pid is not None and check_pid(pid):
                print("ERROR: THIS SYNTRAF INSTANCE IS ALREADY RUNNING.")
                from lib.st_updater import EXIT_RETRY_LATER
                sys.exit(EXIT_RETRY_LATER)  # pas un arrêt voulu : le superviseur réessaiera plus tard (B229)
            else:
                print("WARNING: ON PREVIOUS RUN, SYNTRAF WAS UNABLE TO SHUTDOWN GRACEFULLY.")
    except Exception as exc:
        log.error(f"ERROR: UNABLE TO VALIDATE IF SYNTRAF IS ALREADY RUNNING.")
        log.error(exc)
        from lib.st_updater import EXIT_RETRY_LATER
        sys.exit(EXIT_RETRY_LATER)

    # Initializing logs before config validation
    from lib.st_updater import EXIT_RETRY_LATER  # configuration illisible ou invalide : réessayée plus tard (B233)
    bool_config_valid, config = read_conf(cli_parameters.config_file)
    if not bool_config_valid:
        log.error(f"CONFIGURATION VALIDATION FAILED")
        sys.exit(EXIT_RETRY_LATER)
    if CompilationOptions.client_only and "SERVER" in config:
        from lib.st_global import missing_server_parts
        message = (f"THIS IS A SYNTRAF CLIENT PACKAGE (MISSING: {', '.join(missing_server_parts())}): IT CANNOT RUN A "
                   f"SERVER CONFIGURATION. FOR THE SERVER, INSTALL THE FULL SYNTRAF FROM ITS REPOSITORY AND "
                   f"requirements_server.txt.")
        print("ERROR: " + message, file=sys.stderr)
        log.error(message)
        from lib.st_updater import EXIT_CONFIG
        sys.exit(EXIT_CONFIG)  # arrêt voulu : le superviseur ne le relance pas comme un plantage
    validate_purge_logs(config)
    log_init(cli_parameters, config)
    # Exception non rattrapée (fil ou processus) : sa trace dans le journal, pas seulement sur stderr (B226)
    from lib.st_logging import log_uncaught_exceptions
    log_uncaught_exceptions(log)

    # HANDLER TO OUTPUT CRITICAL ONLY TO STDOUT
    ch = logging.StreamHandler()
    ch.setLevel(logging.CRITICAL)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    ch.setFormatter(formatter)
    log.addHandler(ch)

    # Validation of configuration
    bool_config_valid, config, _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map = validate_config(
        cli_parameters)

    if bool_config_valid: config['GLOBAL']['LOGDIR'] = cli_parameters.log_dir
    if bool_config_valid:
        # Fichiers secrets d'une installation antérieure (écrits avec les droits par défaut) : ramenés à 0600
        from lib import st_files
        tightened = st_files.tighten(st_files.private_paths(config, cli_parameters.config_file))
        if tightened:
            log.warning(f"PERMISSIONS OF {len(tightened)} SECRET FILE(S) RESTRICTED TO THEIR OWNER (0600)")
    if bool_config_valid and "CLIENT" in config and os.environ.get("SYNTRAF_SUPERVISED"):
        # Les iperf3 ne survivent pas à SYNTRAF (Windows : job object), et ceux laissés par une instance précédente
        # (version sans cette protection, plantage) sont arrêtés : ils tenaient des ports et des sessions que plus
        # personne ne lisait. Sous le superviseur seulement : il relance SYNTRAF lui-même (lib/st_children.py).
        from lib import st_children, st_log_forward
        # renvoi des journaux au serveur dès maintenant : ce qui suit lui parviendra à la connexion
        st_log_forward.install()
        st_children.bind_to_me()
        from lib import st_iperf3_bundle
        g = config.get('GLOBAL', {})  # binaire effectif, binaire de l'installation, iperf3v livrés dans les releases
        st_children.kill_strays([g.get('IPERF3_BINARY_PATH'), g.get('_IPERF3_CONFIGURED')]
                                + st_iperf3_bundle.release_binaries(DefaultValues.SYNTRAF_INSTALL_DIR))
        # anciens bundles de la release en service : après l'arrêt des orphelins (rien ne les exécute plus)
        running_dir = st_iperf3_bundle.running_release_dir(DefaultValues.SYNTRAF_INSTALL_DIR,
                                                           os.environ.get("SYNTRAF_RELEASE_ID"))
        if running_dir:
            st_iperf3_bundle.cleanup(running_dir)
    if bool_config_valid and "SERVER" in config:
        # Renvoi vers un collecteur syslog (SIEM), si configuré ; réglable à chaud depuis la page Logs
        from lib import st_syslog
        st_syslog.install(config['GLOBAL'], DefaultValues.SYNTRAF_VERSION)
        # Courriels d'alerte (HERALD), si un relais SMTP est réglé ; réglable à chaud depuis la page Serveur
        from lib import st_herald
        st_herald.install(config['GLOBAL'], config.get('MESH_GROUP', []), cli_parameters.config_file)

    if not bool_config_valid:
        log.error(f"CONFIGURATION VALIDATION FAILED")
        sys.exit(EXIT_RETRY_LATER)

    # initializing database
    conn_db = []
    flag_at_least_one_db_online = False
    if "SERVER" in config:
        from lib import st_lifecycle  # repère « serveur démarré », écrit au premier passage de la surveillance
        st_lifecycle.record("SERVER_STARTED", "server", f"SYNTRAF server {DefaultValues.SYNTRAF_VERSION} started")
        # Grafana installé avec SYNTRAF : ses tableaux suivent cette version (mise à jour par l'interface comprise)
        try:
            from lib import st_grafana_deploy
            refreshed = st_grafana_deploy.refresh_provisioned(cli_parameters.config_file)
            if refreshed:
                log.warning(f"GRAFANA DASHBOARDS UPDATED FOR THIS VERSION: {', '.join(refreshed)}")
        except Exception as exc:   # jamais au prix du démarrage du serveur
            log.error(f"GRAFANA DASHBOARDS NOT UPDATED: {type(exc).__name__}: {exc}")
        if "DATABASE" in config:
            for database in config['DATABASE']:
                from lib.st_db_factory import make_db_connection
                new_conn = make_db_connection(config, database['DB_UID'])
                conn_db.append(new_conn)
                if new_conn.status == "ONLINE":
                    flag_at_least_one_db_online = True

    if not flag_at_least_one_db_online and "SERVER" in config:
        # Print a warning that all data will be volatile because there is no available database
        log.warning(f"**********************************************************************************************")
        log.warning(f"NO DATABASES CONFIGURED OR ONLINE AT THE MOMENT, DATA WILL BE VOLATILE")
        log.warning(f"DEPENDING ON YOUR CONFIGURATION, SOME DATA COULD BE RECORDED WHEN DATABASE WILL BE BACK ONLINE")
        log.warning(f"**********************************************************************************************")

    try:
        with open(pid_file, 'w') as f:
            f.write(str(os.getpid()))
    except Exception as exc:
        log.error(f"AN ERROR OCCURED WHILE OPENING THE PID_FILE")
        log.error(exc)

    # To keep the thread and the exit_boolean associated
    threads_n_processes = []

    # To keep the subprocess (iperf3 client and server)
    subprocess_iperf_dict = {}

    '''
    If program exit with sys.exit() or with SIGINT/SIGBREAK (handler call sys.exit()). 
    Try to shut things down smoothly.
    '''
    atexit.register(onclose, pid_file, threads_n_processes, config)

    # SERVER, This object keep track of all the client resources
    dict_of_clients = {}

    # CLIENT, This object keep track of the local resources
    obj_stats = system_stats(config)

    # CLIENT, Will contain the metric that will be sent to the server
    dict_data_to_send_to_server = {}

    # Use by webui to provide message to the server that will be transmitted to client: ie : restart
    # A dictionary in which the key is the client_uid and the value is an array of command
    # dict_of_commands_for_network_clients = {"DATACENTER": ["RESTART","PAUSE"]}
    dict_of_commands_for_network_clients = {}

    # Using a public key mechanism, we have a list of client that are waiting acceptance
    # Demandes d'admission en attente et refus (clients inconnus présentant un jeton partagé), à côté de la config
    from lib.st_enrollment import Enrollment
    dict_of_client_pending_acceptance = Enrollment(cli_parameters.config_file + ".pending.json")

    # thread_run = threading.Thread(target=udp_server,
    #                               args=(),
    #                               daemon=True)
    # thread_run.daemon = True
    # thread_run.start()
    # thread_run2 = threading.Thread(target=udp_client,
    #                                args=(dict_data_to_send_to_server),
    #                                daemon=True)
    # thread_run2.daemon = True
    # thread_run2.start()

    # WATCHDOG
    while True:
        # launch iperf_listeners, iperf_connectors read_log, client, server
        threads_n_processes, subprocess_iperf_dict = launch_and_respawn_workers(config, cli_parameters,
                                                                                threads_n_processes, obj_stats,
                                                                                dict_of_clients,
                                                                                dict_data_to_send_to_server,
                                                                                dict_of_commands_for_network_clients,
                                                                                _dict_by_node_generated_config,
                                                                                _dict_by_group_of_generated_tuple_for_map,
                                                                                dict_of_client_pending_acceptance,
                                                                                cli_parameters.config_file, conn_db,
                                                                                subprocess_iperf_dict)
        proc_dump(threads_n_processes, dict_of_clients, config)
        if "SERVER" in config:
            # Flux attendus écrits dans les bases (au plus toutes les 30 s) : les tableaux de bord savent quels flux
            # doivent être mesurés et quel rôle (hub, spoke) a chaque extrémité
            try:
                from lib.st_flow_catalog import PUBLISHER
                PUBLISHER.maybe(config, _dict_by_node_generated_config, conn_db)
            except Exception as exc:
                log.error(f"EXPECTED FLOWS NOT PUBLISHED: {type(exc).__name__}:{exc}")
            # Matrice de corrélation des pertes et de la gigue (au plus chaque minute, dans un fil à part)
            from lib.st_correlation import PUBLISHER as CORRELATION
            CORRELATION.maybe(config, conn_db)
            # Rafales de pertes de chaque flux (au plus chaque minute, dans un fil à part)
            from lib.st_quality import PUBLISHER as BURSTS
            BURSTS.maybe(config, conn_db)
            # Baseline de chaque flux et alertes hors baseline (chaque minute, dans un fil à part)
            # Redémarrages, mises à jour et retours arrière : repères dans Grafana
            from lib import st_lifecycle
            from lib.st_flow_catalog import _write as _write_points
            st_lifecycle.flush_async(lambda pts: _write_points(pts, conn_db, "LIFECYCLE"))
            from lib.st_baseline import PUBLISHER as BASELINE, HEALTH, persist_alerts
            persist_alerts()  # alertes gardées sur disque, reprises au démarrage (sans effet aux tours suivants)
            BASELINE.maybe(config, conn_db, config_path=cli_parameters.config_file,
                           live=lambda: (_dict_by_node_generated_config, dict_of_clients))
            # Santé de SYNTRAF lui-même (sondes, bases, fils) : alertes dans l'interface et repères dans Grafana
            HEALTH.maybe({"config": config, "dict_of_clients": dict_of_clients, "conn_db": conn_db,
                          "_dict_by_node_generated_config": _dict_by_node_generated_config,
                          "threads_n_processes": threads_n_processes,
                          "dict_data_to_send_to_server": dict_data_to_send_to_server,
                          "config_file_path": cli_parameters.config_file}, conn_db)
            # Tests TCP courts planifiés : tâches échues → un test à la fois, confié aux deux sondes
            tcp_tests_tick(config, cli_parameters.config_file, dict_of_clients, dict_of_commands_for_network_clients,
                           _dict_by_node_generated_config)
            # Traces du chemin demandées (interface, API, ouverture d'alerte) : envoyées aux sondes sources
            paths_tick(config, dict_of_clients, dict_of_commands_for_network_clients)
            # Cibles externes : liste de chaque sonde envoyée quand elle change ou à la reconnexion
            targets_tick(config, dict_of_clients, dict_of_commands_for_network_clients, cli_parameters.config_file)
            # Releases signées sur GitHub (chaque jour) ; une release du serveur démarrée devient définitive
            server_update_tick(config)
            # Accessibilité entrante des sondes (NAT, pare-feu) : tests demandés ou automatiques
            reach_tick(config, dict_of_clients, _dict_by_node_generated_config, dict_of_commands_for_network_clients)
            # Adresse vue en dernier de chaque sonde : connectées vues jusqu'à maintenant, fichier écrit chaque minute
            from lib import st_address_history
            st_address_history.tick(dict_of_clients, config)
        # Sonde et serveur : une release confirmée peut remplacer le superviseur de l'installation (jamais mis à jour
        # à distance autrement) ; SYNTRAF s'arrête alors proprement et sort avec le code que le service relance
        from lib import st_updater
        st_updater.supervisor_upgrade_tick(config['GLOBAL'].get('LOGDIR'))
        time.sleep(float(config['GLOBAL']['WATCHDOG_CHECK_RATE']))


_SERVER_STARTED_AT = time.time()
_RELEASE_CONFIRMED = []
CONFIRM_AFTER_S = 60


def server_update_tick(config):
    try:
        from lib import st_github_update, st_updater
        st_github_update.CHECKER.maybe(config, DefaultValues.SYNTRAF_VERSION)
        rid = os.environ.get(st_updater.ENV_RELEASE)
        # Une release installée depuis GitHub est « en attente » : après une minute de fonctionnement normal, elle
        # devient définitive (sinon le superviseur revient à la précédente : MAX_ATTEMPTS, CONFIRM_GRACE_S)
        if rid and not _RELEASE_CONFIRMED and time.time() - _SERVER_STARTED_AT >= CONFIRM_AFTER_S:
            if st_updater.confirm(str(DefaultValues.SYNTRAF_INSTALL_DIR), rid):
                log.warning(f"SERVER RELEASE {rid} CONFIRMED")
            _RELEASE_CONFIRMED.append(rid)  # après coup : un échec d'écriture est retenté au passage suivant
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"SERVER UPDATE CHECK NOT DONE: {type(exc).__name__}:{exc}")


def paths_tick(config, dict_of_clients, commands):
    try:
        from lib import st_paths, st_baseline
        st_paths.AUTO["enabled"] = str(config.get("GLOBAL", {}).get("PATH_TRACE_ON_ALERT", True)).lower() \
            not in ("false", "0", "no", "off")
        if st_paths.on_alert_open not in st_baseline.OPEN_LISTENERS:
            st_baseline.OPEN_LISTENERS.append(st_paths.on_alert_open)
        declared = {c.get("UID"): c for c in config.get("SERVER_CLIENT", [])}
        st_paths.tick(dict_of_clients, declared, commands)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"PATH TRACES NOT SENT: {type(exc).__name__}:{exc}")


def targets_tick(config, dict_of_clients, commands, config_path=None):
    try:
        from lib import st_targets_server, st_baseline
        st_targets_server.tick(config, dict_of_clients, commands, book=st_baseline.TARGET_BOOK,
                               target_store=st_targets_server.store(), config_path=config_path)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"TARGETS NOT SENT: {type(exc).__name__}:{exc}")


def reach_tick(config, dict_of_clients, generated, commands):
    try:
        from lib import st_reach
        st_reach.tick(config, dict_of_clients, generated, commands)
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"REACHABILITY TESTS NOT SENT: {type(exc).__name__}:{exc}")


_TCP_TICK = {"last": 0.0}


def tcp_tests_tick(config, config_file, dict_of_clients, commands, generated):
    if time.time() - _TCP_TICK["last"] < 5:
        return
    _TCP_TICK["last"] = time.time()
    try:
        from lib import st_mesh_group_ops
        st_mesh_group_ops.tcp_tests_tick({"config": config, "config_file_path": config_file,
                                          "dict_of_clients": dict_of_clients,
                                          "dict_of_commands_for_network_clients": commands,
                                          "_dict_by_node_generated_config": generated})
    except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
        log.warning(f"TCP TESTS NOT SCHEDULED: {type(exc).__name__}:{exc}")


_PROC_DUMP_ERRORS = set()


def proc_dump(threads_n_processes, dict_of_clients, config):
    """Fichiers d'état sous proc/ (diagnostic). Chaque fichier est calculé avant d'être ouvert et à part des autres :
    une erreur n'arrête pas la surveillance (B225) et ne laisse pas de fichier vidé ; elle est journalisée avec sa
    trace, une fois par erreur distincte."""
    if not is_dir_create_on_fail(DefaultValues.SYNTRAF_PROC_DIR, "PROC_DIR", True):
        return
    for name, render in (("client.txt", lambda: _proc_clients(dict_of_clients)),
                         ("obj_process_n_thread.txt", lambda: _proc_workers(threads_n_processes)),
                         ("threads.txt", _proc_threads),
                         ("config.txt", lambda: _proc_config(config))):
        path = os.path.join(DefaultValues.SYNTRAF_PROC_DIR, name)
        try:
            text = render()
            # UTF-8 (cp1252 par défaut sous Windows) et remplacement atomique : jamais de fichier vidé (B228)
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(path + ".tmp", path)
        except Exception as exc:  # noqa: BLE001 - jamais bloquant pour la surveillance
            try:
                os.remove(path + ".tmp")
            except OSError:
                pass
            key = (name, type(exc).__name__)  # sans le message : il cite souvent une position qui varie
            if key not in _PROC_DUMP_ERRORS:
                _PROC_DUMP_ERRORS.add(key)
                log.error(f"PROC STATE FILE {name} NOT WRITTEN: {type(exc).__name__}: {exc}", exc_info=True)


def _proc_clients(dict_of_clients):
    lst_client = []
    lst_client.append(
        ["CLIENT", "STATUS", "STATUS_SINCE", "STATUS_EXPLANATION", "CLIENT_UID", "CLIENT_DYNAMIC_IP", "CLIENT_PORT",
         "CLIENT_IP"])
    for k, v in list(dict_of_clients.items()):  # copie : une connexion arrive pendant la boucle
        lst_client.append(
            [k, v.status, v.status_since, v.status_explanation, v.client_uid, v.bool_dynamic_client, v.tcp_port,
             v.ip_address])
    return tabulate(lst_client)


def _proc_workers(threads_n_processes):
    lst_thread = []
    lst_thread.append(
        ["NAME", "TYPE", "PID", "RUNNING", "STARTTIME", "SINCE_START", "LAST_ACTIVITY", "SINCE_LAST", "PORT",
         "BIDIR_SRC_PORT", "BIDIR_LADDR", "LINE_READ", "KA_PACKET_SENT"])

    lst_key = []
    for thr in threads_n_processes:
        lst_key.append(thr.name)

    # Unique
    set_key = set(lst_key)
    lst_key_with_no_childs = ["CLIENT", "STATS", "SERVER", "WEBUI"]

    for key in set_key:
        # INSERT KEY
        if key not in lst_key_with_no_childs:
            lst_thread.append("\001")
            lst_thread.append([key, "", "", "", "", "", "", "", "", "", "", "", ""])

        # READY TO ADD CHILDS
        for thr in threads_n_processes:
            if thr.name == key and thr.name not in lst_key_with_no_childs:
                since_start = datetime.now() - thr.starttime
                minutes_since_start = divmod(since_start.total_seconds(), 60)
                since_last = datetime.now() - thr.last_activity
                minutes_since_last = divmod(since_last.total_seconds(), 60)
                lst_thread.append([f"", thr.syntraf_instance_type, thr.getpid(), thr.getstatus(),
                                   thr.starttime.strftime("%d/%m/%Y %H:%M:%S"),
                                   f"{minutes_since_start[0]}m {round(minutes_since_start[1])}s", thr.last_activity,
                                   f"{minutes_since_last[0]}m {round(minutes_since_last[1])}s", thr.port,
                                   thr.bidir_src_port, thr.bidir_local_addr, thr.line_read, thr.packet_sent])

    for thr in threads_n_processes:
        if thr.name in lst_key_with_no_childs:
            lst_thread.append("\001")
            since_start = datetime.now() - thr.starttime
            minutes_since_start = divmod(since_start.total_seconds(), 60)
            since_last = datetime.now() - thr.last_activity
            minutes_since_last = divmod(since_last.total_seconds(), 60)
            lst_thread.append([f"{thr.name}", thr.syntraf_instance_type, thr.getpid(), thr.getstatus(),
                               thr.starttime.strftime("%d/%m/%Y %H:%M:%S"),
                               f"{minutes_since_start[0]}m {round(minutes_since_start[1])}s", thr.last_activity,
                               f"{minutes_since_last[0]}m {round(minutes_since_last[1])}s", thr.port,
                               thr.bidir_src_port, thr.bidir_local_addr, thr.line_read, thr.packet_sent])

    return tabulate(lst_thread, tablefmt="simple") + "\n"


def _proc_threads():
    return "".join(f"{thread.name}\n" for thread in threading.enumerate())


def _proc_config(config):
    config_copy = deepcopy(config)
    if 'SERVER' in config_copy:
        if 'RSA_KEY_LISTENERS' in config_copy['SERVER']:
            del config_copy['SERVER']['RSA_KEY_LISTENERS']
        if 'RSA_KEY_CONNECTORS' in config_copy['SERVER']:
            del config_copy['SERVER']['RSA_KEY_CONNECTORS']
    return json.dumps(config_copy, indent=4)


# class windows_service(SMWinservice):
#     def start(self):
#         self.isrunning = True
#
#     def stop(self):
#         self.isrunning = False
#
#     def main(self):
#         run()


#################################################################################
### RUN
#################################################################################
if __name__ == '__main__':
    if sys.platform == "win32":
        run()
        # windows_service.parse_command_line()
    else:
        run()
