from lib.st_global import DefaultValues
from lib.st_process_and_thread import st_obj_process_n_thread
from lib.st_iperf import *
from lib.st_influxdb import *
import json
import math
import time
import re
from datetime import datetime, timezone as _tz
import logging
from lib import st_outage
log = logging.getLogger("syntraf." + __name__)

# Shared by every READ_LOG thread (record) and the watchdog loop (fill_silences).
SILENCE = st_outage.SilenceTracker(clock=time.monotonic)  # silences mesurés en temps monotone


def _flow_ctx(_config, edge_type, edge_key, uid_client, uid_server):
    edge = _config[edge_type][edge_key]
    return {"MESH_GROUP": edge['MESH_GROUP'], "CLIENT": uid_client, "SERVER": uid_server, "DSCP": edge['DSCP']}


def _active_flow_uids(_config):
    """UIDs of the flows this node measures with its current config (listeners, and bidirectional connectors)."""
    uids = set()
    for key, edge in _config.get('LISTENERS', {}).items():
        uids.add(st_outage.flow_uid(_flow_ctx(_config, 'LISTENERS', key, edge['UID_CLIENT'], edge['UID_SERVER'])))
    for key, edge in _config.get('CONNECTORS', {}).items():
        if edge.get('BIDIR'):
            uids.add(st_outage.flow_uid(_flow_ctx(_config, 'CONNECTORS', key, edge['UID_SERVER'], edge['UID_CLIENT'])))
    return uids


def edge_flow_uid(_config, edge_type, edge_key):
    """Flux que cet edge mesure sur ce nœud (listener, ou retour d'un connecteur bidirectionnel) ; sinon None."""
    try:
        if edge_type in ("LISTENER", "LISTENERS"):
            e = _config['LISTENERS'][edge_key]
            return st_outage.flow_uid(_flow_ctx(_config, 'LISTENERS', edge_key, e['UID_CLIENT'], e['UID_SERVER']))
        e = _config['CONNECTORS'][edge_key]
        if e.get('BIDIR'):
            return st_outage.flow_uid(_flow_ctx(_config, 'CONNECTORS', edge_key, e['UID_SERVER'], e['UID_CLIENT']))
    except KeyError:
        pass
    return None


# ------------------------------------------------------------------------- sortie --json-stream (iperf3 ≥ 3.17)
# Une ligne JSON par événement : start (sockets connectées, heure de début, source acceptée), interval (sum et, en
# --bidir, sum_bidir_reverse ; celui qui reçoit a sender = false), error, end.

def json_event(line):
    text = (line or "").strip()
    if not text.startswith("{"):
        return None
    try:
        event = json.loads(text)
    except ValueError:
        return None
    return event if isinstance(event, dict) and "event" in event else None


def json_start(event, iperf3_obj):
    data = event.get("data") or {}
    connected = data.get("connected") or []
    if len(connected) >= 2 and iperf3_obj is not None:
        # en --bidir, la seconde socket est le flux de retour : son port garde la correspondance NAT (lib/st_nat.py)
        iperf3_obj.bidir_src_port = connected[1].get("local_port")
        iperf3_obj.bidir_local_addr = connected[1].get("local_host")
    ts = data.get("timestamp") or {}
    if iperf3_obj is not None:
        iperf3_obj.last_error = ""  # nouvelle session : l'erreur d'une session précédente ne vaut plus
        start = ts.get("timemillisecs")
        iperf3_obj.test_start = start / 1000.0 if start else ts.get("timesecs") or time.time()
        iperf3_obj.clock_offset = 0.0  # nouvelle session : plus de correction (voir json_interval)


RESYNC_AFTER_S = 2.0


def read_interval_s(config, edge_type, edge_key):
    """INTERVAL d'un flux en secondes. validate_interval accepte un décimal (« 1.5 ») : int() faisait échouer chaque
    lecture. KeyError si le flux n'est plus dans la configuration (read_log s'en sert pour s'arrêter)."""
    value = config[f"{edge_type}S"][edge_key]['INTERVAL']
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return float(DefaultValues.DEFAULT_INTERVAL)
    return seconds if seconds > 0 else float(DefaultValues.DEFAULT_INTERVAL)


def clamp_loss(loss, packet_loss):
    """Perte jamais négative (texte). iperf3 retire une perte comptée quand le paquet arrive en retard : l'intervalle
    suivant annonce « -1/50 (-2%) », ce qui n'est pas une perte."""
    try:
        if float(loss) < 0 or float(packet_loss) < 0:
            return "0", "0"
    except ValueError:
        pass
    return loss, packet_loss


def json_interval(event, iperf3_obj, now=None):
    """Mesures du sens reçu : {utime, timestamp, bitrate_kbps, jitter, loss, packet_loss, packet_total,
    out_of_order}, ou None (émetteur seul). out_of_order : None si iperf3 ne le donne pas (iperf3v < 3.22.1-v4).

    Heure : début de session + end de l'intervalle, la cadence d'iperf3. Mais iperf3 annonce end = 1, 2, 3… s alors
    que ses intervalles arrivent de plus en plus tard : sur une longue session, « début + end » prenait des minutes de
    retard sur l'horloge. Au-delà de RESYNC_AFTER_S d'écart, l'heure est recalée sur l'horloge (l'intervalle vient de
    finir : --forceflush) et la correction est gardée pour la suite de la session."""
    data = event.get("data") or {}
    rx = next((s for s in (data.get("sum"), data.get("sum_bidir_reverse")) if s and s.get("sender") is False), None)
    if rx is None:
        return None
    now = time.time() if now is None else now
    start = getattr(iperf3_obj, "test_start", None) or now
    offset = getattr(iperf3_obj, "clock_offset", 0.0) or 0.0
    utime = start + float(rx.get("end") or 0) + offset
    if abs(now - utime) > RESYNC_AFTER_S:
        offset += now - utime
        utime = now
        if iperf3_obj is not None:
            iperf3_obj.clock_offset = offset
    packets = int(rx.get("packets") or 0)
    # paquets hors ordre : iperf3 annonce une perte négative quand un paquet compté perdu arrive en retard
    lost = max(0, int(rx.get("lost_packets") or 0))
    ooo = rx.get("out_of_order")
    # valeur inexploitable (NaN, infini, texte) : rien pour le hors d'ordre, le reste de l'intervalle est gardé
    ooo = max(0, int(ooo)) if isinstance(ooo, (int, float)) and not isinstance(ooo, bool) and math.isfinite(ooo) \
        else None
    loss, jitter = min(100.0, max(0.0, float(rx.get("lost_percent") or 0))), float(rx.get("jitter_ms") or 0)
    if packets == 0:  # plus rien reçu dans l'intervalle (comme la ligne texte « 0/0 (0%) »)
        loss, jitter = 100.0, 0.0
    if iperf3_obj is not None:
        iperf3_obj.measured_at = time.monotonic()
    return {"utime": utime, "timestamp": datetime.fromtimestamp(utime, _tz.utc),
            "bitrate_kbps": float(rx.get("bits_per_second") or 0) / 1000, "jitter": jitter, "loss": loss,
            "packet_loss": lost, "packet_total": packets, "out_of_order": ooo}


def json_error(event, iperf3_obj):
    if iperf3_obj is not None:
        iperf3_obj.last_error = str(event.get("data") or "")


def session_progress(line, iperf3_obj, uid):
    """Suit une session iperf3 d'après sa sortie : pair joint (contrôle établi), puis mesures."""
    event = json_event(line)
    if event is not None:
        if event.get("event") == "start":
            data = event.get("data") or {}
            host = (data.get("accepted_connection") or {}).get("host")
            if host:
                try:
                    from lib import st_twamp
                    st_twamp.learn_from_iperf3(f"Accepted connection from {host}, port")
                except Exception:  # noqa: BLE001
                    pass
            if iperf3_obj is not None and not iperf3_obj.peer_reached and data.get("connected"):
                iperf3_obj.peer_reached = True
                if uid and iperf3_obj.measured_at is None:
                    SILENCE.establishing(uid)
        elif event.get("event") == "interval" and iperf3_obj is not None:
            iperf3_obj.measured_at = time.monotonic()  # la session vit, émetteur seul compris
        return
    if "Accepted connection from" in line:  # pair légitime : le réflecteur de latence lui répondra
        try:
            from lib import st_twamp
            st_twamp.learn_from_iperf3(line)
        except Exception:  # noqa: BLE001
            pass
    if iperf3_obj is None:
        return
    if ("connected to" in line and "local" in line) or "Accepted connection from" in line:
        if not iperf3_obj.peer_reached:
            iperf3_obj.peer_reached = True
            if uid and iperf3_obj.measured_at is None:
                SILENCE.establishing(uid)
    elif " sec " in line and "Bytes" in line and "receiver" not in line and "sender" not in line:
        iperf3_obj.measured_at = time.monotonic()


UNREACHABLE_ERRORS = ("unable to connect", "connection refused", "no route to host", "network is unreachable",
                      "name or service not known")


def peer_answered(iperf3_obj, last_breath=""):
    """Le pair a-t-il répondu ? Ligne « connected to » vue, session tuée pour blocage (iperf3 aurait sinon abandonné
    sur « unable to connect » avant), ou toute autre erreur d'iperf3 que celles d'un pair injoignable (en JSON,
    l'erreur arrive dans un événement « error » sans le mot « error »)."""
    if getattr(iperf3_obj, "peer_reached", False) or getattr(iperf3_obj, "stall_killed", False):
        return True
    json_error_text = str(getattr(iperf3_obj, "last_error", "") or "").lower()
    if json_error_text:
        return not any(e in json_error_text for e in UNREACHABLE_ERRORS)
    text = (last_breath or "").lower()
    return "error" in text and not any(e in text for e in UNREACHABLE_ERRORS)


def end_of_session(_config, edge_type, edge_key, iperf3_obj, last_breath=""):
    """Une session iperf3 se termine (morte ou relancée) : renseigne la détection des silences."""
    uid = edge_flow_uid(_config, edge_type, edge_key)
    if uid is None or iperf3_obj is None or iperf3_obj.measured_at is not None:
        return
    if peer_answered(iperf3_obj, last_breath):
        SILENCE.failed_start(uid)
    else:
        SILENCE.unreachable(uid)


def fill_silences(_config, dict_data_to_send_to_server, now=None):
    """Called by the watchdog loop: 100% losses for every interval where iperf3 reported nothing."""
    try:
        active = _active_flow_uids(_config)
        for point in SILENCE.fill(time.time() if now is None else now, active=lambda uid: uid in active):
            st_outage.enqueue(dict_data_to_send_to_server, point, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE)
    except Exception as exc:
        log.error(f"fill_silences:{type(exc).__name__}:{exc}", exc_info=True)


#################################################################################
### FUNCTION TO READ LOGS
#################################################################################
def read_log(edge_key, edge_type, config, dict_data_to_send_to_server, threads_n_processes, exit_boolean):
    try:
        current_obj_process_n_thread: st_obj_process_n_thread
        current_obj_process_n_thread = get_obj_process_n_thread(threads_n_processes, edge_type, edge_key)

        lines = tail(config, edge_type, edge_key, exit_boolean, threads_n_processes, current_obj_process_n_thread, dict_data_to_send_to_server)
        log.info(f"READING LOGS FOR {edge_type} {edge_key}")

        while True:
            if exit_boolean[0]:
                return
            line = next(lines, None)
            if line:
                if not parse_line(line, config, edge_key, edge_type, dict_data_to_send_to_server, current_obj_process_n_thread):
                    if edge_key not in (config.get(f"{edge_type}S") or {}):
                        log.debug(f"READ_LOG FOR {edge_type} {edge_key} STOPPED: REMOVED FROM THE CONFIGURATION")
                        return
                    # Ligne illisible (déjà journalisée par parse_line) : on l'ignore. Sortir de la boucle tuait le fil
                    # pour toute la session, sans que rien ne le relance : le flux n'était plus mesuré.
            time.sleep(read_interval_s(config, edge_type, edge_key) / 2)

    except KeyError as exc:
        if edge_key not in (config.get(f"{edge_type}S") or {}):
            # flux retiré par un changement de configuration pendant la lecture : fin normale de ce fil
            log.debug(f"READ_LOG FOR {edge_type} {edge_key} STOPPED: REMOVED FROM THE CONFIGURATION")
            return
        log.error(f"read_log:{type(exc).__name__}:{exc}", exc_info=True)
    except Exception as exc:
        log.error(f"read_log:{type(exc).__name__}:{exc}", exc_info=True)


#################################################################################
### YIELD LINE FROM IPERF3 STDOUT
#################################################################################
def tail(config: {}, edge_type: string, edge_key: string, exit_boolean: [], threads_n_processes: [], current_obj_process_n_thread, dict_data_to_send_to_server: {}):

    try:
        utime_last_event = None
        iperf3_obj_process_n_thread = wait_iperf3(config, edge_type, edge_key, exit_boolean, threads_n_processes)
        if iperf3_obj_process_n_thread is None:  # arrêt demandé avant que l'iperf3 ne soit lancé
            return
        current_obj_process_n_thread.iperf3_obj_process_n_thread = iperf3_obj_process_n_thread

        log.debug(f"READLOG THREAD ACQUIRED IPERF3 STDOUT FOR {edge_type} - {iperf3_obj_process_n_thread.name} -  {edge_key}")

        while True:
            log.debug("LOOPING")
            if exit_boolean[0]:
                return
            try:
                line = next(iperf3_obj_process_n_thread.subproc.stdout, None)
            # I/O operation on closed file
            except ValueError:
                #log.debug("11111111111111111111111111111111111111111111111")
                # Silences are detected by the watchdog loop (fill_silences), not here: this read blocks.
                pass
            except Exception as exc:
                #log.debug("22222222222222222222222222222222222222222222222")
                iperf3_obj_process_n_thread = wait_iperf3(config, edge_type, edge_key, exit_boolean, threads_n_processes)
                if iperf3_obj_process_n_thread is None:
                    return
                current_obj_process_n_thread.iperf3_obj_process_n_thread = iperf3_obj_process_n_thread
                #log.error(f"tail:{type(exc).__name__}:{exc}", exc_info=True)
            else:
                if line:
                    # Transmitter does not include the metrics
                    if "TX-C" in line or "TX-S" in line:
                        continue
                    else:
                        log.debug(f"LINE FROM A {edge_type} : {edge_key} - {line} - {datetime.now()}")
                        utime_last_event = time.time()
                        yield line

            time.sleep(read_interval_s(config, edge_type, edge_key) / 4)
            log.debug(f"TAIL SLEEPING")

    except KeyError:  # flux retiré de la configuration (NEWCONFIG) : arrêt normal du lecteur, pas une erreur
        log.debug(f"tail: {edge_type} {edge_key} IS NO LONGER CONFIGURED, READER STOPS")
    except Exception as exc:
        log.error(f"tail:{type(exc).__name__}:{exc}", exc_info=True)


#################################################################################
###
#################################################################################
def parse_line(line: string, _config: {}, edge_key: string, edge_type: string, dict_data_to_send_to_server: {}, current_obj_process_n_thread: st_obj_process_n_thread):
    values = line.split(" ")

    session_progress(line, getattr(current_obj_process_n_thread, "iperf3_obj_process_n_thread", None),
                     edge_flow_uid(_config, edge_type, edge_key))
    event = json_event(line)
    if event is not None:
        return _parse_json(event, _config, edge_key, edge_type, dict_data_to_send_to_server,
                           getattr(current_obj_process_n_thread, "iperf3_obj_process_n_thread", None))

    #The edge_type is used not only as reference to the type but also as a key in the config. In config there is an "S", so replacing for the current function and the save_config
    if edge_type == "CONNECTOR":
        edge_type = "CONNECTORS"
        if not _config['CONNECTORS'][edge_key]['BIDIR']:
            return True
    else:
        edge_type = "LISTENERS"

    line = format_line(line)

    try:
        #Grab src port if bidir conection
        if "connected to" in line and "local" in line:
            if edge_key in _config['CONNECTORS']:
                if _config['CONNECTORS'][edge_key]['BIDIR']:
                    grab_bidir_src_port(_config, line, current_obj_process_n_thread.iperf3_obj_process_n_thread)
        elif (len(values) >= 20 and ("omitted" not in line) and ("terminated" not in line) and (
                "Interval" not in line) and ("receiver" not in line) and ("------------" not in line) and (
                "- - - - - - - - -" not in line) and "TX-C" not in line and "TX-S" not in line):
            # When connection is dropped without the management channel being aware of it, iperf3 start to log 0 values
            # NOT OK : ["'2021-04-06", '15:10:12', "'[", '', '6]', '', '10.00-10.44', '', 'sec', '', '0.00', 'Bytes', '', '0.00','Kbits/sec', '', '0.017', 'ms', '', '0/0', '(0%)', '', '\n']
            # OK : ["'2021-04-06", '15:10:04', "'[", '', '6]', '', '', '1.00-2.00', '', '', 'sec', '', '10.6', 'KBytes', '','87.2', 'Kbits/sec', '', '0.011', 'ms', '', '0/50', '(0%)', '', '\n']

            # increment the counter of line read
            if not current_obj_process_n_thread.line_read:
                current_obj_process_n_thread.line_read = 1
            else:
                current_obj_process_n_thread.line_read += 1

            # Update last activity
            current_obj_process_n_thread.last_activity = datetime.now()

            timestamp, utime, bitrate, jitter, loss, packet_loss, packet_total = extract_values_from_iperf3_result_line(line)
            loss, packet_loss = clamp_loss(loss, packet_loss)

            # when 100% packet loss, iperf report 0 for all values except jitter
            # ie: [  5]   4.00-5.00   sec  0.00 Bytes  0.00 bits/sec  0.024 ms  0/0 (0%)
            if bitrate == "0.00" and loss == "0" and packet_loss == "0" and packet_total == "0":
                loss = "100"
                jitter = "0"

            # Remember the last real report of this flow, for the silence detection (fill_silences)
            if edge_type == "CONNECTORS":
                flow = (_config['CONNECTORS'][edge_key]['UID_SERVER'], _config['CONNECTORS'][edge_key]['UID_CLIENT'])
            else:
                flow = (_config['LISTENERS'][edge_key]['UID_CLIENT'], _config['LISTENERS'][edge_key]['UID_SERVER'])
            ctx = _flow_ctx(_config, edge_type, edge_key, *flow)
            for point in SILENCE.record(st_outage.flow_uid(ctx), utime, read_interval_s(_config, edge_type[:-1], edge_key), ctx):
                st_outage.enqueue(dict_data_to_send_to_server, point, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE)

            # When we have bidir activated, the server will transmit
            if edge_type == "CONNECTORS":
                save_to_server(
                    [_config['CONNECTORS'][edge_key]['UID_SERVER'],
                     _config['CONNECTORS'][edge_key]['UID_CLIENT'],
                     timestamp, utime, bitrate, jitter,
                     loss], _config, edge_type, edge_key, packet_loss, packet_total, dict_data_to_send_to_server)
                log.debug(f"WRITING_TO_QUEUE ({len(dict_data_to_send_to_server)}) - connector:{edge_key}")
            else:
                save_to_server(
                    [_config['LISTENERS'][edge_key]['UID_CLIENT'],
                     _config['LISTENERS'][edge_key]['UID_SERVER'], timestamp, utime, bitrate, jitter,
                     loss], _config, edge_type, edge_key, packet_loss, packet_total, dict_data_to_send_to_server)
                log.debug(f"WRITING_TO_QUEUE ({len(dict_data_to_send_to_server)}) - listener:{edge_key}")

            log.debug(f"timestamp:{timestamp.strftime('%d/%m/%Y %H:%M:%S')}, bitrate: {bitrate}, jitter: {jitter}, loss: {loss}, packet_loss: {packet_loss}, packet_total: {packet_total}")

        else:
            log.debug(f"tail(): {edge_key} - LINE DOES NOT CONTAIN METRICS:{line}")

    except KeyError:
        if edge_key not in (_config.get(edge_type) or {}):  # flux retiré par NEWCONFIG : sa dernière ligne est sans objet
            log.debug(f"parse_line: {edge_type} {edge_key} IS NO LONGER CONFIGURED, LINE DROPPED")
            return True
        log.error(f"parse_line:KeyError", exc_info=True)
        return False
    except Exception as exc:
        log.error(f"parse_line:{type(exc).__name__}:{exc}", exc_info=True)
        return False

    return True


def _parse_json(event, _config, edge_key, edge_type, dict_data_to_send_to_server, iperf3_obj):
    """Équivalent de la lecture texte pour une ligne --json-stream : mêmes points, même détection des silences."""
    try:
        kind = event.get("event")
        section = "CONNECTORS" if edge_type == "CONNECTOR" else "LISTENERS"
        edge = (_config.get(section) or {}).get(edge_key)
        if edge is None:  # flux retiré par NEWCONFIG : sa dernière ligne est sans objet
            log.debug(f"_parse_json: {section} {edge_key} IS NO LONGER CONFIGURED, LINE DROPPED")
            return True
        if kind == "start":
            json_start(event, iperf3_obj)
        elif kind == "error":
            json_error(event, iperf3_obj)
        elif kind == "interval":
            if section == "CONNECTORS" and not edge.get('BIDIR'):
                return True  # émetteur seul : le récepteur en face mesure
            m = json_interval(event, iperf3_obj)
            if m is None:
                return True
            flow = (edge['UID_SERVER'], edge['UID_CLIENT']) if section == "CONNECTORS" else \
                (edge['UID_CLIENT'], edge['UID_SERVER'])
            ctx = _flow_ctx(_config, section, edge_key, *flow)
            for point in SILENCE.record(st_outage.flow_uid(ctx), m["utime"], read_interval_s(_config, section[:-1], edge_key), ctx):
                st_outage.enqueue(dict_data_to_send_to_server, point, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE)
            save_to_server([flow[0], flow[1], m["timestamp"], m["utime"], m["bitrate_kbps"], m["jitter"], m["loss"]],
                           _config, section, edge_key, m["packet_loss"], m["packet_total"], dict_data_to_send_to_server,
                           out_of_order=m["out_of_order"])
    except Exception as exc:
        log.error(f"_parse_json:{type(exc).__name__}:{exc}", exc_info=True)
        return False
    return True


# Wait for iperf3 to start
def wait_iperf3(config: {}, edge_type: string, edge_key: string, exit_boolean: [], threads_n_processes: []):

    while True:
        if exit_boolean[0]:
            return None
        # chercher à chaque tour : le fil iperf3 peut être enregistré après le démarrage de la lecture
        iperf3_obj_process_n_thread = get_obj_process_n_thread(threads_n_processes, edge_type, edge_key)
        if iperf3_obj_process_n_thread is not None and iperf3_obj_process_n_thread.subproc is not None:
            return iperf3_obj_process_n_thread
        time.sleep(read_interval_s(config, edge_type, edge_key) / 2)


def format_line(line: string):
    # When using bidir, we get RX and TX. TX is discarded by previous condition, and RX need to be remove from the line for proper parsing
    if "[RX-C]" in line:
        line = line.replace("[RX-C]", "")
    elif "[RX-S]" in line:
        line = line.replace("[RX-S]", "")
    return line


def extract_values_from_iperf3_result_line(line: string):
    # timestamp
    x = re.findall(r"(\d\d\d\d-\d\d-\d\d \d\d:\d\d:\d\d)", line)
    dt = datetime.strptime(str(x[0]), "%Y-%m-%d %H:%M:%S")
    dt_tz = dt.astimezone()  # iperf3 écrit l'heure locale de la sonde
    timestamp = dt_tz.astimezone(_tz.utc)
    utime = dt_tz.timestamp()

    # bitrate
    x = re.findall(r"Bytes[ ]+(\d.*\d*) Kbits\/sec", line)
    bitrate = str(x[0])

    # jitter
    x = re.findall(r"\/sec  (.*) ms", line)
    jitter = str(x[0])

    # loss
    x = re.findall(r"\((.*)%\)", line)
    loss = str(x[0])

    # packet_loss
    x = re.findall(r"ms  (.*)\/.*\(", line)
    packet_loss = str(x[0])

    # packet_total
    x = re.findall(r"ms .*\/(.*)\s\(", line)
    packet_total = str(x[0])

    return timestamp, utime, bitrate, jitter, loss, packet_loss, packet_total


def grab_bidir_src_port(_config: {}, line: string, iperf3_obj_process_n_thread: st_obj_process_n_thread):

    # When we have a bidir connection, iperf will open two port to destination. We want to grab the second source port, it lets the UDP_HOLE thread keep the NAT mapping of the return stream open (lib/st_nat.py).
    # local 192.168.2.41 port 58743 connected to 192.168.6.100 port 15999
    # local 192.168.2.41 port 58744 connected to 192.168.6.100 port 15999

    m_lport = re.search(r"local (?:[0-9]{1,3}.){3}[0-9]{1,3} port (\d{1,10}) connected to (?:[0-9]{1,3}.){3}[0-9]{1,3} port \d{1,10}", line)
    m_laddr = re.search(r"local ((?:[0-9]{1,3}.){3}[0-9]{1,3}) port \d{1,10} connected to (?:[0-9]{1,3}.){3}[0-9]{1,3} port \d{1,10}", line)

    # Grab only the port from the second line, which is the RX
    if m_lport and iperf3_obj_process_n_thread.bidir_src_port_cpt >= 0 and hasattr(iperf3_obj_process_n_thread, 'bidir_src_port'):
        if iperf3_obj_process_n_thread.bidir_src_port_cpt == 0:
            iperf3_obj_process_n_thread.bidir_src_port_cpt += 1
        elif iperf3_obj_process_n_thread.bidir_src_port_cpt == 1:
            iperf3_obj_process_n_thread.bidir_src_port = int(m_lport.groups()[0])
            iperf3_obj_process_n_thread.bidir_local_addr = m_laddr.groups()[0]
            log.info(f"GOT A SRC_IP AND SRC_PORT FOR UDP_HOLE_PUNCH:{m_laddr.groups()[0]}/{m_lport.groups()[0]}")
            iperf3_obj_process_n_thread.bidir_src_port_cpt = -1
