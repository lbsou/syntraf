# SYNTRAF GLOBAL IMPORT
from lib.st_global import CompilationOptions, DefaultValues
from lib import st_outage

# SYNTRAF SERVER IMPORT
if not CompilationOptions.client_only:
    from influxdb_client import InfluxDBClient, Point, WritePrecision, WriteOptions, rest
    from influxdb_client.client.write_api import SYNCHRONOUS

# BUILTIN IMPORT
import logging
import queue
import traceback
import hashlib
from datetime import datetime

log = logging.getLogger("syntraf." + __name__)

'''
This class is the object that allow us to write and query the database from all the modules in SYNTRAF
It can use a HTTP proxy, or not.
It maintain a status (self.status) of "OFFLINE" or "ONLINE" that is updated when a write or a query happen along with a timestamp (self.status_time)
I'm still investigating if a buffer is necessary in case of a database outage/unreachable. Because it seem that influxdb client is able to cache some for us..
'''


class InfluxObj(object):
    def __init__(self, _config, database_uid):
        database = {'DB_UID': "UNKNOWN", 'DB_SERVER': "UNKNOWN", 'DB_PORT': "UNKNOWN"}
        prefix = "UNKNOWN"
        self.database_uid = database_uid
        try:
            self.write_queue = queue.Queue(maxsize=DefaultValues.DEFAULT_WRITE_QUEUE_BUFFER_DEPTH)

            for database in _config['DATABASE']:
                if database['DB_UID'] == database_uid:
                    if database['DB_ENGINE'].upper() == "INFLUXDB2":
                        if database['DB_SERVER_USE_SSL']:
                            prefix = "https"
                        else:
                            prefix = "http"

                        if 'DB_USE_WEB_PROXY' in database:
                            self._connection, = InfluxDBClient(
                                url=f"{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}",
                                token=database['DB_TOKEN'],
                                org=database['DB_ORG'],
                                connection_pool_maxsize=int(database['DB_CONNECTION_POOL_MAXSIZE']),
                                proxy=database['DB_USE_WEB_PROXY']),

                        else:
                            self._connection = InfluxDBClient(
                                url=f"{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}",
                                token=database['DB_TOKEN'],
                                org=database['DB_ORG'],
                                connection_pool_maxsize=int(database['DB_CONNECTION_POOL_MAXSIZE']))

                        self.write_api = self._connection.write_api(write_options=SYNCHRONOUS)
                        self.query_api = self._connection.query_api()
                        self.DB_ORG = database['DB_ORG']
                        self.DB_BUCKET = database['DB_BUCKET']
                        self.DB_UID = database_uid
                        self.DB_SERVER = database['DB_SERVER']
                        self.DB_PORT = database['DB_PORT']
                        self.prefix = prefix
                        self.DB_MODE = database['DB_MODE']

                        if self.DB_MODE == "OSS":
                            conn_healthy = self._connection.ping()
                            if conn_healthy:
                                log.info(f"CONNECTION TO DATABASE '{database['DB_UID']}', '{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}' SUCCESSFUL")
                                self.status = "ONLINE"
                            else:
                                self.status = "OFFLINE"
                        elif self.DB_MODE == "CLOUD":
                            try:
                                conn_healthy = self.query_api.query(f'from(bucket:"{self.DB_BUCKET}") |> range(start: -10m)')
                                log.info(f"CONNECTION TO DATABASE '{database['DB_UID']}', '{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}' SUCCESSFUL")
                                self.status = "ONLINE"
                            except rest.ApiException as e:
                                self.status = "OFFLINE"
                                log.error(f"ERROR WHILE TESTING THE HEALTH OF INFLUXDB CONNECTION '{database_uid}': {e.message}")
                            except Exception as e:
                                self.status = "OFFLINE"
                                log.error(f"ERROR WHILE TESTING THE HEALTH OF INFLUXDB CONNECTION '{database_uid}': {type(e).__name__}:{e}")
                        self.status_time = datetime.now()

                        if self.status == "ONLINE":
                            log.debug(f"INFLUXDB DATABASE '{database['DB_UID']}', '{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}' VERSION IS : {self._connection.version()}, BUILD TYPE IS '{self._connection.build()}'")

        except Exception as e:
            # log.error(f"get_connection_influxdb2:{type(exc).__name__}:{exc}", exc_info=True)
            log.error(f"CONNECTION TO DATABASE '{database['DB_UID']}', '{prefix}://{database['DB_SERVER']}:{database['DB_PORT']}' FAILED: {type(e).__name__}:{e}")
            self._connection.__del__()
            self.status = "FAIL"
            self.status_time = datetime.now()



    def force_status_check(self):
        health = self._connection.health()

        # The status has changed. Update the status and the status timestamp.
        if self.status == "ONLINE" and health.status == "fail" or self.status == "OFFLINE" and health.status == "pass":

            # Updating status and timestamp
            if health.status == "pass":
                self.status = "ONLINE"
            elif health.status == "fail":
                self.status = "OFFLINE"
            self.status_time = datetime.now()

            # logging the event
            if self.status == "ONLINE":
                log.info(f"DATABASE '{self.DB_UID}', '{self.prefix}://{self.DB_SERVER}:{self.DB_PORT}' IS NOW {self.status}")
            elif self.status == "OFFLINE":
                log.warning(f"DATABASE '{self.DB_UID}', '{self.prefix}://{self.DB_SERVER}:{self.DB_PORT}' IS NOW {self.status}")

    def save_metrics_to_database_with_buffer(self, payload, address, client_uid):
        try:
            # Batch write
            with self._connection.write_api(write_options=WriteOptions(batch_size=500, flush_interval=10_000, max_retries=0)) as _write_client:
                try:
                    _write_client.write(self.DB_BUCKET, self.DB_ORG, payload)
                except Exception as exc:
                    print(f"server:{type(exc).__name__}:{exc}")
                    print(traceback.format_exc())


            #log.debug(f"{len(payload)} ELEMENTS FROM {client_uid}/{address[0]} HAS BEEN WRITTEN TO DATABASE")

            # If status changed, update status in timestamp
            if not self.status == "ONLINE":
                self.status = "ONLINE"
                self.status_time = datetime.now()
            return "OK"

        except Exception as exc:
            #log.debug(f"{len(payload)} ELEMENTS FROM {client_uid}/{address[0]} HAS **NOT** BEEN WRITTEN TO DATABASE")
            print(f"server:{type(exc).__name__}:{exc}")
            print(traceback.format_exc())


            # if len(self.write_queue.queue) == DefaultValues.DEFAULT_WRITE_QUEUE_BUFFER_DEPTH: self.write_queue.queue.popleft()
            # self.write_queue.put({"DB_BUCKET": self.DB_BUCKET, "DB_ORG": self.DB_ORG, "JSON_PAYLOAD": JSON_PAYLOAD})

            # If status changed, update status dans timestamp
            if not self.status == "OFFLINE":
                self.status = "OFFLINE"
                self.status_time = datetime.now()
                log.error(f"UNABLE TO CONNECT TO DATABASE, SETTING DATABASE STATUS TO 'OFFLINE'")

            return "ERROR"

    def __del__(self):
        self._connection.close()

    def get_Database_UID(self):
        return self.database_uid

"""
This function generate a json that we can pass to a influxdb write_api to write metrics in database
"""


def generate_json(values, _config, edge_type, edge_dict_key, packet_loss, packet_total, out_of_order=None):

    json_body = {
        "measurement": "SYNTRAF",
        "tags": {
            "MESH_GROUP": _config[edge_type][edge_dict_key]['MESH_GROUP'],
#            "CLIENT": _config[edge_type][edge_dict_key]['UID_CLIENT'],
            "CLIENT": values[0],
#            "SERVER": _config[edge_type][edge_dict_key]['UID_SERVER'],
            "SERVER": values[1],
            "UID": f"{values[0]}__TO__{values[1]}__ON__DSCP{_config[edge_type][edge_dict_key]['DSCP']}"
                   #"UID": f"{_config[edge_type][edge_dict_key]['UID_CLIENT']}__TO__{_config[edge_type][edge_dict_key]['UID_SERVER']}__ON__DSCP{_config[edge_type][edge_dict_key]['DSCP']}"
        },
        "time": values[2],
        "fields": {
            "RX_BITRATE": float(values[4]),
            "RX_JITTER": float(values[5]),
            "RX_PCT_LOSS": float(values[6]),
            "RX_PACKET_TOTAL": int(packet_total),
            "RX_PACKET_LOSS": int(packet_loss)
        }
    }
    # Hors d'ordre (iperf3v >= 3.22.1-v4 ; iperf3 y compte aussi les paquets dupliqués) : rien quand iperf3 ne le
    # donne pas ou qu'aucun paquet n'est arrivé, jamais
    # un 0 % inventé. packet_total est le plus haut numéro reçu (paquets attendus) : des retardataires d'un intervalle
    # précédent peuvent dépasser ce compte, d'où la borne.
    if out_of_order is not None and int(packet_total) > 0:
        json_body["fields"]["RX_PACKET_OUT_OF_ORDER"] = int(out_of_order)
        json_body["fields"]["RX_PCT_OUT_OF_ORDER"] = round(min(100.0, 100.0 * int(out_of_order) / int(packet_total)), 3)

    return json_body


"""
This function generate a json that we can pass to a influxdb write_api to write covariance in database
"""


def generate_json_covariance(pair_a, pair_b, mesh_group, timestamp, covar):
    json_body = {
        "measurement": "SYNTRAF_COVARIANCE",
        "tags": {
            "PAIR_UID_A": pair_a,
            "PAIR_UID_B": pair_b,
            "MESH_GROUP": mesh_group
        },
        "time": timestamp,
        "fields": {
            "COVARIANCE": float(covar)
        }
    }

    return json_body


def save_to_server(values, config, edge_type, edge_dict_key, packet_loss, packet_total, dict_data_to_send_to_server,
                   out_of_order=None):
    json_body = generate_json(values, config, edge_type, edge_dict_key, packet_loss, packet_total, out_of_order)
    try:  # datagrammes lus et perdus par iperf3 : la part de UDP que SYNTRAF a lue (lib/st_local_loss.py)
        from lib import st_local_loss
        st_local_loss.APP.add(packet_total, packet_loss, values[0])  # values[0] : CLIENT, le pair qui émet
    except Exception:  # noqa: BLE001 - un plus, jamais une mesure perdue
        pass

    try:
        # La file du client reste bornée (DEFAULT_CLIENT_METRICS_QUEUE_SIZE), les plus anciennes mesures d'abord ;
        # même fonction que les autres producteurs (verrouillée : plusieurs fils de lecture écrivent en même temps)
        st_outage.enqueue(dict_data_to_send_to_server, json_body, DefaultValues.DEFAULT_CLIENT_METRICS_QUEUE_SIZE)

    except Exception as exc:
        log.error(f"save_to_server:{type(exc).__name__}:{exc}")
