# SYNTRAF GLOBAL IMPORT
from lib.st_global import CompilationOptions, DefaultValues
from lib.st_crypto import *
from lib.st_read_toml import *
from lib.st_influxdb import *
from lib.st_obj_mesh import *
from lib.st_map import *

from lib import st_nat
from lib import st_topology

# SYNTRAF SERVER IMPORT
from collections import defaultdict

# BUILTIN IMPORT
import re as _re


class FQDN:
    """Nom de domaine complet valide, mêmes règles que l'ancien paquet fqdn (RFC 1035, forme préférée) : au moins
    deux étiquettes de lettres, chiffres et traits d'union (pas en tête ni en fin), 63 caractères par étiquette,
    253 au total (point final non compté)."""
    _SYNTAX = _re.compile(r"^((?![-])[-A-Z\d]{1,63}(?<!-)[.])*(?!-)[-A-Z\d]{1,63}(?<!-)[.]?$", _re.IGNORECASE)

    def __init__(self, name):
        self.name = str(name or "")

    @property
    def is_valid(self):
        name = self.name
        if not name or len(name[:-1] if name.endswith(".") else name) > 253 or not self._SYNTAX.match(name):
            return False
        return name.count(".") + (0 if name.endswith(".") else 1) >= 2


import math
import pathlib
import subprocess
import tempfile
import socket
import re
import logging
import os

log = logging.getLogger("syntraf." + __name__)


#################################################################################
### GLOBAL FUNCTION THAT IS USED TO READ THE CONFIG AND CALL THE APPROPRIATE VALIDATION FUNCTIONS
#################################################################################
def validate_config(parameters, reload=False):
    # Initialization of this dict, as it is only returned when this is a server instance
    _dict_by_group_of_generated_tuple_for_map = {}
    '''
        Validation order :  config_validation_server
                            config_validation_client
                            config_validation_connectors
                            config_validation_listeners
                            config_validation_database
                            config_validation_global
                            config_validation_webui
    '''

    # READING CONFIG FILE
    bool_conf_valid, config = read_conf(parameters.config_file)

    # Before logging anything, set the loglevel. There is a default to INFO if nothing is set (or wrong config) in the config file. (see st_global.py for default config)
    #set_log_level(config)

    if not bool_conf_valid:
        return False, None, None, None
    else:
        log.debug(f"IS CONFIG FILE '{parameters.config_file.upper()}' DECODING SUCCESSFUL : YES")

    # Validation of the server config
    _dict_by_node_generated_config = None

    if "SERVER" in config:
        # Serveur neuf : ni groupe ni client, ou une sonde approuvée sans groupe encore. Sections vides plutôt
        # qu'absentes : le code les parcourt partout (avant : KeyError au démarrage, relancé en boucle)
        config.setdefault("MESH_GROUP", [])
        config.setdefault("SERVER_CLIENT", [])
        ok, _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map = config_validation_server(config, parameters)
        if not ok:
            log.error(f"VALIDATION OF SERVER CONFIG FAILED")
            return False, None, None, None
        else:
            log.debug(f"VALIDATION OF SERVER CONFIG SUCCESSFUL!")

    # If this config is in a mesh as a client, do not parse the rest of the config.
    in_a_mesh = False

    # Validation of the client config
    if 'CLIENT' in config:
        if not isinstance(config['CLIENT'], dict):
            log.error(f"IS 'CLIENT' CONFIGURATION CONTAIN PARAMETERS : NO)")
            return False, None, None, None
        else:
            if not config_validation_client(config, parameters):
                log.error(f"VALIDATION OF CLIENT CONFIG FAILED")
                return False, None, None, None
            else:
                log.debug(f"VALIDATION OF CLIENT CONFIG SUCCESSFUL!")
                in_a_mesh = True
    else:
        log.debug(f"IS 'CLIENT' CONFIGURATION DEFINED : NO")
        #return False, None, None

    if not in_a_mesh:
        # Validation of the connectors config
        if 'CONNECTORS' in config:
            for connector_dict_key in config['CONNECTORS']:
                if not config_validation_connectors(config, connector_dict_key):
                    log.error(f"VALIDATION OF CONNECTORS CONFIG FAILED")
                    return False, None, None, None
                else:
                    log.debug(f"VALIDATION OF CONNECTORS CONFIG SUCCESSFUL!")

        # Validation of the listeners config
        if 'LISTENERS' in config:
            for listeners_dict_key in config['LISTENERS']:
                if not config_validation_listeners(config, listeners_dict_key, reload):
                    log.error(f"VALIDATION OF LISTENERS CONFIG FAILED")
                    return False, None, None, None
                else:
                    log.debug(f"VALIDATION OF LISTENERS CONFIG SUCCESSFUL!")
    else:
        log.debug(
            f"THIS IS A MESH CLIENT, SKIPPING LISTENERS AND CONNECTORS CONFIG")
        if 'LISTENERS' in config:
            del (config['LISTENERS'])
        if 'CONNECTORS' in config:
            del (config['CONNECTORS'])

    # Validation of the global config
    if 'GLOBAL' in config:
        if not config_validation_global(config):
            log.error(f"VALIDATION OF GLOBAL CONFIG FAILED")
            return False, None, None, None
        else:
            log.debug(f"VALIDATION OF GLOBAL CONFIG SUCCESSFUL!")
    else:
        log.error(f"NO CLAUSE [GLOBAL] FOUND")
        return False, None, None, None

    if 'SERVER' in config:
        bool_database_config_valid = test_database_connection(config)
        if not bool_database_config_valid:
            return False, None, None, None

    # Validation of the WEBUI config
    #if 'WEBUI' in config and 'SERVER' in config:
    if 'SERVER' in config:
        if not config_validation_certificate(config, "WEBUI", parameters):
            log.error(f"VALIDATION OF WEBUI CONFIG FAILED")
            return False, None, None, None
        else:
            log.debug(f"VALIDATION OF WEBUI CONFIG SUCCESSFUL!")
    #else:
     #   # Not a mandatory config
    #    log.debug(f"NO CLAUSE [WEBUI] FOUND")

    return True, config, _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map


def config_validation_certificate(_config, type_of_service, parameters):
    cert_path = os.path.join(DefaultValues.SYNTRAF_DATA_DIR, "crypto", f'{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY')
    private_key_path = os.path.join(cert_path,)
    certificate_path = os.path.join(cert_path,)

    # Do we have explicit cert provided by user?
    if type_of_service.upper() in _config:
        if (not config_file_exist_info(_config, type_of_service.upper(), f'{type_of_service.upper()}_X509_CERTIFICATE', server_log) or
                not config_file_exist_info(_config, type_of_service.upper(), f'{type_of_service.upper()}_X509_PRIVATE_KEY', server_log)):
            log.debug(f"IS THERE VALID X509 CERTIFICATE INFO GIVEN FOR {type_of_service.upper()} ({type_of_service.upper()}_X509_CERTIFICATE, {type_of_service.upper()}_X509_PRIVATE_KEY) : NO, TRYING TO FALLBACK ON SELF-SIGNED CERTIFICATE.")
        else:
            return True
    else:
        log.debug(f"IS THERE VALID X509 CERTIFICATE INFO GIVEN FOR {type_of_service.upper()} ({type_of_service.upper()}_X509_CERTIFICATE, {type_of_service.upper()}_X509_PRIVATE_KEY) : NO, TRYING TO FALLBACK ON SELF-SIGNED CERTIFICATE.")

    # Self Signed
    # Ne pas écraser la section existante (ex. [CLIENT] avec SERVER, TOKEN) : au premier démarrage,
    # sans certificat, elle était remplacée par un dict vide et le client bouclait sur KeyError.
    _config.setdefault(type_of_service.upper(), {})
    _config[type_of_service.upper()]['SERVER_X509_SELFSIGNED'] = "YES"

    ss_valid_directory = False

    # If directory does not exist, create it. If an error like permission denied, return False to terminate SYNTRAF
    pl_path = pathlib.Path(cert_path)
    if not pl_path.is_dir():
        if is_dir_create_on_fail(cert_path, f"{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY", False):
            ss_valid_directory = True
        else:
            log.error(f"UNABLE TO CREATE {type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY")
            return False

    # We should have a directory by now, check if we already have the files in it.
    # Les fichiers sont cherchés dans le dossier des certificats (avant : dans le dossier courant, jamais trouvés, et
    # une nouvelle clé était générée à chaque config remise à zéro). Réutilisés, ils sont aussi réinscrits dans la
    # config, comme après une génération : la clé publique du client reste la même (clé épinglée côté serveur).
    private_key_file = os.path.join(cert_path, "private_key_" + type_of_service.lower() + ".pem")
    certificate_file = os.path.join(cert_path, "certificate_" + type_of_service.lower() + ".pem")
    if file_exist(private_key_file) and file_exist(certificate_file):
        return reuse_self_signed(server_log, private_key_file, certificate_file, parameters, _config, type_of_service)
    else:
        gen_cert(server_log, cert_path, type_of_service.lower(), parameters, _config, type_of_service)


    #if not ss_valid_directory:
    #    if not isinstance(_config[type_of_service.upper()], dict):
    #        _config[type_of_service.upper()] = {}
    #    _config[type_of_service.upper()][f'{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY'] = eval(f"DefaultValues.DEFAULT_{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY")


   #     if not is_dir_create_on_fail(_config[type_of_service.upper()][f'{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY'], f"{type_of_service.upper()}_X509_SELFSIGNED_DIRECTORY"):
   #         return False
   #     else:
    #        ss_valid_directory = True


    return True


def test_database_connection(config):
    # Validation of the database config
    if 'DATABASE' in config:
        if not config_validation_database(config):
            log.error(f"VALIDATION OF DATABASE CONFIG FAILED")
            return False
        else:
            log.debug(f"VALIDATION OF DATABASE CONFIG SUCCESSFUL!")
    else:
        log.info(f"NO CLAUSE [DATABASE] FOUND")

    # # testing database config
    # try:
    #     for database in config['DATABASE']:
    #         test_db = InfluxObj(config, database['DB_UID'])
    #         if test_db.status == "FAIL":
    #             log.error(
    #                 f"DATABASE INITIALIZATION OF '{database['DB_UID']}' FAILED")
    #             return False
    #         else:
    #             log.debug(
    #                 f"DATABASE INITIALIZATION OF '{database['DB_UID']}' : OK")
    #         test_db.__del__()
    # except Exception as exc:
    #     log.error(f"DATABASE INITIALIZATION OF '{database['DB_UID']}' FAILED")
    #     return False
    return True


#################################################################################
### VALIDATE THE CONNECTORS IN THE CONFIG FILE
#################################################################################
def config_validation_connectors(_config, connector_dict_key):
    try:
        if "DESTINATION_ADDRESS" in _config['CONNECTORS'][connector_dict_key]:
            log.debug(f"IS DESTINATION_ADDRESS DECLARED IN CONFIG FILE : YES")
            if not is_ip_or_hostname_valid(_config['CONNECTORS'][connector_dict_key]['DESTINATION_ADDRESS'],
                                           "DESTINATION_ADDRESS"):
                return False
        else:
            log.error(f"IS DESTINATION_ADDRESS DECLARED IN CONFIG FILE : NO")
            return False

        if "PORT" in _config['CONNECTORS'][connector_dict_key]:
            log.debug(f"IS PORT DECLARED IN CONFIG FILE : YES")
            if not is_port_valid(_config['CONNECTORS'][connector_dict_key]['PORT'], "PORT"):
                return False
        else:
            log.error(f"IS PORT DECLARED IN CONFIG FILE : NO")
            return False

        # DSCP
        if "DSCP" in _config['CONNECTORS'][connector_dict_key]:
            if not validate_dscp(_config['CONNECTORS'][connector_dict_key]['TOS']):
                _config['CONNECTORS'][connector_dict_key]['DSCP'] = DefaultValues.DEFAULT_DSCP
                log.warning(
                    f"DSCP PARAMETER INVALID: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_DSCP}'")
        else:
            _config['CONNECTORS'][connector_dict_key]['DSCP'] = DefaultValues.DEFAULT_DSCP
            log.warning(
                f"DSCP PARAMETER NOT FOUND: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_DSCP}'")

        # PACKET_SIZE
        if "PACKET_SIZE" in _config['CONNECTORS'][connector_dict_key]:
            if not validate_packet_size(_config['CONNECTORS'][connector_dict_key]['PACKET_SIZE']):
                _config['CONNECTORS'][connector_dict_key]['PACKET_SIZE'] = DefaultValues.DEFAULT_PACKET_SIZE
                log.warning(
                    f"PACKET_SIZE PARAMETER INVALID: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_PACKET_SIZE}'")
        else:
            _config['CONNECTORS'][connector_dict_key]['PACKET_SIZE'] = DefaultValues.DEFAULT_PACKET_SIZE
            log.warning(
                f"PACKET_SIZE PARAMETER NOT FOUND: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_PACKET_SIZE}'")

        # BANDWIDTH
        if "BANDWIDTH" in _config['CONNECTORS'][connector_dict_key]:
            log.debug(f"IS BANDWIDTH DECLARED IN CONFIG FILE : YES")
            if validate_bandwidth(_config['CONNECTORS'][connector_dict_key]['BANDWIDTH']) >= 0:
                log.debug(
                    f"IS BANDWIDTH '{_config['CONNECTORS'][connector_dict_key]['BANDWIDTH']}' VALID : YES")
            else:
                _config['CONNECTORS'][connector_dict_key]['BANDWIDTH'] = DefaultValues.DEFAULT_BANDWIDTH
                log.warning(
                    f"BANDWIDTH PARAMETER INVALID: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_BANDWIDTH}'")
        else:
            _config['CONNECTORS'][connector_dict_key]['BANDWIDTH'] = DefaultValues.DEFAULT_BANDWIDTH
            log.warning(
                f"BANDWIDTH PARAMETER NOT FOUND: APPLYING DEFAULT OF '100K'")

    except Exception as exc:
        log.error(f"config_validation_connectors:{type(exc).__name__}:{exc}", exc_info=True)

    return True


#################################################################################
### VALIDATE THE PACKET_SIZE
#################################################################################
def validate_packet_size(packet_size):
    if packet_size.isdigit():
        if 16 <= int(packet_size) <= 65507:
            log.debug(f"IS PACKET_SIZE '{packet_size}' VALID : YES")
            return True
        else:
            log.error(f"IS PACKET_SIZE '{packet_size}' VALID : NO")
            log.error(
                f"PACKET_SIZE VALUE SHOULD BE AN INTEGER BETWEEN 16 and 65507 bytes")
            return False
    else:
        log.error(f"IS PACKET_SIZE '{packet_size}' VALID : NO")
        log.error(
            f"PACKET_SIZE VALUE SHOULD BE AN INTEGER BETWEEN 16 and 65507 bytes")
        return False


#################################################################################
### VALIDATE THE DSCP (Differentiated Services Code Point)
#################################################################################
SOCKET_BUFFER_MIN, SOCKET_BUFFER_MAX = 4096, 16 * 1024 * 1024
_SOCKET_BUFFER_RE = re.compile(r"(\d{1,9})([KkMm]?)")


def socket_buffer_bytes(value):
    """Octets d'un SOCKET_BUFFER (« 512K », « 2M », « 8192 » ; K et M valent 1024 et 1024², comme pour iperf3 -w),
    ou None s'il est mal écrit."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)  # écrit à la main sans guillemets dans le fichier
    if not isinstance(value, str):
        return None
    m = _SOCKET_BUFFER_RE.fullmatch(value)
    if not m:
        return None
    return int(m.group(1)) * {"": 1, "K": 1024, "M": 1024 * 1024}[m.group(2).upper()]


def validate_socket_buffer(value):
    """Tampon UDP d'iperf3 (-w) d'un mesh group : de 4 Ko à 16 Mo."""
    size = socket_buffer_bytes(value)
    return size is not None and SOCKET_BUFFER_MIN <= size <= SOCKET_BUFFER_MAX


def connector_socket_buffer(group):
    """{SOCKET_BUFFER: valeur} pour les connecteurs du groupe, {} sans tampon réglé (connecteur inchangé)."""
    value = (group or {}).get("SOCKET_BUFFER")
    return {"SOCKET_BUFFER": value} if value and validate_socket_buffer(value) else {}


def validate_dscp(dscp):
    if dscp.isdigit():
        if 0 <= int(dscp) <= 63:
            log.debug(
                f"IS DSCP VALUE '{dscp}' VALID : YES")
            return True
        else:
            log.error(
                f"IS DSCP VALUE '{dscp}' VALID : NO")
            log.error(
                f"DSCP VALUE SHOULD BE AN INTEGER BETWEEN 0 and 63")
            return False
    else:
        log.error(
            f"IS DSCP VALUE '{dscp}' VALID : NO")
        log.error(
            f"DSCP VALUE SHOULD BE AN INTEGER BETWEEN 0 and 63")
        return False


#################################################################################
### VALIDATE THE BANDWIDTH AND RETURN TRUE IF OK
#################################################################################
# Suffixes d'un débit, comme « iperf3 -b » (K, M, G ; majuscule ou minuscule) : la valeur lui est passée telle quelle
BANDWIDTH_UNITS = {"k": 1000, "m": 1000000, "g": 1000000000}


def validate_bandwidth(bandwidth):
    data = "0"
    multiplier = 1

    try:
        # Check if bandwidth contain something first
        if bandwidth:
            # If end with K, M or G, extract what precede, then multiply it by 1000, 1000**2 or 1000**3 to get bits
            if bandwidth[-1].lower() in BANDWIDTH_UNITS:
                multiplier = BANDWIDTH_UNITS[bandwidth[-1].lower()]
                data = bandwidth[0:-1]

            else:
                data = bandwidth

            try:
                value = float(data) * multiplier
            except ValueError:
                return -1
            # « inf », « 1e999 » : float() les accepte, mais ils ne sont pas un débit (OverflowError plus loin)
            return value if math.isfinite(value) else -1

        else:
            return -1

    except Exception as exc:
        log.error(f"validate_bandwidth:{type(exc).__name__}:{exc}", exc_info=True)
        return -1


#################################################################################
### VALIDATE THE PACKET PER SECOND
#################################################################################
def is_packet_per_second_valid(packet_per_second):
    try:
        # is it an integer?
        try:
            val = int(packet_per_second)

            # is it positive?
            if val >= 1:
                return True
        except ValueError:
            return False

    except Exception as exc:
        log.error(f"validate_packet_per_second:{type(exc).__name__}:{exc}", exc_info=True)
        return False

#################################################################################
### VALIDATE THE LISTENERS IN THE CONFIG FILE [DEPRECATED, REPLACED BY AUTOMATIC CONFIG GENERATION]
#################################################################################
def config_validation_listeners(_config, listener_dict_key, reload=False):
    # TODO : Validation of listener key
    # listener_dict_key

    try:
        # TODO AMÉLIORER LA VALIDATION
        if 'CLIENT_PARAM_DSCP' not in _config['LISTENERS'][listener_dict_key]:
            _config['LISTENERS'][listener_dict_key]['CLIENT_PARAM_DSCP'] = "0"

        # validation description client et serveur
        if not _config['LISTENERS'][listener_dict_key]['DESCRIPTION_CLIENT'] or not \
                _config['LISTENERS'][listener_dict_key]['DESCRIPTION_SERVER']:
            log.error(
                f"IS DESCRIPTION_CLIENT AND DESCRIPTION_SERVER DECLARED IN CONFIG FILE : NO")
            return False
        else:
            log.debug(
                f"IS DESCRIPTION_CLIENT AND DESCRIPTION_SERVER DECLARED IN CONFIG FILE : YES")
            if len(_config['LISTENERS'][listener_dict_key]['DESCRIPTION_CLIENT']) <= 50 and len(
                    _config['LISTENERS'][listener_dict_key]['DESCRIPTION_SERVER']) <= 50:
                log.debug(
                    f"IS LEN OF DESCRIPTION_CLIENT AND DESCRIPTION_SERVER <= 50 CHAR : YES")
            else:
                log.error(
                    f"IS LEN OF DESCRIPTION_CLIENT AND DESCRIPTION_SERVER <= 50 CHAR : NO")
                return False

        # VALIDATING INTERVAL
        if "INTERVAL" in _config['LISTENERS'][listener_dict_key]:
            if not validate_interval(_config['LISTENERS'][listener_dict_key]['INTERVAL']):
                _config['LISTENERS'][listener_dict_key]['INTERVAL'] = DefaultValues.DEFAULT_INTERVAL
                log.warning(
                    f"INTERVAL PARAMETER INVALID: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_INTERVAL}'")
        else:
            _config['LISTENERS'][listener_dict_key]['INTERVAL'] = DefaultValues.DEFAULT_INTERVAL
            log.warning(
                f"BANDWIDTH PARAMETER NOT FOUND: APPLYING DEFAULT OF '{DefaultValues.DEFAULT_INTERVAL}'")

        return True

    except KeyError as exc:
        log.error(f"config_validation_listeners:{type(exc).__name__}:{exc}", exc_info=True)
    except Exception as exc:
        log.error(f"config_validation_listeners:{type(exc).__name__}:{exc}", exc_info=True)


#################################################################################
### VALIDATE INTERVAL
#################################################################################
def validate_interval(interval):
    try:
        if float(interval) < 1 or float(interval) > 60:
            log.debug(f"IS INTERVAL {interval} >= 1 AND <= 60 : NO")
            return False
        else:
            log.debug(f"IS INTERVAL {interval} >= 1 AND <= 60 : YES")
            return True
    except Exception as exc:
        log.error(f"validate_interval:{type(exc).__name__}:{exc}", exc_info=True)
        return False


def config_validation_database(_config):
    if 'DATABASE' in _config:
        for database in _config['DATABASE']:
            if 'DB_UID' in database:
                log.debug(f"IS DB_UID DECLARED : YES")
                if validate_uid(database['DB_UID']):
                    log.debug(f"IS DB_UID '{database['DB_UID']}' VALID : YES")
                else:
                    log.error(f"IS DB_UID '{database['DB_UID']}' VALID : NO")
                    return False
            else:
                log.error(f"IS DB_UID DECLARED IN CONFIG FILE : NO")
                return False

            if 'DB_SERVER_USE_SSL' in database:
                log.debug(
                    f"IS DB_SERVER_USE_SSL DECLARED FOR DATABASE '{database['DB_UID']}' : YES")
                if not isinstance(database['DB_SERVER_USE_SSL'], bool):
                    log.warning(f"DB_SERVER_USE_SSL DECLARED FOR DATABASE '{database['DB_UID']}' BUT INVALID: APPLYING DEFAULT: {DefaultValues.DEFAULT_INFLUXDB_USE_SSL}")
                    database['DB_SERVER_USE_SSL'] = DefaultValues.DEFAULT_INFLUXDB_USE_SSL
            else:
                log.warning(
                    f"IS DB_SERVER_USE_SSL DECLARED FOR DATABASE '{database['DB_UID']}' : NO, APPLYING DEFAULT: {DefaultValues.DEFAULT_INFLUXDB_USE_SSL}")
                database['DB_SERVER_USE_SSL'] = DefaultValues.DEFAULT_INFLUXDB_USE_SSL

            # DB_MODE (OSS ou CLOUD) ne concerne qu'InfluxDB 2 ; absent, la valeur par défaut convient (pas d'alerte)
            if str(database.get('DB_ENGINE', '')).upper() == "INFLUXDB2":
                if 'DB_MODE' not in database:
                    log.debug(f"DB_MODE NOT DECLARED FOR DATABASE '{database['DB_UID']}': DEFAULT {DefaultValues.DEFAULT_INFLUXDB_DB_MODE}")
                    database['DB_MODE'] = DefaultValues.DEFAULT_INFLUXDB_DB_MODE
                elif database['DB_MODE'] not in ["OSS", "CLOUD"]:
                    log.warning(f"DB_MODE DECLARED FOR DATABASE '{database['DB_UID']}' BUT INVALID : APPLYING DEFAULT: {DefaultValues.DEFAULT_INFLUXDB_DB_MODE}")
                    database['DB_MODE'] = DefaultValues.DEFAULT_INFLUXDB_DB_MODE

            is_victoriametrics = database['DB_ENGINE'].upper() == "VICTORIAMETRICS"
            if database['DB_ENGINE'].upper() in ("INFLUXDB2", "VICTORIAMETRICS"):
                log.debug(
                    f"IS DB_ENGINE '{database['DB_ENGINE'].upper()}' VALID FOR DATABASE '{database['DB_UID']}' : YES")
            else:
                log.error(
                    f"IS DB_ENGINE '{database['DB_ENGINE'].upper()}' VALID FOR DATABASE '{database['DB_UID']}' : NO")
                return False

            if 'DB_TOKEN' in database:
                log.debug(
                    f"IS DB_TOKEN DECLARED FOR DATABASE '{database['DB_UID']}' : YES")
            else:
                log.debug(
                    f"IS DB_TOKEN DECLARED FOR DATABASE '{database['DB_UID']}' : NO")
                if not is_victoriametrics:  # facultatif pour VictoriaMetrics
                    return False

            if 'DB_ORG' in database:
                log.debug(
                    f"IS DB_ORG DECLARED FOR DATABASE '{database['DB_UID']}' : YES")
            else:
                log.debug(
                    f"IS DB_ORG DECLARED FOR DATABASE '{database['DB_UID']}' : NO")
                if not is_victoriametrics:  # sans objet pour VictoriaMetrics
                    return False

            if 'DB_BUCKET' in database:
                log.debug(
                    f"IS DB_BUCKET DECLARED FOR DATABASE '{database['DB_UID']}' : YES")
            else:
                log.debug(
                    f"IS DB_BUCKET DECLARED FOR DATABASE '{database['DB_UID']}' : NO")
                if not is_victoriametrics:  # sans objet pour VictoriaMetrics
                    return False

            if 'DB_USE_WEB_PROXY' in database:
                log.debug(
                    f"IS DB_USE_WEB_PROXY FOR DATABASE '{database['DB_UID']}' : YES")

                if re.findall(r'http?.:\/\/.*:.*', database['DB_USE_WEB_PROXY']):
                    log.debug(
                        f"IS DB_USE_WEB_PROXY '{database['DB_USE_WEB_PROXY']}' VALID FOR DATABASE '{database['DB_UID']}' : YES")
                else:
                    log.debug(
                        f"IS DB_USE_WEB_PROXY '{database['DB_USE_WEB_PROXY']}' VALID FOR DATABASE '{database['DB_UID']}' : NO")
                    return False

            # validation du port de la base de données
            if database['DB_PORT']:
                log.debug(
                    f"IS DB_PORT DECLARED FOR DATABASE '{database['DB_UID']}' : YES")

                if is_port_valid(database['DB_PORT'], "DB_PORT"):
                    log.debug(
                        f"IS DB_PORT '{database['DB_PORT']}' VALID FOR DATABASE '{database['DB_UID']}' : YES")
                else:
                    log.error(
                        f"IS DB_PORT '{database['DB_PORT']}' VALID FOR DATABASE '{database['DB_UID']}' : NO")
                    return False
            else:
                log.error(
                    f"IS DB_PORT DECLARED FOR DATABASE '{database['DB_UID']}' : NO")
                return False

            if 'DB_CONNECTION_POOL_MAXSIZE' in database:
                if database['DB_CONNECTION_POOL_MAXSIZE'].isdigit():
                    if 1 <= int(database['DB_CONNECTION_POOL_MAXSIZE']) <= 100000:
                        log.debug(
                            f"IS DB_CONNECTION_POOL_MAXSIZE '{database['DB_CONNECTION_POOL_MAXSIZE']}' VALID : YES")
                    else:
                        log.debug(
                            f"IS DB_CONNECTION_POOL_MAXSIZE '{database['DB_CONNECTION_POOL_MAXSIZE']}' BETWEEN 1 and 100000 : NO, APPLYING DEFAULT OF '{DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE}'")
                        database['DB_CONNECTION_POOL_MAXSIZE'] = DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE
                else:
                    log.debug(f"IS DB_CONNECTION_POOL_MAXSIZE '{database['DB_CONNECTION_POOL_MAXSIZE']}' VALID : NO, APPLYING DEFAULT OF '{DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE}'")
                    database['DB_CONNECTION_POOL_MAXSIZE'] = DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE
            else:
                log.debug(f"IS DB_CONNECTION_POOL_MAXSIZE DECLARED FOR DATABASE '{database['DB_UID']}' : NO, APPLYING DEFAULT OF '{DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE}'")
                database['DB_CONNECTION_POOL_MAXSIZE'] = DefaultValues.DEFAULT_DB_CONNECTION_POOL_MAXSIZE
    else:
        log.error(f"IS THERE AT LEAST ONE DATABASE DEFINED : NO")
        return False

    return True


#################################################################################
### VALIDATE THE GLOBAL PART OF THE CONFIG FILE
#################################################################################
def validate_time_skew_threshold(g):
    """IPERF3_TIME_SKEW_THRESHOLD : absent, la valeur par défaut sans alerte ; invalide (non entier, hors 1-86400),
    signalé et remplacé (avant : une absence était signalée « invalide », un texte non numérique était gardé)."""
    default = DefaultValues.DEFAULT_IPERF3_TIME_SKEW_THRESHOLD
    value = str(g.get('IPERF3_TIME_SKEW_THRESHOLD', '')).strip()
    if 'IPERF3_TIME_SKEW_THRESHOLD' not in g:
        log.debug(f"IPERF3_TIME_SKEW_THRESHOLD NOT DECLARED: DEFAULT '{default}'")
        g['IPERF3_TIME_SKEW_THRESHOLD'] = default
    elif not (value.isdigit() and 1 <= int(value) <= 86400):
        log.warning(f"IPERF3_TIME_SKEW_THRESHOLD '{value}' INVALID (1 TO 86400 SECONDS): APPLYING DEFAULT '{default}'")
        g['IPERF3_TIME_SKEW_THRESHOLD'] = default
    else:
        g['IPERF3_TIME_SKEW_THRESHOLD'] = value


def validate_connect_timeout(g):
    """IPERF3_CONNECT_TIMEOUT : secondes accordées à iperf3 pour se connecter à son pair (1 à 60)."""
    default = DefaultValues.DEFAULT_IPERF3_CONNECT_TIMEOUT
    value = str(g.get('IPERF3_CONNECT_TIMEOUT', '')).strip()
    if 'IPERF3_CONNECT_TIMEOUT' not in g:
        g['IPERF3_CONNECT_TIMEOUT'] = default
    elif not (value.isdigit() and 1 <= int(value) <= 60):
        log.warning(f"IPERF3_CONNECT_TIMEOUT '{value}' INVALID (1 TO 60 SECONDS): APPLYING DEFAULT '{default}'")
        g['IPERF3_CONNECT_TIMEOUT'] = default
    else:
        g['IPERF3_CONNECT_TIMEOUT'] = value


def validate_latency(g):
    """LATENCY (booléen) et LATENCY_PORT (1 à 65535) : mesure de la latence entre sondes (TWAMP-Light)."""
    if not isinstance(g.get('LATENCY'), bool):
        if 'LATENCY' in g:
            log.warning(f"LATENCY '{g['LATENCY']}' IS NOT true OR false: APPLYING DEFAULT")
        g['LATENCY'] = DefaultValues.DEFAULT_LATENCY
    value = str(g.get('LATENCY_PORT', '')).strip()
    if 'LATENCY_PORT' in g and not (value.isdigit() and 1 <= int(value) <= 65535):
        log.warning(f"LATENCY_PORT '{value}' INVALID (1 TO 65535): APPLYING DEFAULT '{DefaultValues.DEFAULT_LATENCY_PORT}'")
        value = ""
    g['LATENCY_PORT'] = value or DefaultValues.DEFAULT_LATENCY_PORT


def config_validation_global(_config):
    try:

        # validating WATCHDOG_CHECK_RATE
        if "WATCHDOG_CHECK_RATE" in _config['GLOBAL']:
            log.debug(f"IS WATCHDOG_CHECK_RATE DECLARED IN CONFIG FILE : YES")

            try:
                x = float(_config['GLOBAL']['WATCHDOG_CHECK_RATE'])
            except ValueError:
                log.error(f"IS A WATCHDOG_CHECK_RATE OF '{_config['GLOBAL']['WATCHDOG_CHECK_RATE'].upper()} seconds' VALID : NO")
                return False

            if 0.1 <= float(_config['GLOBAL']['WATCHDOG_CHECK_RATE']) <= 86400:
                log.debug(
                    f"IS A WATCHDOG_CHECK_RATE OF '{_config['GLOBAL']['WATCHDOG_CHECK_RATE'].upper()} seconds' VALID : YES")
            else:
                log.error(
                    f"IS A WATCHDOG_CHECK_RATE OF '{_config['GLOBAL']['WATCHDOG_CHECK_RATE'].upper()} seconds' VALID : NO")
                return False


        else:
            log.debug(
                f"IS WATCHDOG_CHECK_RATE DECLARED IN CONFIG FILE : NO, USING DEFAULT (10sec)")
            _config['GLOBAL']['WATCHDOG_CHECK_RATE'] = "10"


        # Authentification iperf3 : décidée avant de contrôler le binaire (un iperf3 compilé sans OpenSSL convient
        # quand elle est désactivée)
        if not isinstance(_config['GLOBAL'].get('IPERF3_AUTH'), bool):
            _config['GLOBAL']['IPERF3_AUTH'] = DefaultValues.DEFAULT_IPERF3_AUTH
        auth = _config['GLOBAL']['IPERF3_AUTH']

        # to validate : https://github.com/esnet/iperf/issues/812 (--cntl-ka)
        # https://github.com/dotnet/runtime/issues/24041
        # validation du binaire iperf3 (DISABLE : serveur sans iperf3 ; le reste de GLOBAL est validé quand même)
        apply_effective_iperf3(_config)
        if 'IPERF3_BINARY_PATH' in _config['GLOBAL']:
            if _config['GLOBAL']['IPERF3_BINARY_PATH'] == "DISABLE":
                pass
            elif not _config['GLOBAL']['IPERF3_BINARY_PATH'] == "":
                iperf3_file = pathlib.Path(_config['GLOBAL']['IPERF3_BINARY_PATH'])
                if not iperf3_file.is_file():
                    log.error(
                        f"DOES IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} EXIST : NO")
                    return False
                else:
                    log.debug(f"DOES IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} EXIST : YES")
                    if not is_iperf3_support_timestamp(_config, _config['GLOBAL']['IPERF3_BINARY_PATH']):
                        return False
                    if auth and not is_iperf3_support_ssl(_config, _config['GLOBAL']['IPERF3_BINARY_PATH']):
                        log.error("IPERF3 AUTHENTICATION IS ENABLED (IPERF3_AUTH): USE AN IPERF3 BUILT WITH OPENSSL, "
                                  "OR DISABLE IPERF3_AUTH")
                        return False
                    if auth and not is_iperf3_support_skew_threshold(_config, _config['GLOBAL']['IPERF3_BINARY_PATH']):
                        return False

            # Variable exist but is empty
            else:
                del _config['GLOBAL']['IPERF3_BINARY_PATH']
                if not detect_iperf3_path(_config):
                    log.error(f"NO IPERF BINARY FOUND")
                    return False

        else:
            if not detect_iperf3_path(_config):
                log.error(f"NO IPERF BINARY FOUND")
                return False

        valid_dir_rsa_keypair(_config)

        # When authenticating (credentials + rsa), iperf3 will refuse a connection between two host with a time skew bigger than 10 seconds. iperf3 have a parameter to change this threshold
        validate_time_skew_threshold(_config['GLOBAL'])
        validate_connect_timeout(_config['GLOBAL'])
        validate_latency(_config['GLOBAL'])

    except Exception as exc:
        log.error(f"config_validation_global:{type(exc).__name__}:{exc}", exc_info=True)
        return False

    return True


def validate_purge_logs(_config):
    # Should we delete logs on start
    if 'GLOBAL' in _config:
        if 'LOG_PURGE_ON_START' in _config['GLOBAL']:
            if _config['GLOBAL']['LOG_PURGE_ON_START'] != True and _config['GLOBAL']['LOG_PURGE_ON_START'] != False:
                log.debug(
                    f"IS LOG_PURGE_ON_START VALID : NO, APPLYING DEFAULT '{DefaultValues.DEFAULT_LOG_PURGE_ON_START}'")
                _config['GLOBAL']['LOG_PURGE_ON_START'] = DefaultValues.DEFAULT_LOG_PURGE_ON_START
        else:
            log.debug(f"IS LOG_PURGE_ON_START VALID : NO, APPLYING DEFAULT '{DefaultValues.DEFAULT_LOG_PURGE_ON_START}'")
            _config['GLOBAL']['LOG_PURGE_ON_START'] = DefaultValues.DEFAULT_LOG_PURGE_ON_START
    else:
        log.error(f"NOT GLOBAL SECTION DEFINED, EXITING")
        from lib.st_updater import EXIT_RETRY_LATER  # configuration à corriger : réessayée plus tard (B233)
        sys.exit(EXIT_RETRY_LATER)


# def valid_dir_logs(_config):
#     # validating directory for iperf3 logs
#     if 'IPERF3_TEMP_DIRECTORY' in _config['GLOBAL']:
#         if len(_config['GLOBAL']['IPERF3_TEMP_DIRECTORY']) <= 0:
#             _config['GLOBAL']['IPERF3_TEMP_DIRECTORY'] = DefaultValues.DEFAULT_IPERF3_TEMP_DIRECTORY
#
#         # If directory does not exist, create it. If an error like permission denied, return False to terminate SYNTRAF
#         if not is_dir_create_on_fail(_config['GLOBAL']['IPERF3_TEMP_DIRECTORY'], "IPERF3_TEMP_DIRECTORY"):
#             return False
#
#     else:
#         log.warning(
#             f"IS IPERF3_TEMP_DIRECTORY DEFINED : NO, APPLYING DEFAULT: '{DefaultValues.DEFAULT_IPERF3_TEMP_DIRECTORY}'")
#
#         _config['GLOBAL']['IPERF3_TEMP_DIRECTORY'] = DefaultValues.DEFAULT_IPERF3_TEMP_DIRECTORY
#
#         # If directory does not exist, create it. If an error like permission denied, return False to terminate SYNTRAF
#         if not is_dir_create_on_fail(_config['GLOBAL']['IPERF3_TEMP_DIRECTORY'], "IPERF3_TEMP_DIRECTORY"):
#             return False

def valid_dir_rsa_keypair(_config):
    # validating directory for RSA keypair
    if 'IPERF3_RSA_KEY_DIRECTORY' in _config['GLOBAL']:
        if len(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY']) <= 0:
            _config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'] = DefaultValues.DEFAULT_IPERF3_RSA_KEY_DIRECTORY

        # If directory does not exist, create it. If an error like permission denied, return False to terminate SYNTRAF
        if not is_dir_create_on_fail(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], "IPERF3_RSA_KEY_DIRECTORY", False):
            return False
    else:
        log.debug(
            f"IS IPERF3_RSA_KEY_DIRECTORY DEFINED: NO, APPLYING DEFAULT: '{DefaultValues.DEFAULT_IPERF3_RSA_KEY_DIRECTORY}'")
        _config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'] = DefaultValues.DEFAULT_IPERF3_RSA_KEY_DIRECTORY

        # If directory does not exist, create it. If an error like permission denied, return False to terminate SYNTRAF
        if not is_dir_create_on_fail(_config['GLOBAL']['IPERF3_RSA_KEY_DIRECTORY'], "IPERF3_RSA_KEY_DIRECTORY", False):
            return False


def is_dir_create_on_fail(str_path, str_key, silent: bool):
    pl_path = pathlib.Path(str_path)
    try:
        if not pl_path.is_dir():
            log.debug(f"DOES {str_key}: '{str_path}' EXIST : NO, ATTEMPTING TO CREATE IT...")
            pathlib.Path(str_path).mkdir(parents=True, exist_ok=True)
            log.debug(f"'{str_path}' CREATION COMPLETED")
        else:
            if not silent:
                log.debug(f"DOES {str_key}: '{str_path}' EXIST : YES")
    except OSError:
        log.error(f"AN ERROR OCCURRED WHILE CREATING DIRECTORY '{str_path}'")
        return False
    return True


def apply_effective_iperf3(_config):
    """Sonde : si IPERF3_BINARY_PATH est le binaire posé par l'installateur et qu'un bundle iperf3v est installé dans
    la release en service, c'est lui qui sert (le fichier de configuration n'est jamais réécrit ; la valeur d'origine
    reste dans _IPERF3_CONFIGURED). S'il ne passe pas les contrôles de la configuration (options d'iperf3), la sonde
    garde le binaire de l'installation et le bundle est noté en échec : jamais une sonde arrêtée par un bundle."""
    from lib import st_iperf3_bundle
    if 'CLIENT' not in _config:
        return
    g = _config.setdefault('GLOBAL', {})
    configured = g.get('_IPERF3_CONFIGURED', g.get('IPERF3_BINARY_PATH'))
    if not configured:
        return
    g['_IPERF3_CONFIGURED'] = configured
    # st_updater.ENV_RELEASE, posé par le superviseur
    release_dir = st_iperf3_bundle.running_release_dir(DefaultValues.SYNTRAF_INSTALL_DIR,
                                                       os.environ.get("SYNTRAF_RELEASE_ID"))
    effective = st_iperf3_bundle.effective_binary(configured, DefaultValues.SYNTRAF_INSTALL_DIR, release_dir)
    if effective != configured:
        auth = g.get('IPERF3_AUTH', DefaultValues.DEFAULT_IPERF3_AUTH)
        try:  # un binaire qui ne s'exécute pas (autre architecture) lève OSError : c'est un refus, pas un arrêt
            accepted = is_iperf3_support_timestamp(_config, effective) and                 (not auth or is_iperf3_support_ssl(_config, effective))
        except (OSError, ValueError):
            accepted = False
        if not accepted:
            cur = st_iperf3_bundle.current(release_dir) or {}
            st_iperf3_bundle.mark_failed(release_dir, cur.get("sha256"), "refused by the configuration checks")
            log.warning(f"iperf3v DELIVERED WITH THE RELEASE ({effective}) FAILS THE CHECKS: KEEPING {configured}")
            effective = configured
        elif effective != g.get('IPERF3_BINARY_PATH'):
            log.info(f"IPERF3 BINARY: {effective} (iperf3v DELIVERED WITH THE RELEASE, INSTEAD OF {configured})")
    g['IPERF3_BINARY_PATH'] = effective


#################################################################################
### DETECT IPERF BINARY
#################################################################################
def detect_iperf3_path(_config):
    log.warning(f"IPERF3_BINARY_PATH NOT DEFINED IN CONFIG FILE. SWITCHING TO DETECT MODE.")
    # TRY TO FIND iperf3 in the PATH
    path = os.environ['PATH']
    # Windows use ;, Linux use :
    path = path.replace(":", ";")
    lst_path = path.split(";")
    for path in lst_path:
        p = pathlib.Path(path + "\\iperf3.exe")
        if p.is_file():
            if is_iperf3_support_timestamp(_config, str(p)) and is_iperf3_support_ssl(_config, str(p)) and is_iperf3_support_skew_threshold(_config, str(p)):
                _config['GLOBAL']['IPERF3_BINARY_PATH'] = str(p)
                break
        p = pathlib.Path(path + "/iperf3")
        if p.is_file():
            if is_iperf3_support_timestamp(_config, str(p)) and is_iperf3_support_ssl(_config, str(p)) and is_iperf3_support_skew_threshold(_config, str(p)):
                _config['GLOBAL']['IPERF3_BINARY_PATH'] = str(p)
                break

        if 'IPERF3_BINARY_PATH' not in _config['GLOBAL']:
            log.warning(
                f"IPERF3 BINARY DETECTION FAILED")
            return False
        else:
            log.info(f"FOUND AN IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} IN THE PATH!")


#################################################################################
### VALIDATE THE CLIENT PART OF THE CONFIG FILE
#################################################################################
def config_validation_client(_config, parameters):
    # CLIENT UID
    if 'CLIENT_UID' in _config['CLIENT']:
        if not validate_uid(_config['CLIENT']['CLIENT_UID']):
            log.error(f"IS 'CLIENT' UID VALUE '{_config['CLIENT']['CLIENT_UID']}' VALID : NO, (ONLY A-Za-z0-9_- ALLOWED)")
            return False
    else:
        log.error(
            f"IS 'CLIENT_UID' SPECIFIED IN THE CLIENT CONFIGURATION : NO")
        return False

    # SERVER IP
    if 'SERVER' in _config['CLIENT']:
        if not FQDN(_config['CLIENT']['SERVER']).is_valid:
            log.debug(f"IS SERVER IP'{_config['CLIENT']['SERVER']}' RESOLVE TO A VALID IP : NO")
            return False
        else:
            log.debug(
                f"IS SERVER IP '{_config['CLIENT']['SERVER']}' RESOLVE TO A VALID IP : YES")
    else:
        log.error(
            f"IS SERVER SPECIFIED IN CLIENT CONFIGURATION : NO")
        return False

    # SERVER PORT
    if 'SERVER_PORT' in _config['CLIENT']:
        if not is_port_valid(_config['CLIENT']['SERVER_PORT'], "SERVER_PORT"):
            return False
    else:
        log.info(
            f"IS SERVER_PORT SPECIFIED IN CLIENT CONFIGURATION : NO")
        log.info(
            f"APPLYING DEFAULT OF '{DefaultValues.DEFAULT_SERVER_PORT}' FOR SERVER_PORT")
        _config['CLIENT']['SERVER_PORT'] = DefaultValues.DEFAULT_SERVER_PORT

    # TOKEN
    if 'TOKEN' in _config['CLIENT']:
        if not 5 <= len(_config['CLIENT']['TOKEN']) <= 255:
            log.error(
                f"IS THE CLIENT TOKEN VALID : NO")  # jamais la valeur d'un jeton dans un journal
            log.error(
                f"TOKEN MUST BE BETWEEN 5 AND 255 CHARACTER INCLUSIVELY")
            return False
    else:
        log.error(
            f"IS TOKEN SPECIFIED IN CLIENT CONFIGURATION : NO")
        return False

    # # LOCAL IP
    # apply_default = False
    # if 'MESH_LOCAL_IP' in _config['CLIENT']:
    #     if not is_ip_or_hostname_valid(_config['CLIENT']['MESH_LOCAL_IP'], "MESH_LOCAL_IP"):
    #         apply_default = True
    # else:
    #     apply_default = True
    #
    # if apply_default:
    #     log.warning(
    #         f"APPLYING MESH_LOCAL_IP DEFAULT '0.0.0.0' ; LISTENING ON ALL INTERFACES.")
    #     _config['CLIENT']['MESH_LOCAL_IP'] = "0.0.0.0"

    # # Do we need to forward metrics to server?
    # if 'FORWARD_METRICS_TO_SERVER' in _config['CLIENT']:
    #     if not isinstance(_config['CLIENT']['FORWARD_METRICS_TO_SERVER'], bool):
    #         log.warning(
    #             f"IS 'FORWARD_METRICS_TO_SERVER' VALUE VALID : NO, APPLYING DEFAULT '{DefaultValues.DEFAULT_FORWARD_METRIC_TO_SERVER}'")
    #         _config['CLIENT']['FORWARD_METRICS_TO_SERVER'] = DefaultValues.DEFAULT_FORWARD_METRIC_TO_SERVER
    # else:
    #
    #     _config['CLIENT']['FORWARD_METRICS_TO_SERVER'] = DefaultValues.DEFAULT_FORWARD_METRIC_TO_SERVER

    if not config_validation_certificate(_config, "CLIENT", parameters):
        return False

    return True


#################################################################################
### VALIDATE THE SERVER PART OF THE CONFIG FILE
#################################################################################
def config_validation_server(_config, parameters):

    # Validating the IP address of the mesh server

    # if 'SERVER' in _config['SERVER']:
    #     if not is_ip_or_hostname_valid(_config['SERVER']['BIND_ADDRESS'], "SERVER"):
    #         return False, None, None
    # else:
    #     log.error(
    #         f"IS SERVER SPECIFIED IN SERVER CONFIGURATION : NO")
    #     return False, None, None

    # Validating the list of mesh token
    if 'TOKEN' in _config['SERVER']:
        for token in _config['SERVER']['TOKEN']:
            # Token must be between 5 and 255 char long
            if not 5 <= len(_config['SERVER']['TOKEN'][token]) <= 255:
                log.error(
                    f"IS TOKEN '{token}' VALID : NO")  # le nom du jeton, jamais sa valeur
                log.error(
                    f"TOKEN MUST BE BETWEEN 5 AND 255 CHARACTER INCLUSIVELY")
                return False, None, None
            else:
                log.debug(f"IS TOKEN '{token}' VALID : YES")  # le nom du jeton, jamais sa valeur
    else:
        log.error(
            f"IS TOKEN SPECIFIED IN SERVER CONFIGURATION : NO")
        return False, None, None

    if 'SERVER_PORT' in _config['SERVER']:
        if not is_port_valid(_config['SERVER']['SERVER_PORT'], "SERVER_PORT"):
            return False, None, None
    else:
        log.info(
            f"IS SERVER_PORT SPECIFIED IN SERVER CONFIGURATION : NO, APPLYING DEFAULT: '{DefaultValues.DEFAULT_SERVER_PORT}'")
        _config['SERVER']['SERVER_PORT'] = DefaultValues.DEFAULT_SERVER_PORT

    if 'MESH_LISTENERS_PORT_RANGE' in _config['SERVER']:
        # Does it look like a range?
        x = re.findall(r"^(\d*-\d*)$", _config['SERVER']['MESH_LISTENERS_PORT_RANGE'])
        if not x:
            return False, None, None

        port = _config['SERVER']['MESH_LISTENERS_PORT_RANGE'].split("-")
        if not (is_port_valid(port[0], "MESH_LISTENERS_PORT_RANGE") and is_port_valid(port[1],
                                                                                      "MESH_LISTENERS_PORT_RANGE")):
            return False, None, None

        if port[1] <= port[0]:
            log.error(
                f"IS MESH_LISTENERS_PORT_RANGE BEGINNING SMALLER THAN THE END : YES")
            return False, None, None
    else:
        log.info(
            f"IS MESH_LISTENERS_PORT_RANGE SPECIFIED IN SERVER CONFIGURATION : NO, APPLYING DEFAULT: '{DefaultValues.DEFAULT_PORT_RANGE}'")
        _config['SERVER']['MESH_LISTENERS_PORT_RANGE'] = DefaultValues.DEFAULT_PORT_RANGE

    if not config_validation_certificate(_config, "SERVER", parameters):
        return False, None, None

    # Validating SERVER_CLIENT
    if 'SERVER_CLIENT' in _config:
        # UID must be unique
        arr_uid_unique = []
        for server_client in _config['SERVER_CLIENT']:
            arr_uid_unique.append(server_client['UID'])

        if len(arr_uid_unique) == len(set(arr_uid_unique)):
            log.debug(f"ALL 'SERVER_CLIENT' UID's UNIQUE : YES")
        else:
            log.error(f"ALL 'SERVER_CLIENT' UID's UNIQUE : NO")
            return False, None, None

        for server_client in _config['SERVER_CLIENT']:
            # Validate UID
            if 'UID' in server_client:
                if not validate_uid(server_client['UID']):
                    log.error(
                        f"IS 'SERVER_CLIENT' UID VALUE '{server_client['UID']}' VALID : NO    (ONLY A-Za-z0-9_- ALLOWED)")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' UID VALUE '{server_client['UID']}' VALID : YES")
            else:
                log.error(
                    f"IS 'SERVER_CLIENT' UID VALUE VALID : PARAMETER NOT FOUND")
                return False, None, None

            # Validate IP
            if 'IP_ADDRESS' in server_client:
                if not FQDN(server_client['IP_ADDRESS']).is_valid:
                    log.error(
                        f"IS 'SERVER_CLIENT' IP_ADDRESS OR FQDN VALUE '{server_client['IP_ADDRESS']}' VALID FOR SERVER_CLIENT '{server_client['UID']}': NO")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' IP_ADDRESS OR FQDN VALUE '{server_client['IP_ADDRESS']}' VALID FOR SERVER_CLIENT '{server_client['UID']}' : YES")
            else:
                log.error(
                    f"IS 'SERVER_CLIENT' IP_ADDRESS VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}': PARAMETER NOT FOUND")
                return False, None, None

            # Validate MESH_GROUP UID LIST
            if 'MESH_GROUP_UID_LIST' in server_client:
                if not validate_mesh_group_uid_list(server_client, _config):
                    log.error(
                        f"IS 'SERVER_CLIENT' MESH_GROUP_UID_LIST VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : NO")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' MESH_GROUP_UID_LIST VALUE '{server_client['MESH_GROUP_UID_LIST']}' VALID FOR SERVER_CLIENT '{server_client['UID']}' : YES")
            else:
                log.debug(
                    f"IS 'SERVER_CLIENT' MESH_GROUP_UID_LIST VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : PARAMETER NOT FOUND")

            # Validate OVERRIDE_DST_NODE_IP
            if 'OVERRIDE_DST_NODE_IP' in server_client:
                if not validate_override_dst_node_ip(server_client, _config):
                    log.error(
                        f"IS 'SERVER_CLIENT' OVERRIDE_DST_NODE_IP VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : NO")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' OVERRIDE_DST_NODE_IP VALUE '{server_client['OVERRIDE_DST_NODE_IP']}' VALID FOR SERVER_CLIENT '{server_client['UID']}' : YES")
            else:
                log.debug(
                    f"IS 'SERVER_CLIENT' OVERRIDE_DST_NODE_IP VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : PARAMETER NOT FOUND")


            # Adresse préférée : celle par laquelle tous ses pairs la joignent (lib/st_addresses.py)
            if not validate_preferred_address(server_client):
                log.error(
                    f"IS 'SERVER_CLIENT' PREFERRED_ADDRESS VALUE '{server_client['PREFERRED_ADDRESS']}' VALID FOR SERVER_CLIENT '{server_client['UID']}' : NO")
                return False, None, None

            # Validate MAX_BANDWIDTH (optional parameter)
            if 'MAX_BANDWIDTH' in server_client:
                if not validate_bandwidth(server_client['MAX_BANDWIDTH']) >= 0:
                    log.error(
                        f"IS 'SERVER_CLIENT' MAX_BANDWIDTH VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : NO")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' MAX_BANDWIDTH VALUE '{server_client['MAX_BANDWIDTH']}' VALID FOR SERVER_CLIENT '{server_client['UID']}' : YES")

            # Validation MESH_LISTENERS_PORT_RANGE
            if 'MESH_LISTENERS_PORT_RANGE' in server_client:
                # Does it look like a range?
                x = re.findall(r"^(\d*-\d*)$", server_client['MESH_LISTENERS_PORT_RANGE'])
                if not x:
                    log.error(f"IS '{server_client['UID']}' SERVER_CLIENT MESH_LISTENERS_PORT_RANGE A VALID PORT RANGE FORMAT: NO")
                    return False, None, None

                port = server_client['MESH_LISTENERS_PORT_RANGE'].split("-")
                if not (is_port_valid(port[0], f"SERVER_CLIENT '{server_client['UID']}' MESH_LISTENERS_PORT_RANGE") and is_port_valid(port[1], f"SERVER_CLIENT '{server_client['UID']}' MESH_LISTENERS_PORT_RANGE")):
                    return False, None, None

                if port[1] <= port[0]:
                    log.error(
                        f"IS '{server_client['UID']}' SERVER_CLIENT MESH_LISTENERS_PORT_RANGE BEGINNING SMALLER THAN THE END : YES")
                    return False, None, None


        # Validate EXCLUDED_CLIENT_DICT (optional parameter)
        # Validating after all server_client configuration because it need all the UID, and if a server_client config is wrong, it would crash.
        for server_client in _config['SERVER_CLIENT']:
            if 'EXCLUDED_CLIENT_UID' in server_client:
                if not validate_excluded_client(server_client, _config):
                    log.error(
                        f"IS 'SERVER_CLIENT' EXCLUDED_CLIENT_UID VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : NO")
                    return False, None, None
                else:
                    log.debug(
                        f"IS 'SERVER_CLIENT' EXCLUDED_CLIENT_UID VALUE VALID FOR SERVER_CLIENT '{server_client['UID']}' : YES")

    # Validating MESH_GROUP AND GENERATING CONFIG
    if 'MESH_GROUP' in _config:
        if validate_group(_config, "MESH_GROUP"):
            # As a mesh server, this SYNTRAF must generate the client configuration for each nodes
            if 'SERVER_CLIENT' in _config:
                try:
                    _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map = generate_client_config_mesh(_config)
                except PortExhausted as exc:
                    log.error(f"CLIENT CONFIGURATION CANNOT BE GENERATED: {exc}")
                    return False, None, None
            else:
                return True, {}, {}
        else:
            log.error(f"ARE ALL 'MESH_GROUP' VALID : NO")
            return False, None, None
    else:
        # Serveur tout juste installé : aucun groupe encore, il démarre et on les crée dans l'interface (avant : plantage
        # UnboundLocalError sur les variables ci-dessous, jamais assignées dans ce cas)
        log.warning("NO 'MESH_GROUP' YET: CREATE ONE IN THE WEB INTERFACE")
        return True, {}, {}

    return True, _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map


#################################################################################
### Validation of a EXCLUDED_CLIENT_DICT
#################################################################################
def validate_excluded_client(server_client, _config):
    # Create a collection of all mesh client and associated group pairs
    coll_server_client = defaultdict(list)
    for client in _config['SERVER_CLIENT']:
        for group in client['MESH_GROUP_UID_LIST']:
            coll_server_client[group].append(client['UID'])

    found = False
    for excluded_group, excluded_client_array in server_client['EXCLUDED_CLIENT_UID'].items():
        for client in excluded_client_array:
            found = False
            try:
                if client in coll_server_client[excluded_group]:
                    found = True
            except Exception as exc:
                found = False

        if not found:
            return False

    return True


#################################################################################
### Validation of a P2P_GROUP_UID
#################################################################################
def validate_p2p_group_uid_list(server_client, _config):
    # Create a list of valid p2p_group
    list_p2p_group = []
    for p2p_group in _config['P2P_GROUP']:
        list_p2p_group.append(p2p_group['UID'])

    # Create a list of valid server_client
    list_server_client = []
    for server_client in _config['SERVER_CLIENT']:
        list_server_client.append(server_client['UID'])

    # Create a list of valid server_client
    for server_client in _config['SERVER_CLIENT']:
        if 'P2P_GROUP_UID_LIST' in server_client:
            p2p_group_uid_list = server_client['P2P_GROUP_UID_LIST']
            for p2p_group_peer_item in p2p_group_uid_list:
                if not p2p_group_peer_item['GROUP'] in list_p2p_group:
                    log.error(f"IS {p2p_group_peer_item['GROUP']} GROUP IN P2P_GROUP_UID_LIST IN SERVER_CLIENT '{server_client['UID']}' EXIST : NO")
                    return False
                elif not p2p_group_peer_item['PEER'] in list_server_client:
                    log.error(f"IS {p2p_group_peer_item['PEER']} A VALID CLIENT IN SERVER_CLIENT '{server_client['UID']}' : NO")
                    return False
                else:
                    log.debug(
                        f"IS P2P_GROUP_UID_LIST '{server_client['P2P_GROUP_UID_LIST']}' IN SERVER_CLIENT '{server_client['UID']}' VALID : YES")

    return True

#################################################################################
### Validation of a MESH_GROUP_UID
#################################################################################
def validate_mesh_group_uid_list(server_client, _config):
    # Create a list of valid mesh_group
    list_mesh_group = []
    for mesh_group in _config['MESH_GROUP']:
        list_mesh_group.append(mesh_group['UID'])

    for mesh_group_uid in server_client['MESH_GROUP_UID_LIST']:
        if not mesh_group_uid in list_mesh_group:
            log.error(
                f"IS {mesh_group_uid} GROUP IN MESH_GROUP_UID_LIST IN SERVER_CLIENT '{server_client['UID']}' EXIST : NO")
            return False
        else:
            log.debug(
                f"IS {mesh_group_uid} GROUP IN MESH_GROUP_UID_LIST IN SERVER_CLIENT '{server_client['UID']}' EXIST : YES")

    return True


#################################################################################
### Validation of a MESH_GROUP_UID
### All the nodes specified must exists
### The format of the IP address specified must be valid
### exemple : {'CENTOS8-VM': '10.2.0.201', 'LAB3-VM': '10.2.0.201'}
#################################################################################
def validate_override_dst_node_ip(server_client, _config):
    validation_ok = True

    #validation of the IP's
    for ip in server_client['OVERRIDE_DST_NODE_IP'].values():
        if not FQDN(ip).is_valid:
            log.error(
                f"IS '{ip}' A VALID IP ADDRESS OR HOSTNAME IN OVERRIDE_DST_NODE_IP IN SERVER_CLIENT '{server_client['UID']}' : NO")
            validation_ok = False
        else:
            log.debug(
                f"IS '{ip}' A VALID IP ADDRESS OR HOSTNAME IN OVERRIDE_DST_NODE_IP IN SERVER_CLIENT '{server_client['UID']}' : YES")

    # validation of the client's UID
    for override_ip_client_uid in server_client['OVERRIDE_DST_NODE_IP']:
        found = False
        for server_client in _config['SERVER_CLIENT']:
            if server_client['UID'] == override_ip_client_uid:
                found = True
        if not found:
            log.error(f"IS {override_ip_client_uid} CLIENT UID IN OVERRIDE_DST_NODE_IP IN SERVER_CLIENT '{server_client['UID']}' EXIST : NO")
            validation_ok = False
        else:
            log.debug(
                f"IS {override_ip_client_uid} CLIENT UID IN OVERRIDE_DST_NODE_IP IN SERVER_CLIENT '{server_client['UID']}' EXIST : YES")
    return validation_ok


def validate_preferred_address(server_client):
    """PREFERRED_ADDRESS (facultative) : une adresse IPv4 ou un nom d'hôte, sans /préfixe."""
    if 'PREFERRED_ADDRESS' not in server_client:
        return True
    value = server_client['PREFERRED_ADDRESS']
    return isinstance(value, str) and "/" not in value and FQDN(value.strip()).is_valid


#################################################################################
### Validation of an IP Adresse (ipv4)
#################################################################################
def validate_ipv4(ip):
    return bool(re.match(r'^((\d{1,2}|1\d{2}|2[0-4]\d|25[0-5])\.){3}(\d{1,2}|1\d{2}|2[0-4]\d|25[0-5])$', ip))


#################################################################################
### Validation of a UID
#################################################################################
def validate_uid(uid):
    regex_allowed_char = re.compile(r'[A-Za-z0-9_-]{4,50}')
    return bool(regex_allowed_char.fullmatch(uid))  # fullmatch : « $ » acceptait un saut de ligne final


#################################################################################
### Apply a IPERF3_PROFILE to a MESH_GROUP
#################################################################################
def explode_profile(group, _config):
    for iperf3_profile in _config.get('IPERF3_PROFILE', []):
        if iperf3_profile.get('UID') == group['IPERF3_PROFILE']:
            if 'BANDWIDTH' in iperf3_profile: group['BANDWIDTH'] = iperf3_profile['BANDWIDTH']
            if 'DSCP' in iperf3_profile: group['DSCP'] = iperf3_profile['DSCP']
            if 'PACKET_SIZE' in iperf3_profile: group['PACKET_SIZE'] = iperf3_profile['PACKET_SIZE']
            if 'PACKET_PER_SECOND' in iperf3_profile: group['PACKET_PER_SECOND'] = iperf3_profile['PACKET_PER_SECOND']
            if 'INTERVAL' in iperf3_profile: group['INTERVAL'] = iperf3_profile['INTERVAL']
            if 'SOCKET_BUFFER' in iperf3_profile: group['SOCKET_BUFFER'] = iperf3_profile['SOCKET_BUFFER']
            return
    # Avertir seulement si aucun profil ne correspond (avant : un avertissement par autre profil de la liste).
    log.warning(f"IPERF3_PROFILE '{group['IPERF3_PROFILE']}' NOT FOUND, UNABLE TO APPLY PROFILE TO GROUP '{group['UID']}'")


#################################################################################
### BANDWIDTH, PACKET_SIZE and PACKET_PER_SECOND given together
#################################################################################
def rate_parameters_coherent(bandwidth, packet_size, packet_per_second):
    """True when the three values already follow from each other the way validate_group calculates them (the output
    of a validation, or a redundant but consistent configuration): nothing is overwritten."""
    try:
        size, pps = int(packet_size), int(packet_per_second)
        bits = validate_bandwidth(bandwidth)
        if bits < 0 or size < 1 or pps < 1:
            return False
        bytes_per_second = get_bandwidth_bytes(bandwidth)
        return bits == size * pps * 8 or pps == int(bytes_per_second / size) or size == int(bytes_per_second / pps)
    except (TypeError, ValueError, ZeroDivisionError, OverflowError):
        return False


def rate_parameters_conflict(group, config):
    """(BANDWIDTH, PACKET_SIZE, PACKET_PER_SECOND) when the group, with the values of its IPERF3_PROFILE, gives the three
    without them agreeing (validate_group would silently overwrite BANDWIDTH); None otherwise."""
    effective = dict(group)
    if effective.get('IPERF3_PROFILE'):
        explode_profile(effective, config)
    if not all(key in effective for key in ('BANDWIDTH', 'PACKET_SIZE', 'PACKET_PER_SECOND')):
        return None
    triple = (str(effective['BANDWIDTH']), str(effective['PACKET_SIZE']), str(effective['PACKET_PER_SECOND']))
    if not is_packet_per_second_valid(triple[2]) or rate_parameters_coherent(*triple):
        return None
    return triple


#################################################################################
### Validation of MESH_GROUP
#################################################################################
def validate_group(_config, group_type):
    for group in _config[group_type]:

        # Flux désactivés écrits à la main : entrées invalides écartées avec un avertissement
        if group_type == "MESH_GROUP":
            from lib import st_disabled_flows
            st_disabled_flows.clean(group, log)

        # Validate the disabled parameter
        if "DISABLED" in group:
            if not isinstance(group['DISABLED'], bool):
                log.warning(f"DISABLED PARAMETER INVALID (NOT A BOOLEAN) FOR MESH GROUP '{group['UID']}' : APPLYING DEFAULT OF : False")
                group['DISABLED'] = False

        # Topologie : valeur connue, bon nombre de hubs, hubs membres du groupe
        members = ([c['UID'] for c in _config['SERVER_CLIENT'] if group.get('UID') in c.get('MESH_GROUP_UID_LIST', [])]
                   if 'SERVER_CLIENT' in _config else None)
        topology_errors = st_topology.errors(group, members)
        if topology_errors:
            log.error(f"INVALID TOPOLOGY FOR MESH GROUP '{group.get('UID')}': {topology_errors}")
            return False

        # Apply iperf3_profile if there is one specified
        if 'IPERF3_PROFILE' in group:
            explode_profile(group, _config)

        # Validation of the UID, mandatory config and must be A-Za-z0-9_-
        if 'UID' in group:
            if not validate_uid(group['UID']):
                log.error(
                    f"IS UID VALUE '{group['UID']}' VALID : NO    (ONLY A-Za-z0-9_- ALLOWED)")
                return False

        # Validation of the TOS
        if 'DSCP' in group:
            if not validate_dscp(group['DSCP']):
                group['DSCP'] = DefaultValues.DEFAULT_DSCP
                log.warning(
                    f"DSCP PARAMETER INVALID FOR MESH GROUP '{group['UID']}': APPLYING DEFAULT OF {DefaultValues.DEFAULT_DSCP}")
        else:
            group['DSCP'] = DefaultValues.DEFAULT_DSCP
            log.warning(
                f"DSCP PARAMETER NOT FOUND FOR MESH GROUP '{group['UID']}': APPLYING DEFAULT OF {DefaultValues.DEFAULT_DSCP}")

        # Tampon UDP d'iperf3 (-w), facultatif : mal écrit, il est retiré (défaut du système) plutôt que d'arrêter le flux
        if isinstance(group.get('SOCKET_BUFFER'), int) and not isinstance(group['SOCKET_BUFFER'], bool):
            group['SOCKET_BUFFER'] = str(group['SOCKET_BUFFER'])  # écrit sans guillemets : iperf3 reçoit du texte
        if 'SOCKET_BUFFER' in group and not validate_socket_buffer(group['SOCKET_BUFFER']):
            log.warning(f"SOCKET_BUFFER PARAMETER INVALID FOR MESH GROUP '{group['UID']}' ({group['SOCKET_BUFFER']!r}): "
                        f"USING THE SYSTEM DEFAULT")
            del group['SOCKET_BUFFER']


        # We need two of the next three parameter for the mesh_group to be valid
        packet_size_flag = False
        bandwidth_flag = False
        packet_per_second_flag = False

        # Validation of the PACKET_SIZE
        if "PACKET_SIZE" in group:
            packet_size_flag = True
            if not validate_packet_size(group['PACKET_SIZE']):
                group['PACKET_SIZE'] = DefaultValues.DEFAULT_PACKET_SIZE
                log.warning(f"PACKET_SIZE PARAMETER INVALID FOR SERVER GROUP '{group['UID']}': APPLYING DEFAULT OF '{DefaultValues.DEFAULT_PACKET_SIZE}'")

        # Validation of the BANDWIDTH
        if 'BANDWIDTH' in group:
            bandwidth_flag = True
            if not validate_bandwidth(group['BANDWIDTH']) >= 0:
                group['BANDWIDTH'] = DefaultValues.DEFAULT_BANDWIDTH
                log.warning(f"BANDWIDTH PARAMETER INVALID FOR SERVER GROUP '{group['UID']}': APPLYING DEFAULT OF '{DefaultValues.DEFAULT_BANDWIDTH}'")

        # Validation of the packet per second
        if 'PACKET_PER_SECOND' in group:
            if is_packet_per_second_valid(group['PACKET_PER_SECOND']):
                packet_per_second_flag = True

        # The three together: either the output of a previous validation (the third value was calculated from the two
        # others, nothing to redo: recalculating from the truncated PACKET_PER_SECOND made BANDWIDTH drift), or too many
        # parameters in a configuration written that way: PACKET_SIZE and PACKET_PER_SECOND win, as they always did
        # (the web interface refuses this combination, see rate_parameters_conflict)
        if packet_per_second_flag and bandwidth_flag and packet_size_flag:
            if rate_parameters_coherent(group['BANDWIDTH'], group['PACKET_SIZE'], group['PACKET_PER_SECOND']):
                log.debug(f"BANDWIDTH ({group['BANDWIDTH']}), PACKET_SIZE ({group['PACKET_SIZE']}) AND PACKET_PER_SECOND ({group['PACKET_PER_SECOND']}) ARE COHERENT FOR MESH GROUP '{group['UID']}'")
            else:
                log.warning(f"TOO MANY PARAMETERS IN MESH GROUP '{group['UID']}', YOU SHOULD SPECIFY ONLY TWO OF THE FOLLOWING PARAMETERS, THIRD ONE IS CALCULATED AUTOMATICALLY : PACKET_SIZE: {group['PACKET_SIZE']}, BANDWIDTH: {group['BANDWIDTH']}, PACKET_PER_SECOND: {group['PACKET_PER_SECOND']}. BANDWIDTH IS RECALCULATED FROM THE OTHER TWO")
                group['BANDWIDTH'] = str(int(group['PACKET_SIZE']) * int(group['PACKET_PER_SECOND']) * 8)

        # Calculate BANDWIDTH FROM PACKET_PER_SECOND AND PACKET_SIZE
        elif packet_per_second_flag and packet_size_flag:
            # octets x paquets/s x 8 = bits/s, l'unité de « iperf3 -b » (en octets/s le débit réel était 8 fois trop bas)
            group['BANDWIDTH'] = str(int(group['PACKET_SIZE']) * int(group['PACKET_PER_SECOND']) * 8)
            log.debug(f"CALCULATED BANDWITH ({group['BANDWIDTH']}), FROM PACKET_SIZE ({group['PACKET_SIZE']}) AND PACKET_PER_SECOND ({group['PACKET_PER_SECOND']})")

        # Calculate PACKET_PER_SECOND FROM BANDWIDTH AND PACKET_SIZE
        elif packet_size_flag and bandwidth_flag:
            bandwidth_bytes_per_seconds = get_bandwidth_bytes(group['BANDWIDTH'])
            group['PACKET_PER_SECOND'] = int(bandwidth_bytes_per_seconds / int(group['PACKET_SIZE']))
            log.debug(f"CALCULATED PACKET_PER_SECOND ({group['PACKET_PER_SECOND']}), FROM BANDWIDTH ({group['BANDWIDTH']}) AND PACKET_SIZE ({group['PACKET_SIZE']})")

        # Calculate PACKET_SIZE FROM BANDWIDTH AND PACKET_PER_SECOND
        elif bandwidth_flag and packet_per_second_flag:
            bandwidth_bytes_per_seconds = get_bandwidth_bytes(group['BANDWIDTH'])
            group['PACKET_SIZE'] = str(int(bandwidth_bytes_per_seconds / int(group['PACKET_PER_SECOND'])))
            log.debug(f"CALCULATED PACKET_SIZE ({group['PACKET_SIZE']}), FROM PACKET_PER_SECOND ({group['PACKET_PER_SECOND']}) AND BANDWIDTH ({group['BANDWIDTH']})")

        if [packet_per_second_flag, bandwidth_flag, packet_size_flag].count(True) <= 1:
            log.error(f"NOT ENOUGH PARAMETER IN MESH_GROUP '{group['UID']}', YOU NEED TO DEFINE 2 OUT OF THREE PARAMETERS. CURRENT DEFINED PARAMETERS STATE IS = PACKET_PER_SECOND: {packet_per_second_flag}, BANDWIDTH: {bandwidth_flag}, PACKET_SIZE: {packet_size_flag}")
            return False

        if int(group['PACKET_PER_SECOND']) < 1:  # moins d'un paquet par seconde : le pacing diviserait par zéro
            log.error(f"MESH_GROUP '{group['UID']}' SENDS LESS THAN ONE PACKET PER SECOND (BANDWIDTH '{group['BANDWIDTH']}', PACKET_SIZE '{group['PACKET_SIZE']}'): RAISE THE BANDWIDTH OR LOWER THE PACKET_SIZE")
            return False

        # CALCULATING PACING
        # DISTANCE BETWEEN PACKET IN A SECOND
        usec_in_a_sec = 1000000
        group['PACKET_PACING'] = int(usec_in_a_sec / int(group['PACKET_PER_SECOND']))
        log.debug(f"PACKET_PACING FOR MESH_GROUP '{group['UID']}' CALCULATED AND DEFINED AS '{group['PACKET_PACING']}'")

        # VALIDATING INTERVAL
        if "INTERVAL" in group:
            if not validate_interval(group['INTERVAL']):
                group['INTERVAL'] = DefaultValues.DEFAULT_INTERVAL
                log.warning(
                    f"INTERVAL PARAMETER INVALID FOR SERVER GROUP '{group['UID']}': APPLYING DEFAULT OF '{DefaultValues.DEFAULT_INTERVAL}'")
        else:
            group['INTERVAL'] = DefaultValues.DEFAULT_INTERVAL
            log.warning(
                f"BANDWIDTH PARAMETER NOT FOUND FOR SERVER GROUP '{group['UID']}': APPLYING DEFAULT OF '{DefaultValues.DEFAULT_INTERVAL}'")

    return True


def get_bandwidth_bytes(bandwidth):
    data = "0"
    multiplier = 1

    try:
        # If end with K, M or G, extract what precede (same suffixes as validate_bandwidth)
        if bandwidth[-1].lower() in BANDWIDTH_UNITS:
            multiplier = BANDWIDTH_UNITS[bandwidth[-1].lower()]
            data = bandwidth[0:-1]

        else:
            data = bandwidth

        try:
            float(data)
            return float(data) * multiplier / 8
        except ValueError:
            return -1

    except Exception as exc:
        log.error(f"get_bandwidth_bytes:{type(exc).__name__}:{exc}", exc_info=True)
        return -1


#################################################################################
### Generate the client configs (mesh part)
#################################################################################
def generate_client_config_mesh(_config, _dict_by_node_generated_config=None):
    if _dict_by_node_generated_config is None:
        # Avant : un dictionnaire par défaut partagé entre les appels (les sondes retirées et les ports d'une autre
        # configuration traversaient les appels)
        _dict_by_node_generated_config = {}
    dict_obj_connectors = {}
    dict_obj_listeners = {}
    _list_generated_pair_uid = set()
    selected = []  # (groupe, sonde, sonde) des paires retenues, dans l'ordre de parcours
    _dict_port_ref = {}
    _list_tuple_for_map_gen = []
    _dict_by_group_of_generated_tuple_for_map = {}

    #MESH_LISTENERS_PORT_RANGE per client
    # Affect port range per node, affect global, then overwrite with specific if config exist.
    listeners_ports = list(map(int, _config['SERVER']['MESH_LISTENERS_PORT_RANGE'].split('-')))
    for client in _config.get('SERVER_CLIENT', []):
        _dict_port_ref[client['UID']] = listeners_ports

    # Populating the port_ref for each client when there is a specific config that override the default
    for client in _config.get('SERVER_CLIENT', []):
        if 'MESH_LISTENERS_PORT_RANGE' in client:
            listeners_ports = list(map(int, client['MESH_LISTENERS_PORT_RANGE'].split('-')))
            _dict_port_ref[client['UID']] = listeners_ports

    # Ports stables : un flux qui existait garde son port d'écoute (sinon, retirer ou ajouter une sonde décalait ceux
    # de tous les flux suivants, relancés sans raison) ; un nouveau flux prend un port libre qu'aucun flux existant
    # ne réclame.
    port_ranges = {uid: (r[0], r[1]) for uid, r in _dict_port_ref.items()}
    previous_ports = previous_listener_ports(_dict_by_node_generated_config)
    taken_ports = {}

    # iterate over all mesh_group and generate config for every client
    for mesh_group in _config['MESH_GROUP']:

        if "DISABLED" in mesh_group:
            if mesh_group["DISABLED"]:
                continue

        # This list is used to fill a dictionary (_dict_by_group_of_generated_tuple_for_map) in which the keys are the mesh_group. We need to reinitialize it at each loop so that it contain only the nodes of the current group
        _list_tuple_for_map_gen = []

        # Loop over all client (une sonde en pause ne mesure rien et n'est mesurée par personne)
        for client in _config.get('SERVER_CLIENT', []):
            if client.get('PAUSED') is True:
                continue
            #Maybe client
            if 'MESH_GROUP_UID_LIST' in client:
                # if the current client is member of the current mesh_group
                if mesh_group['UID'] in client['MESH_GROUP_UID_LIST']:

                    # Loop over all mesh client
                    for client2 in _config.get('SERVER_CLIENT', []):
                        if client2.get('PAUSED') is True:
                            continue
                        # if the current client is member of the current mesh_group
                        if 'MESH_GROUP_UID_LIST' in client2:
                            if mesh_group['UID'] in client2['MESH_GROUP_UID_LIST']:

                                # process all client2 if it's not the current client. The goal is to generate connectors and listeners to all nodes in the mesh_group except current client.
                                if not client2['UID'] == client['UID']:

                                    # Topologie du groupe (maillage complet, hub & spoke, deux hubs) : paires retenues
                                    if not st_topology.allows(mesh_group, client['UID'], client2['UID']):
                                        continue

                                    # Clé en tuples : concaténée avec « _ » (autorisé dans un UID), (« AAAA », « DDDD_AAAA »)
                                    # et (« AAAA_DDDD », « AAAA ») donnaient la même chaîne et la seconde paire était perdue
                                    pair_UID_1 = (mesh_group['UID'], client['UID'], client2['UID'])
                                    pair_UID_2 = (mesh_group['UID'], client2['UID'], client['UID'])

                                    # Check if this pair has not already been done
                                    if not pair_UID_1 in _list_generated_pair_uid and not pair_UID_2 in _list_generated_pair_uid:

                                        # Adding pair UID so that we don't process the same pair when the loop stumble upon the other client2 as client1
                                        _list_generated_pair_uid.add(pair_UID_1)
                                        _list_generated_pair_uid.add(pair_UID_2)

                                        # Paire retenue ? INCLUDE_ONLY_CLIENT_UID / EXCLUDED_CLIENT_UID (st_topology.selects : avant, une sonde
                                        # qui fixait INCLUDE_ONLY pour un AUTRE groupe faisait ignorer ses EXCLUDED_CLIENT_UID de celui-ci)
                                        if not st_topology.selects(mesh_group, client, client2):
                                            continue

                                        # Once we excluded the node, we can create the dict that will be use to generate the map
                                        _list_tuple_for_map_gen.append((client['UID'], client2['UID']))
                                        _list_tuple_for_map_gen.append((client2['UID'], client['UID']))
                                        selected.append((mesh_group, client, client2))

        _dict_by_group_of_generated_tuple_for_map[mesh_group['UID']] = _list_tuple_for_map_gen

    # Ports : seuls les flux qui auront un écouteur réclament leur port précédent ; ceux des flux disparus ne sont que
    # évités (une sonde dont les pairs changent ne doit pas manquer de ports à cause des anciens), et une sonde derrière
    # un NAT n'écoute rien : elle ne consomme aucun port de sa plage.
    # Flux désactivés (lib/st_disabled_flows.py) : un sens coupé n'a ni écouteur ni port ; connecteur sans iperf3 ou
    # sans echo pour une sonde qui le sait (FLOW_SWITCHES)
    from lib import st_disabled_flows
    plans = {(mesh_group['UID'], client['UID'], client2['UID']): st_disabled_flows.plan_pair(mesh_group, client, client2)
             for mesh_group, client, client2 in selected}
    live_flows = set()
    for mesh_group, client, client2 in selected:
        listeners = plans[(mesh_group['UID'], client['UID'], client2['UID'])]["listeners"]
        if listeners[(client2['UID'], client['UID'])]:
            live_flows.add((mesh_group['UID'], client['UID'], client2['UID']))
        if listeners[(client['UID'], client2['UID'])]:
            live_flows.add((mesh_group['UID'], client2['UID'], client['UID']))
    reserved_ports, avoided_ports = {}, {}
    for key, port in previous_ports.items():
        (reserved_ports if key in live_flows else avoided_ports).setdefault(key[1], set()).add(port)

    for mesh_group, client, client2 in selected:
        # Adresse par laquelle chacun joint l'autre (lib/st_addresses.py) : forcée (OVERRIDE_DST_NODE_IP), sinon celle du
        # réseau qu'ils partagent, sinon l'adresse déclarée
        from lib import st_addresses
        client_ip = st_addresses.choose(client2, client)[0]
        client2_ip = st_addresses.choose(client, client2)[0]

        # Manage bidirectionnal connection in case there is a node behind a firewall/NAT
        # déclarée BEHIND_NAT, ou annoncée sortant seulement par la sonde (lib/st_nat.py)
        client_behind_nat = st_nat.outbound_only(client)
        client2_behind_nat = st_nat.outbound_only(client2)

        # Objets de CETTE paire seulement (avant : « in locals() » reprenait ceux de la paire précédente quand un côté
        # derrière un NAT n'en créait pas : connecteur vers soi-même, port d'écoute sur le client derrière le NAT)
        obj_listener_client_listener = obj_listener_client2_listener = None
        obj_connector_client_connector = obj_connector_client2_connector = None

        # Two client behind NAT, do not create connector/listener
        if client_behind_nat and client2_behind_nat:
            log.warning(f"CLIENT {client['UID']} AND {client2['UID']} ARE BOTH OUTBOUND ONLY (BEHIND A NAT OR NO INBOUND CONNECTION): NO MEASUREMENT BETWEEN THEM")
            continue

        plan = plans[(mesh_group['UID'], client['UID'], client2['UID'])]
        listen_on_client = plan["listeners"][(client2['UID'], client['UID'])]     # reçoit client2 → client
        listen_on_client2 = plan["listeners"][(client['UID'], client2['UID'])]
        to_client2 = plan["connectors"][(client['UID'], client2['UID'])]         # connecteur de client vers client2
        to_client = plan["connectors"][(client2['UID'], client['UID'])]

        # obtain a free port for the listeners (only a client that can receive a connection listens)
        # (0 : connecteur d'echo seul, sans iperf3 ni écouteur en face)
        listener_client1_port = listener_client2_port = 0
        if listen_on_client:
            listener_client1_port = take_port(
                port_ranges, client['UID'], previous_ports.get((mesh_group['UID'], client['UID'], client2['UID'])),
                reserved_ports, taken_ports, avoided_ports)
        if listen_on_client2:
            listener_client2_port = take_port(
                port_ranges, client2['UID'], previous_ports.get((mesh_group['UID'], client2['UID'], client['UID'])),
                reserved_ports, taken_ports, avoided_ports)

        # if this client can receive a connection, open a listener
        if listen_on_client:
            # add the listeners and connectors of the current pair
            obj_listener_client_listener = st_obj_mesh(syntraf_instance_type="LISTENER",
                                                       UID_CLIENT=client2['UID'],
                                                       UID_SERVER=client['UID'],
                                                       PORT=listener_client1_port,
                                                       INTERVAL=mesh_group['INTERVAL'],
                                                       BIND_ADDRESS=st_addresses.listener_bind(client, client_ip),
                                                       CLIENT_PARAM_DSCP=mesh_group['DSCP'],
                                                       MESH_GROUP=mesh_group['UID'],
                                                       CLIENT_PARAM_PACKET_SIZE=mesh_group['PACKET_SIZE'])

        # if the other client can receive a connection, create a connector
        if to_client2:
            obj_connector_client_connector = st_obj_mesh(syntraf_instance_type="CONNECTOR",
                                                         UID_CLIENT=client['UID'],
                                                         UID_SERVER=client2['UID'],
                                                         DESTINATION_ADDRESS=client2_ip,
                                                         PORT=listener_client2_port,
                                                         INTERVAL=mesh_group['INTERVAL'],
                                                         BANDWIDTH=mesh_group['BANDWIDTH'],
                                                         DSCP=mesh_group['DSCP'],
                                                         MESH_GROUP=mesh_group['UID'],
                                                         PACKET_SIZE=mesh_group['PACKET_SIZE'],
                                                         PACKET_PACING=mesh_group['PACKET_PACING'],
                                                         BIDIR=to_client2["BIDIR"], IPERF3=to_client2["IPERF3"],
                                                         ECHO=to_client2["ECHO"],
                                                         NAT_KEEPALIVE=bool(to_client2["BIDIR"]) and st_nat.flag(client.get("NAT_KEEPALIVE")),
                                                         **connector_socket_buffer(mesh_group))

        # if this client can receive a connection, open a listener
        if listen_on_client2:
            obj_listener_client2_listener = st_obj_mesh(syntraf_instance_type="LISTENER",
                                                        UID_CLIENT=client['UID'],
                                                        UID_SERVER=client2['UID'],
                                                        PORT=listener_client2_port,
                                                        INTERVAL=mesh_group['INTERVAL'],
                                                        BIND_ADDRESS=st_addresses.listener_bind(client2, client2_ip),
                                                        CLIENT_PARAM_DSCP=mesh_group['DSCP'],
                                                        MESH_GROUP=mesh_group['UID'],
                                                        CLIENT_PARAM_PACKET_SIZE=mesh_group['PACKET_SIZE'])

        # if the other client can receive a connection, create a connector
        if to_client:
            obj_connector_client2_connector = st_obj_mesh(syntraf_instance_type="CONNECTOR",
                                                          UID_CLIENT=client2['UID'],
                                                          UID_SERVER=client['UID'],
                                                          DESTINATION_ADDRESS=client_ip,
                                                          PORT=listener_client1_port,
                                                          INTERVAL=mesh_group['INTERVAL'],
                                                          BANDWIDTH=mesh_group['BANDWIDTH'],
                                                          DSCP=mesh_group['DSCP'],
                                                          MESH_GROUP=mesh_group['UID'],
                                                          PACKET_SIZE=mesh_group['PACKET_SIZE'],
                                                          PACKET_PACING=mesh_group['PACKET_PACING'],
                                                          BIDIR=to_client["BIDIR"], IPERF3=to_client["IPERF3"],
                                                          ECHO=to_client["ECHO"],
                                                          NAT_KEEPALIVE=bool(to_client["BIDIR"]) and st_nat.flag(client2.get("NAT_KEEPALIVE")),
                                                          **connector_socket_buffer(mesh_group))

        # Creating array inside dictionary before appending the objects
        for uid in (client['UID'], client2['UID']):
            dict_obj_listeners.setdefault(uid, [])
            dict_obj_connectors.setdefault(uid, [])

        # Adding listeners and connectors
        if obj_listener_client_listener is not None:
            dict_obj_listeners[client['UID']].append(obj_listener_client_listener)
        if obj_listener_client2_listener is not None:
            dict_obj_listeners[client2['UID']].append(obj_listener_client2_listener)
        if obj_connector_client_connector is not None:
            dict_obj_connectors[client['UID']].append(obj_connector_client_connector)
        if obj_connector_client2_connector is not None:
            dict_obj_connectors[client2['UID']].append(obj_connector_client2_connector)

    # We must validate if the MAX_BANDWIDTH clause is respected for each client
    for m_client in _config.get('SERVER_CLIENT', []):
        if 'MAX_BANDWIDTH' in m_client:
            sum_bandwidth = 0
            if m_client['UID'] in dict_obj_connectors:
                for l in dict_obj_connectors[m_client['UID']]:
                    if l.iperf3:  # un connecteur d'echo seul n'envoie pas de flux iperf3
                        sum_bandwidth += validate_bandwidth(l.bandwidth)
                max_bandwidth = validate_bandwidth(m_client['MAX_BANDWIDTH'])
                if sum_bandwidth > max_bandwidth:
                    log.error(f"MAX_BANDWIDTH '{max_bandwidth}' FOR CLIENT '{m_client['UID']}' EXCEEDED. ONE WAY SUM IS '{sum_bandwidth}'.")
                    from lib.st_updater import EXIT_RETRY_LATER  # configuration à corriger : réessayée plus tard (B233)
                    sys.exit(EXIT_RETRY_LATER)

    # Now, we need to add the final dictionary wrapping "LISTENER" and "CONNECTOR" by node
    # For doing that, we need to create a dictionary for each node and insert the listeners and connectors in it

    # Every declared client starts empty: a client left without any listener or connector (e.g. its only mesh group
    # was disabled from the webui) must not keep its previous edges.
    # Une sonde retirée de la configuration ne garde pas la sienne (elle comptait encore dans la capacité).
    declared = {client['UID'] for client in _config.get('SERVER_CLIENT', [])}
    # Construit à part, puis publié sonde par sonde d'une seule affectation : un autre fil (send_config d'une autre
    # session, interface) qui lit generated[uid] voit l'ancienne configuration complète ou la nouvelle complète, jamais
    # un mélange ni un dict vide transitoire. L'objet dict partagé garde son identité (d'autres fils le tiennent).
    fresh = {uid: {'LISTENERS': {}, 'CONNECTORS': {}} for uid in declared}
    for k, v in dict_obj_listeners.items():
        fresh.setdefault(k, {})['LISTENERS'] = {obj.theindexname(): obj.asdict() for obj in v}
    for k, v in dict_obj_connectors.items():
        fresh.setdefault(k, {})['CONNECTORS'] = {obj.theindexname(): obj.asdict() for obj in v}
    for uid in [u for u in _dict_by_node_generated_config if u not in declared]:
        del _dict_by_node_generated_config[uid]
    for uid, node_config in fresh.items():
        _dict_by_node_generated_config[uid] = node_config

    return _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map


#################################################################################
### Use the "port_ref" key of provided dictionary, associated with a
### UID to remove a port from the available list and return that port.
#################################################################################
class PortExhausted(ValueError):
    """Plus de port libre dans la plage des listeners d'un client (MESH_LISTENERS_PORT_RANGE)."""

    def __init__(self, uid):
        super().__init__(f"client '{uid}' has no free listener port left: widen MESH_LISTENERS_PORT_RANGE "
                         f"(server or client) or reduce its flows")
        self.uid = uid


def previous_listener_ports(generated):
    """{(mesh group, sonde qui écoute, sonde qui envoie): port} d'une configuration générée."""
    out = {}
    for node_config in list((generated or {}).values()):
        for listener in list(((node_config or {}).get('LISTENERS') or {}).values()):
            try:
                out[(listener['MESH_GROUP'], listener['UID_SERVER'], listener['UID_CLIENT'])] = int(listener['PORT'])
            except (KeyError, TypeError, ValueError):
                continue
    return out


def take_port(port_ranges, uid, wanted, reserved, taken, avoided=None):
    """Port d'écoute pour un flux de uid : wanted (son port précédent) s'il est encore dans la plage et libre ; sinon
    le plus haut port libre de la plage que ne réclame aucun flux existant (reserved) et que n'utilisait aucun flux
    disparu (avoided : évité tant qu'il reste autre chose, repris sinon). Comme avant, la borne basse de la plage n'est
    jamais attribuée."""
    low, high = port_ranges[uid]
    used = taken.setdefault(uid, set())
    if wanted is not None and low < wanted <= high and wanted not in used:
        used.add(wanted)
        return wanted
    blocked = used | reserved.get(uid, set())
    for skip in (blocked | (avoided or {}).get(uid, set()), blocked):
        for port in range(high, low, -1):
            if port not in skip:
                used.add(port)
                return port
    log.error("Port exhaustion encountered when generating client configuration. Please expand the "
              "MESH_LISTENERS_PORT_RANGE value.")
    raise PortExhausted(uid)


def find_free_port(_dict_port_ref, uid):
    assigned_port = 0
    for key, port_ref in _dict_port_ref.items():
        if key == uid:
            if (port_ref[1] - port_ref[0]) >= 1:
                assigned_port = port_ref[1]
                port_ref[1] -= 1
            else:
                log.error(
                    f"Port exhaustion encountered when generating client configuration. Please expand the MESH_LISTENERS_PORT_RANGE value.")
                # Avant : le port 0 était renvoyé et utilisé, produisant une config de listener invalide
                raise PortExhausted(uid)

    return assigned_port


def config_file_exist_info(_config, group, key, log):
    if key in _config[group]:

        if not len(_config[group][key]) <= 0:

            if file_exist(_config[group][key]):
                log.debug(
                    f"IS '{key}' SPECIFIED FILE '{_config[group][key]}' EXIST : YES")
            else:
                log.debug(
                    f"IS '{key}' SPECIFIED FILE '{_config[group][key]}' EXIST : NO")
                return False
        else:
            log.debug(
                f"IS '{key}' SPECIFIED FILE '{_config[group][key]}' EXIST : NO")
            return False
    else:
        return False
    return True


#################################################################################
### RETURN TRUE IF FILE EXIST
### USED BY config_file_exist()
#################################################################################
def file_exist(path):
    file = pathlib.Path(path)
    if not file.exists():
        return False
    return True


#################################################################################
### RUN "iperf3 -h" WITH A TIMEOUT ; NONE IF THE BINARY DOES NOT ANSWER (CAPABILITY CONSIDERED ABSENT)
#################################################################################
IPERF3_PROBE_TIMEOUT_S = 15


def _run_iperf3_help(args):
    # Un binaire qui bloque empêchait SYNTRAF de démarrer : sans réponse dans le délai, la capacité est absente.
    # Sortie dans un fichier temporaire plutôt que dans un tube : sous Windows, un tube tenu par un processus enfant
    # (script enveloppant iperf3) bloquerait la lecture même après kill().
    with tempfile.TemporaryFile() as out:
        with subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
            try:
                proc.wait(timeout=IPERF3_PROBE_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                log.error(f"IPERF BINARY {args[0]} DID NOT ANSWER '-h' WITHIN {IPERF3_PROBE_TIMEOUT_S} SECONDS")
                proc.kill()
                return None
        out.seek(0)
        return subprocess.CompletedProcess(args, proc.returncode, out.read())


#################################################################################
### RETURN TRUE IF IPERF SUPPORT TIMESTAMP
#################################################################################
def is_iperf3_support_skew_threshold(_config, iperf_bin_path):
    args = (iperf_bin_path, "-h")
    # Some version of iperf3 output help to stderr, merging both
    result = _run_iperf3_help(args)

    if result is None or not "--time-skew-threshold" in result.stdout.decode('utf-8', errors='replace'):
        log.error(f"DOES IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} SUPPORT TIME SKEW THRESHOLD (--time-skew-threshold) : NO")
        return False
    else:
        log.debug(
            f"DOES IPERF BINARY {iperf_bin_path} SUPPORT TIME SKEW THRESHOLD (--time-skew-threshold) : YES")
        return True


#################################################################################
### RETURN TRUE IF IPERF SUPPORT TIMESTAMP
#################################################################################
def is_iperf3_support_timestamp(_config, iperf_bin_path):
    args = (iperf_bin_path, "-h")
    # Some version of iperf3 output help to stderr, merging both
    result = _run_iperf3_help(args)

    if result is None or not "--timestamps" in result.stdout.decode('utf-8', errors='replace'):
        log.error(
            f"DOES IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} SUPPORT TIMESTAMP (--timestamps) : NO")
        log.error("See : https://github.com/esnet/iperf/issues/909")
        return False
    else:
        log.debug(
            f"DOES IPERF BINARY {iperf_bin_path} SUPPORT TIMESTAMP (--timestamps) : YES")
        return True


#################################################################################
### RETURN TRUE IF IPERF BUILT WITH SSL
#################################################################################
def is_iperf3_support_ssl(_config, iperf_bin_path):
    args = (iperf_bin_path, "-h")
    # Some version of iperf3 output help to stderr, merging both
    result = _run_iperf3_help(args)

    if result is None or not "--rsa-private-key-path" in result.stdout.decode('utf-8', errors='replace'):
        log.error(
            f"DOES IPERF BINARY {_config['GLOBAL']['IPERF3_BINARY_PATH']} SUPPORT AUTHENTICATION (--rsa-private-key-path, --authorized-users-path, --rsa-public-key-path) : NO")
        return False
    else:
        log.debug(
            f"DOES IPERF BINARY {iperf_bin_path} SUPPORT AUTHENTICATION (--rsa-private-key-path, --authorized-users-path, --rsa-public-key-path) : YES")
        return True


#################################################################################
### RETURN FALSE IF PORT IS ALREADY TAKEN FOR THE SPECIFIED IP
#################################################################################
def is_port_available(ip, port):
    # validation du port qui sera utilisé
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.1)
    location = (ip, int(port))
    result = sock.connect_ex(location)

    if result == 0:
        log.error(
            f"IS PORT {port} ALREADY IN USE: YES")
        return False
    else:
        log.debug(
            f"IS PORT {port} ON {ip} ALREADY IN USE: NO")

    sock.close()
    return True


#################################################################################
### VALIDATE IF STRING IS IP OR VALID HOSTNAME
#################################################################################
def is_ip_or_hostname_valid(ip_host, config_name):
    retval = False

    if not ip_host:
        return False

    x = re.findall(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", ip_host)
    if not x:
        # validation DNS
        log.debug(
            f"IS {config_name} '{ip_host}' MATCH IP ADDRESS REGEX : NO, MAYBE A HOSTNAME?")
        retval = False
        try:
            x = re.findall(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", str(socket.gethostbyname(ip_host)))
            if x:
                log.debug(
                    f"IS {config_name} '{ip_host}' RESOLVE TO A VALID IP : YES")
                retval = True
            else:
                log.error(
                    f"IS {config_name} '{ip_host}' RESOLVE TO A VALID IP : NO")
                retval = False
        except Exception as exc:
            log.error(
                f"IS {config_name} '{ip_host}' RESOLVE TO A VALID IP : NO")
            retval = False
    else:
        log.debug(f"IS {config_name} '{ip_host}' A VALID IP : YES")
        retval = True

    return retval


#################################################################################
### VALIDATE IF STRING IS A VALID PORT NUMBER
#################################################################################
def is_port_valid(port, config_name):
    try:
        if port.isdigit():
            if not (1 <= int(port) <= 65534):
                log.error(
                    f"IS {config_name} '{port}' >= 1 AND <= 65534 : NO")
                return False
            else:
                log.debug(
                    f"IS {config_name} '{port}' >= 1 AND <= 65534 : YES")
        else:
            log.error(f"IS {config_name} '{port}' AN INTEGER : NO")
            return False

    except Exception as exc:
        log.error(f"is_port_valid:{type(exc).__name__}:{exc}", exc_info=True)

    return True
