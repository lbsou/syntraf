from lib.st_global import DefaultValues
from lib.st_files import open_private
from lib.st_logging import *
import pathlib
import toml
from lib import st_toml
import logging
import sys
log = logging.getLogger("syntraf." + __name__)


#################################################################################
### READ CONFIG FILE
#################################################################################
def read_conf(config_file):
    p = pathlib.Path(config_file)
    if not p.is_file():
        log.error(f"IS CONFIG FILE {p.absolute()} EXIST : NO")
        return False, None

    # Reading TOML config file
    try:
        config = st_toml.load(p)

    except st_toml.DecodeError as err:
        log.error(f"IS CONFIG FILE {p.absolute()} DECODING SUCCESSFUL : NO")
        log.error(f"{err}")
        return False, None
    except TypeError as err:
        log.error(f"IS CONFIG FILE {p.absolute()} DECODING SUCCESSFUL : NO")
        log.error(f"{err}")
        return False, None
    return True, config


#################################################################################
### READ TOML
#################################################################################
def read_toml(config_file_path):
    p = pathlib.Path(config_file_path)
    if not p.is_file():
        log.error(f"UNABLE TO OPEN '{p.absolute()}', FILE DOES NOT EXIST")
        return False
    try:
        config = st_toml.load(p)
    except st_toml.DecodeError as err:
        log.error(f"DECODING OF FILE '{p.absolute()}' FAILED")
        log.error(f"{err}")
        return False
    except TypeError as err:
        log.error(f"DECODING OF FILE '{p.absolute()}' FAILED")
        log.error(f"{err}")
        return False
    return config


#################################################################################
### WRITE TOML
#################################################################################
def write_toml(config, config_file_path):
    p = pathlib.Path(config_file_path)
    if not p.is_file():
        log.error(f"UNABLE TO OPEN '{p.absolute()}', FILE DOES NOT EXIST")
        return False
    text = st_toml.dumps(config)
    try:  # un fichier qui ne se relirait pas à l'identique n'est jamais écrit (SYNTRAF ne redémarrerait plus)
        same = st_toml.loads(text) == config
    except st_toml.DecodeError:
        same = False
    if not same:
        log.error(f"CONFIG NOT WRITTEN TO '{p.absolute()}': IT WOULD NOT READ BACK IDENTICALLY")
        return False
    try:
        with open_private(p) as toml_file:  # la configuration d'un client contient son jeton
            toml_file.write(text)
    except TypeError as err:
        log.error(f"AN ERROR OCCURED WHILE WRITING CONFIG TO FILE '{p.absolute()}'")
        log.error(f"{err}")
        return False
    return True