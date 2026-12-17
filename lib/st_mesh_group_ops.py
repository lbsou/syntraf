"""Opérations de la webui sur les mesh groups et sur les versions de la configuration.

Indépendant de Flask : chaque fonction reçoit `state`, le dictionnaire partagé avec le reste du serveur
(app.config dans la webui) :
  config, config_file_path, _dict_by_node_generated_config, _dict_by_group_of_generated_tuple_for_map,
  dict_of_clients, dict_of_commands_for_network_clients

Principe de chaque changement :
  1. on part du fichier de configuration (la vérité sur disque) et on y applique le changement ;
  2. on revalide tous les mesh groups comme au démarrage (champs calculés : paquets par seconde, espacement) ;
  3. on génère la config des clients sur une copie : refus si un client dépasse son MAX_BANDWIDTH ;
  4. aperçu (dry_run) : on s'arrête là et on renvoie le diff et les clients touchés ;
  5. sinon : écriture du fichier (version + audit), application à la config en mémoire, puis demande de
     reconnexion aux clients connectés dont la config a changé (chacun ne relance que les flux modifiés).
"""
import contextlib
import contextvars
import copy
import math
import ipaddress
import logging
import os
import re
import threading
import time

import toml

from lib import st_config_store as store
from lib import st_capacity
from lib import st_cc_commands
from lib import st_flow_catalog
from lib import st_herald, st_syslog
from lib import st_nat
from lib import st_toml
from lib import st_topology

# Confirmation explicite d'un changement qui franchit le seuil d'alerte de capacité (posée par l'API, ?confirm=1)
CONFIRMED = contextvars.ContextVar("syntraf_large_change_confirmed", default=False)
from lib.st_conf_validation import (PortExhausted, validate_bandwidth, validate_dscp, validate_packet_size, validate_interval,
                                    validate_socket_buffer,
                                    validate_uid, validate_group, generate_client_config_mesh,
                                    validate_excluded_client, validate_override_dst_node_ip,
                                    config_validation_database, explode_profile, rate_parameters_conflict, FQDN)

log = logging.getLogger("syntraf." + __name__)

EDITABLE_FIELDS = ("BANDWIDTH", "DSCP", "PACKET_SIZE", "INTERVAL", "SOCKET_BUFFER")
OPTIONAL_FIELDS = ("SOCKET_BUFFER",)  # vide : le défaut du système
FIELD_MESSAGES = {
    "UID": "4 to 50 characters: letters, digits, '_' or '-'",
    "BANDWIDTH": "A positive rate, e.g. 200K or 1.5M (bits per second)",
    "DSCP": "An integer between 0 and 63",
    "PACKET_SIZE": "An integer between 16 and 65507 (bytes)",
    "INTERVAL": "An integer between 1 and 60 (seconds)",
    "SOCKET_BUFFER": "Empty (system default), or 4096 to 16M bytes, e.g. 512K or 2M",
    "MEMBER_UIDS": "Declared clients only",
}


class OpError(Exception):
    """Refus d'une opération : status suit la sémantique HTTP (400, 404, 409, 422, 500)."""

    def __init__(self, status, message, fields=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.fields = fields or {}


# ---------------------------------------------------------------------------------------------------------- lecture

def read_disk(state):
    try:
        return st_toml.load(state["config_file_path"])
    except (OSError, st_toml.DecodeError) as exc:
        raise OpError(500, f"Unable to read the configuration file: {exc}")


def list_groups(state):
    """Mesh groups tels qu'écrits dans le fichier, avec le nombre de membres, le débit sortant par membre, et les
    valeurs effectives (EFFECTIVE) : celles du profil quand le groupe en utilise un."""
    cfg = read_disk(state)
    groups = copy.deepcopy(cfg.get("MESH_GROUP", []))
    for g in groups:
        effective = copy.deepcopy(g)
        if effective.get("IPERF3_PROFILE"):
            explode_profile(effective, cfg)
        g["EFFECTIVE"] = {k: effective.get(k) for k in EDITABLE_FIELDS
                          if k not in OPTIONAL_FIELDS or effective.get(k)}  # tampon : seulement s'il est réglé
        g["MEMBER_UIDS"] = _members(cfg, g["UID"])
        g["MEMBERS"] = n = len(g["MEMBER_UIDS"])
        bandwidth = _ok(lambda x: validate_bandwidth(x) >= 0, effective.get("BANDWIDTH")) and validate_bandwidth(effective["BANDWIDTH"])
        g["TOPOLOGY"], g["HUBS"] = st_topology.topology(g), st_topology.hubs(g)
        g["FLOWS"] = st_topology.flow_count(g, n)
        g["KBPS_OUT"] = {role: count * (bandwidth or 0) / 1000 for role, count in st_topology.outgoing(g, n).items()}
        g["BW_PER_NODE_KBPS"] = max(g["KBPS_OUT"].values()) if n else 0
        g["DISABLED"] = g.get("DISABLED", False) is True
    return groups


def get_group(state, uid):
    for g in list_groups(state):
        if g["UID"] == uid:
            return g
    raise OpError(404, f"Mesh group '{uid}' not found")


class _QuietFilter(logging.Filter):
    """Pendant la validation d'une saisie, les messages des fonctions de validation du démarrage (ERROR pour toute
    valeur invalide) ne vont pas au journal : un champ refusé est déjà signalé dans le formulaire."""
    local = threading.local()

    def filter(self, record):
        return not getattr(self.local, "quiet", False)


_VALIDATION_LOGGER = logging.getLogger("syntraf.lib.st_conf_validation")
_QUIET = _QuietFilter()
_VALIDATION_LOGGER.addFilter(_QUIET)


@contextlib.contextmanager
def _quiet():
    previous = getattr(_QUIET.local, "quiet", False)
    _QUIET.local.quiet = True
    try:
        yield
    finally:
        _QUIET.local.quiet = previous


def field_errors(values, with_uid=False, optional=False):
    """Erreurs par champ du formulaire : {"BANDWIDTH": "message", ...} (vide si tout est valide).
    optional : un champ vide est accepté (groupe dont un profil fournit les valeurs)."""
    v = {k: str(values.get(k, "")).strip() for k in ("UID",) + EDITABLE_FIELDS}
    checks = {
        "BANDWIDTH": lambda x: validate_bandwidth(x) > 0,
        "DSCP": validate_dscp,
        "PACKET_SIZE": validate_packet_size,
        "INTERVAL": lambda x: _digits(x) and validate_interval(x),
        "SOCKET_BUFFER": validate_socket_buffer,
    }
    if with_uid:
        checks["UID"] = validate_uid
    errors = {}
    for name, check in checks.items():
        if (optional or name in OPTIONAL_FIELDS) and name != "UID" and not v[name]:
            continue
        try:
            with _quiet():
                ok = bool(v[name]) and check(v[name])
        except Exception:  # noqa: BLE001 - les fonctions de validation lèvent parfois sur une entrée invalide
            ok = False
        if not ok:
            errors[name] = FIELD_MESSAGES[name]
    alert_email = st_herald.group_setting_error(values.get("ALERT_EMAIL"))
    if alert_email:
        errors["ALERT_EMAIL"] = alert_email
    return errors


# ----------------------------------------------------------------------------------------------------- mesh groups

def create(state, values, actor, dry_run=False):
    uid = str(values.get("UID", "")).strip()
    _raise_on_field_errors(values, with_uid=True, optional=bool(str(values.get("IPERF3_PROFILE", "") or "").strip()))
    cfg = read_disk(state)
    _check_profile_reference(cfg, values)
    if _find(cfg, uid) is not None:
        raise OpError(409, f"Mesh group '{uid}' already exists", {"UID": "This name is already used"})
    before = copy.deepcopy(cfg)
    new = {"UID": uid}
    _apply_form(new, values)
    _apply_members(cfg, uid, values)
    _apply_topology(cfg, new, values)
    cfg.setdefault("MESH_GROUP", []).append(new)  # premier groupe d'un serveur neuf
    _refuse_rate_conflicts(before, cfg, values)
    return dict(_commit(state, cfg, actor, "CREATE_MESH_GROUP", f"Mesh group '{uid}' created", dry_run), uid=uid)


def update(state, uid, values, actor, dry_run=False):
    _raise_on_field_errors(values, optional=bool(str(values.get("IPERF3_PROFILE", "") or "").strip()))
    cfg = read_disk(state)
    _check_profile_reference(cfg, values)
    g = _require(cfg, uid)
    before = copy.deepcopy(cfg)
    _apply_form(g, values)
    _apply_members(cfg, uid, values)
    _apply_topology(cfg, g, values)
    _refuse_rate_conflicts(before, cfg, values)
    return dict(_commit(state, cfg, actor, "UPDATE_MESH_GROUP", f"Mesh group '{uid}' updated", dry_run), uid=uid)


def set_disabled(state, uid, disabled, actor, dry_run=False):
    cfg = read_disk(state)
    g = _require(cfg, uid)
    if disabled:
        g["DISABLED"] = True
    else:
        g.pop("DISABLED", None)
    action = "DISABLE_MESH_GROUP" if disabled else "ENABLE_MESH_GROUP"
    # deux phrases entières (et non un verbe inséré) : chacune a sa traduction dans l'interface
    summary = f"Mesh group '{uid}' disabled" if disabled else f"Mesh group '{uid}' enabled"
    return dict(_commit(state, cfg, actor, action, summary, dry_run), uid=uid)


def set_disabled_flows(state, values, actor, dry_run=False):
    """Désactive ou réactive des mesures entre deux sondes, sens par sens, dans un ou plusieurs mesh groups
    (lib/st_disabled_flows.py : différence, jamais remplacement)."""
    from lib import st_disabled_flows as df
    cfg = read_disk(state)
    before = copy.deepcopy(cfg)
    try:
        groups = df.apply_change(cfg, values if isinstance(values, dict) else {}, actor)
    except df.RuleError as exc:
        raise OpError(422, exc.message, exc.fields)
    # Rien à écrire (ex. réactiver là où rien n'est coupé) : ni version ni entrée d'audit — sauf si la configuration en
    # service diverge du disque (édition à la main) : _commit la réaligne, comme avant
    # (la configuration en service a passé clean() : la comparer au disque nettoyé de même, sinon une entrée invalide
    # sur le disque ferait écrire une version à chaque appel)
    cleaned = copy.deepcopy(cfg)
    with _quiet():
        for g in cleaned.get("MESH_GROUP", []):
            df.clean(g, _VALIDATION_LOGGER)
    rules = lambda c: {g.get("UID"): g.get(df.KEY) for g in c.get("MESH_GROUP", [])}  # noqa: E731
    if cfg == before and rules(state["config"]) == rules(cleaned):
        return {"impact": None, "message": "Nothing to change", "diff": "", "affected_clients": [],
                "reconnected_clients": [], "reconfigured_clients": [], "recreated_databases": [],
                "restart_required": [], "dry_run": dry_run, "mesh_groups": groups}
    a, b, where = values["A"], values["B"], ", ".join(groups)
    if values["ACTION"] == "disable":
        action = "DISABLE_FLOWS"
        summary = f"Measurements disabled between {a} and {b} in {where}: {df.REASON_LABELS[values['REASON']]}"
    else:
        action = "ENABLE_FLOWS"
        summary = f"Measurements re-enabled between {a} and {b} in {where}"
    return dict(_commit(state, cfg, actor, action, summary, dry_run), mesh_groups=groups)


def delete(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    g = _require(cfg, uid)
    members = _members(cfg, uid)
    if members:
        raise OpError(409, f"Mesh group '{uid}' is used by {len(members)} client(s): {', '.join(members)}")
    cfg["MESH_GROUP"].remove(g)
    from lib import st_targets
    st_targets.forget_group(cfg, uid)  # ses attributions de cibles aussi (une cible sans sonde reste, signalée)
    return dict(_commit(state, cfg, actor, "DELETE_MESH_GROUP", f"Mesh group '{uid}' deleted", dry_run), uid=uid)


def duplicate(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    clone = copy.deepcopy(_require(cfg, uid))
    names = {g["UID"] for g in cfg["MESH_GROUP"]}
    new_uid, n = f"{uid}_COPY", 0
    while new_uid in names:
        n += 1
        new_uid = f"{uid}_COPY{n}"
    clone["UID"] = new_uid
    for hub in clone.get("HUBS") or []:  # les hubs sont membres de leur groupe : ils rejoignent la copie
        client = _find_by(cfg.get("SERVER_CLIENT", []), "UID", hub)
        if client is not None and new_uid not in client.setdefault("MESH_GROUP_UID_LIST", []):
            client["MESH_GROUP_UID_LIST"].append(new_uid)
    cfg.setdefault("MESH_GROUP", []).append(clone)
    result = _commit(state, cfg, actor, "DUPLICATE_MESH_GROUP", f"Mesh group '{uid}' duplicated as '{new_uid}'",
                     dry_run)
    return dict(result, uid=new_uid)


# ------------------------------------------------------------------------------------------------ profils iperf3

PROFILE_FIELDS = ("BANDWIDTH", "DSCP", "PACKET_SIZE", "INTERVAL", "SOCKET_BUFFER")
# Profils de départ : écrits par l'installateur d'un serveur neuf (packaging/templates/install.sh et install.ps1,
# mêmes valeurs : test_packaging le vérifie) et proposés par la page Profils aux serveurs déjà installés
SUGGESTED_PROFILES = [
    {"UID": "VOIX_G711", "DESCRIPTION": "Téléphonie standard (G.711, 20 ms)", "BANDWIDTH": "87K", "DSCP": "46",
     "PACKET_SIZE": "172", "INTERVAL": "1", "CODEC": "G711"},
    {"UID": "VOIX_G729", "DESCRIPTION": "Téléphonie compressée (G.729, 20 ms)", "BANDWIDTH": "31K", "DSCP": "46",
     "PACKET_SIZE": "32", "INTERVAL": "1", "CODEC": "G729"},
    {"UID": "VIDEO", "DESCRIPTION": "Vidéoconférence (AF41)", "BANDWIDTH": "2M", "DSCP": "34",
     "PACKET_SIZE": "1200", "INTERVAL": "1"},
    {"UID": "DONNEES", "DESCRIPTION": "Trafic ordinaire (best effort)", "BANDWIDTH": "1M", "DSCP": "0",
     "PACKET_SIZE": "1400", "INTERVAL": "1"},
    {"UID": "LIEN_FAIBLE", "DESCRIPTION": "Liens lents ou facturés : Starlink, LTE/5G", "BANDWIDTH": "64K",
     "DSCP": "0", "PACKET_SIZE": "1200", "INTERVAL": "1"},
]


def list_profiles(state):
    """Profils iperf3 tels qu'écrits dans le fichier, avec les mesh groups qui les utilisent (USED_BY)."""
    cfg = read_disk(state)
    rows = copy.deepcopy(cfg.get("IPERF3_PROFILE", []))
    for p in rows:
        p["USED_BY"] = [g["UID"] for g in cfg.get("MESH_GROUP", []) if g.get("IPERF3_PROFILE") == p.get("UID")]
    return rows


def add_suggested_profiles(state, actor, dry_run=False):
    """Ajoute les profils suggérés absents ; un profil du même nom n'est jamais modifié."""
    cfg = read_disk(state)
    have = {p.get("UID") for p in cfg.get("IPERF3_PROFILE", [])}
    added = [dict(p) for p in SUGGESTED_PROFILES if p["UID"] not in have]
    if not added:
        return {"added": [], "message": "All the suggested profiles are already there"}
    cfg.setdefault("IPERF3_PROFILE", []).extend(added)
    names = [p["UID"] for p in added]
    result = _commit(state, cfg, actor, "ADD_SUGGESTED_PROFILES", f"Suggested profiles added: {', '.join(names)}",
                     dry_run)
    return dict(result, added=names)


def create_profile(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    _raise(_profile_field_errors(values, with_uid=True))
    if _find_by(cfg.get("IPERF3_PROFILE", []), "UID", uid) is not None:
        raise OpError(409, f"Profile '{uid}' already exists", {"UID": "This name is already used"})
    before = copy.deepcopy(cfg)
    p = {"UID": uid}
    _apply_profile_form(p, values)
    cfg.setdefault("IPERF3_PROFILE", []).append(p)
    _refuse_rate_conflicts(before, cfg, values)
    return dict(_commit(state, cfg, actor, "CREATE_PROFILE", f"Profile '{uid}' created", dry_run), uid=uid)


def update_profile(state, uid, values, actor, dry_run=False):
    """Modifie un profil : les mesh groups qui l'utilisent sont régénérés et leurs membres se reconnectent."""
    cfg = read_disk(state)
    p = _find_by(cfg.get("IPERF3_PROFILE", []), "UID", uid)
    if p is None:
        raise OpError(404, f"Profile '{uid}' not found")
    _raise(_profile_field_errors(values))
    before = copy.deepcopy(cfg)
    _apply_profile_form(p, values)
    _refuse_rate_conflicts(before, cfg, values)
    return dict(_commit(state, cfg, actor, "UPDATE_PROFILE", f"Profile '{uid}' updated", dry_run), uid=uid)


def delete_profile(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    p = _find_by(cfg.get("IPERF3_PROFILE", []), "UID", uid)
    if p is None:
        raise OpError(404, f"Profile '{uid}' not found")
    used_by = [g["UID"] for g in cfg.get("MESH_GROUP", []) if g.get("IPERF3_PROFILE") == uid]
    if used_by:
        raise OpError(409, f"Profile '{uid}' is used by mesh group(s): {', '.join(used_by)}")
    cfg["IPERF3_PROFILE"].remove(p)
    return dict(_commit(state, cfg, actor, "DELETE_PROFILE", f"Profile '{uid}' deleted", dry_run), uid=uid)


def _profile_field_errors(values, with_uid=False):
    """Chaque valeur est facultative (le mesh group garde alors la sienne), mais il en faut au moins une."""
    present = {k for k in PROFILE_FIELDS if str(values.get(k, "") or "").strip()}
    # Seules les valeurs données sont validées (avant : les autres étaient remplacées par une valeur fictive « 1 »,
    # invalide pour une taille de paquet, et le validateur l'écrivait en ERROR dans le journal du serveur)
    errors = field_errors(values, with_uid, optional=True)
    from lib.st_quality import CODECS
    codec = str(values.get("CODEC", "") or "").strip().upper()
    if codec and codec not in CODECS:
        errors["CODEC"] = f"Empty, or a voice codec for the MOS: {', '.join(CODECS)}"
    sensitivity = str(values.get("BASELINE_SENSITIVITY", "") or "").strip()
    if sensitivity and not _check_float_range(1, 10)(sensitivity):
        errors["BASELINE_SENSITIVITY"] = "Empty (the server's setting), or 1 (strict) to 10 (lenient)"
    if not present and not errors:
        raise OpError(400, "A profile needs at least one value (bandwidth, DSCP, packet size, interval or socket buffer)",
                      {k: "At least one value is needed" for k in PROFILE_FIELDS})
    return errors


def _apply_profile_form(p, values):
    for key in PROFILE_FIELDS + ("DESCRIPTION", "CODEC", "BASELINE_SENSITIVITY"):
        value = str(values.get(key, "") or "").strip()
        if key == "CODEC":
            value = value.upper()
        if value:
            p[key] = value
        else:
            p.pop(key, None)
    p.pop("PACKET_PER_SECOND", None)  # recalculé depuis le débit et la taille, comme pour les mesh groups


def _refuse_rate_conflicts(before, after, values):
    """Refuse BANDWIDTH + PACKET_SIZE + PACKET_PER_SECOND donnés ensemble (directement ou par le profil) sans se
    correspondre : validate_group écraserait le débit en silence. Un groupe déjà écrit ainsi dans le fichier reste
    modifiable ailleurs : seule une combinaison nouvelle ou aux valeurs changées est refusée. L'interface n'écrit jamais
    PACKET_PER_SECOND (elle le retire) : il vient d'un fichier édité à la main, du groupe ou de son profil."""
    old = {g.get("UID"): rate_parameters_conflict(g, before) for g in before.get("MESH_GROUP", [])}
    offending = [g.get("UID") for g in after.get("MESH_GROUP", [])
                 if rate_parameters_conflict(g, after) not in (None, old.get(g.get("UID")))]
    if not offending:
        return
    names = ", ".join(repr(u) for u in offending)
    message = f"Too many rate parameters in mesh group(s) {names}: bandwidth, packet size and packets per second are all set, directly or by a profile. Keep two of the three, the third is calculated"
    fields = [k for k in ("BANDWIDTH", "PACKET_SIZE") if str(values.get(k, "") or "").strip()]
    raise OpError(400, "Some fields are invalid", {k: message for k in fields or ("BANDWIDTH", "PACKET_SIZE")})


def _check_profile_reference(cfg, values):
    """Le profil existe, et aucune valeur n'est donnée pour un champ qu'il fixe : le profil a priorité, une telle
    valeur serait ignorée en silence (elle est donc refusée, avec la valeur du profil dans le message)."""
    profile = str(values.get("IPERF3_PROFILE", "") or "").strip()
    if not profile:
        return
    p = _find_by(cfg.get("IPERF3_PROFILE", []), "UID", profile)
    if p is None:
        raise OpError(400, "Some fields are invalid", {"IPERF3_PROFILE": f"Profile '{profile}' does not exist"})
    conflicts = {k: f"Set by profile {profile} ({p[k]}): leave it empty, or change the profile"
                 for k in EDITABLE_FIELDS if p.get(k) and str(values.get(k, "") or "").strip()}
    if conflicts:
        raise OpError(400, "Some fields are set by the profile", conflicts)


# --------------------------------------------------------------------------------------------- section SERVER

SERVER_FIELDS = ("BIND_ADDRESS", "SERVER_PORT", "MESH_LISTENERS_PORT_RANGE", "SERVER_X509_CERTIFICATE",
                 "SERVER_X509_PRIVATE_KEY", "WEBUI_BIND_ADDRESS", "WEBUI_PORT", "WEBUI_X509_CERTIFICATE",
                 "WEBUI_X509_PRIVATE_KEY", "METRICS_ALLOW")
SERVER_BOOL_FIELDS = ("WEBUI_TLS",  # interface web en HTTPS (certificat donné, sinon autosigné)
                      "REQUIRE_KEY_PROOF")  # refuser un client qui ne prouve pas détenir sa clé (versions anciennes)
SERVER_LIVE_KEYS = ("TOKEN", "MESH_LISTENERS_PORT_RANGE",  # appliquées à chaud ; les autres au redémarrage
                    "MAX_FLOWS_PER_CLIENT", "MAX_TOTAL_FLOWS", "FLOW_ALERT_ADDED", "FLOW_ALERT_RATIO",
                    "REQUIRE_KEY_PROOF", "METRICS_ALLOW")
SERVER_MESSAGES = {
    "METRICS_ALLOW": "Empty, or IP addresses / networks separated by commas, e.g. 10.0.0.5, 192.168.1.0/24",
    "BIND_ADDRESS": "An IP address of this server, or 0.0.0.0 for all interfaces",
    "SERVER_PORT": "A port between 1 and 65534",
    "MESH_LISTENERS_PORT_RANGE": "A port range such as 15000-15100",
    "SERVER_X509_CERTIFICATE": "Path of a readable certificate file on the server; empty for a self-signed certificate",
    "SERVER_X509_PRIVATE_KEY": "Path of a readable private key file, given together with the certificate",
    "WEBUI_BIND_ADDRESS": "An IP address of this server, or 0.0.0.0 for all interfaces (127.0.0.1: this host only)",
    "WEBUI_PORT": "A port between 1 and 65535, other than the control port",
    "WEBUI_X509_CERTIFICATE": "Path of a readable certificate file on the server; empty for a self-signed certificate",
    "WEBUI_X509_PRIVATE_KEY": "Path of a readable private key file, given together with the certificate",
}
TOKEN_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,50}$")


def get_server(state):
    """Réglages de la section SERVER tels qu'écrits (sans les jetons), et ceux en service (RUNNING)."""
    disk_server = read_disk(state).get("SERVER", {})
    live_server = state["config"].get("SERVER", {})
    row = {k: disk_server.get(k, "") for k in SERVER_FIELDS + tuple(st_capacity.DEFAULTS)}
    row.update({k: bool(disk_server.get(k)) for k in SERVER_BOOL_FIELDS})
    row["CAPACITY_DEFAULTS"] = {k: str(v) for k, v in st_capacity.DEFAULTS.items()}
    row["RUNNING"] = {k: live_server.get(k, "") for k in SERVER_FIELDS if not isinstance(live_server.get(k), bytes)}
    row["LIVE_KEYS"] = list(SERVER_LIVE_KEYS)
    row["CONTROL_KEY_SHA256"] = _control_key_fingerprint(live_server)
    return row


def _control_key_fingerprint(live_server):
    """Empreinte de la clé du canal de contrôle, à recopier dans CLIENT.SERVER_CERT_SHA256."""
    try:
        from lib import st_identity
        with open(live_server.get("SERVER_X509_CERTIFICATE", ""), "rb") as f:
            return st_identity.spki_sha256(st_identity.pem_to_der(f.read()))
    except Exception:  # noqa: BLE001 - simple information
        return ""


def update_server(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    _raise(dict(_server_field_errors(values), **st_capacity.limit_errors(values)))
    server = cfg.setdefault("SERVER", {})
    for key in SERVER_FIELDS + tuple(st_capacity.DEFAULTS):
        value = str(values.get(key, "") or "").strip()
        if value:
            server[key] = value
        else:
            server.pop(key, None)
    for key in SERVER_BOOL_FIELDS:
        if key in values:  # absent d'un ancien appel : inchangé
            if _bool_text(values.get(key)):
                server[key] = True
            else:
                server.pop(key, None)
    return _commit(state, cfg, actor, "UPDATE_SERVER", "Server settings updated", dry_run)


def _server_field_errors(values):
    v = {k: str(values.get(k, "") or "").strip() for k in SERVER_FIELDS}
    errors = {}
    if v["BIND_ADDRESS"]:
        try:
            ipaddress.ip_address(v["BIND_ADDRESS"])
        except ValueError:
            errors["BIND_ADDRESS"] = SERVER_MESSAGES["BIND_ADDRESS"]
    if v["SERVER_PORT"] and not (_digits(v["SERVER_PORT"]) and 1 <= int(v["SERVER_PORT"]) <= 65534):
        errors["SERVER_PORT"] = SERVER_MESSAGES["SERVER_PORT"]
    if v["WEBUI_BIND_ADDRESS"]:
        try:
            ipaddress.ip_address(v["WEBUI_BIND_ADDRESS"])
        except ValueError:
            errors["WEBUI_BIND_ADDRESS"] = SERVER_MESSAGES["WEBUI_BIND_ADDRESS"]
    if v["WEBUI_PORT"] and not (_digits(v["WEBUI_PORT"]) and 1 <= int(v["WEBUI_PORT"]) <= 65535
                                and v["WEBUI_PORT"] != (v["SERVER_PORT"] or "6531")):
        errors["WEBUI_PORT"] = SERVER_MESSAGES["WEBUI_PORT"]
    wcert, wkey = v["WEBUI_X509_CERTIFICATE"], v["WEBUI_X509_PRIVATE_KEY"]
    if wcert or wkey:
        if not (wcert and os.path.isfile(wcert)):
            errors["WEBUI_X509_CERTIFICATE"] = SERVER_MESSAGES["WEBUI_X509_CERTIFICATE"]
        if not (wkey and os.path.isfile(wkey)):
            errors["WEBUI_X509_PRIVATE_KEY"] = SERVER_MESSAGES["WEBUI_X509_PRIVATE_KEY"]
    if v["MESH_LISTENERS_PORT_RANGE"] and not _valid_port_range(v["MESH_LISTENERS_PORT_RANGE"]):
        errors["MESH_LISTENERS_PORT_RANGE"] = SERVER_MESSAGES["MESH_LISTENERS_PORT_RANGE"]
    if v["METRICS_ALLOW"] and metrics_allow_networks(v["METRICS_ALLOW"]) is None:
        errors["METRICS_ALLOW"] = SERVER_MESSAGES["METRICS_ALLOW"]
    cert, key = v["SERVER_X509_CERTIFICATE"], v["SERVER_X509_PRIVATE_KEY"]
    if cert or key:  # le certificat et sa clé vont ensemble
        if not (cert and os.path.isfile(cert)):
            errors["SERVER_X509_CERTIFICATE"] = SERVER_MESSAGES["SERVER_X509_CERTIFICATE"]
        if not (key and os.path.isfile(key)):
            errors["SERVER_X509_PRIVATE_KEY"] = SERVER_MESSAGES["SERVER_X509_PRIVATE_KEY"]
    return errors


def metrics_allow_networks(text):
    """Adresses et réseaux autorisés à lire /metrics sans jeton (collecteurs : VictoriaMetrics, Prometheus, Zabbix…),
    ou None si le texte n'est pas valide."""
    import ipaddress
    nets = []
    for part in re.split(r"[,\s]+", str(text or "").strip()):
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                return None
    return nets


def _apply_live_server(live, old_disk, new_disk):
    """Reporte à chaud les clés de SERVER_LIVE_KEYS ; renvoie les clés qui attendent un redémarrage."""
    old_server, new_server = old_disk.get("SERVER", {}), new_disk.get("SERVER", {})
    live_server = live.setdefault("SERVER", {})
    if old_server.get("TOKEN") != new_server.get("TOKEN"):
        tokens = live_server.setdefault("TOKEN", {})
        # Sur place (la boucle d'authentification garde une référence à ce dictionnaire), sans jamais le vider : une
        # authentification entre-temps ne verrait plus les jetons inchangés
        fresh = copy.deepcopy(new_server.get("TOKEN", {}))
        for name in [n for n in tokens if n not in fresh]:
            tokens.pop(name, None)
        tokens.update(fresh)
    if old_server.get("METRICS_ALLOW") != new_server.get("METRICS_ALLOW"):
        live_server["METRICS_ALLOW"] = new_server.get("METRICS_ALLOW", "")
    if bool(old_server.get("REQUIRE_KEY_PROOF")) != bool(new_server.get("REQUIRE_KEY_PROOF")):
        live_server["REQUIRE_KEY_PROOF"] = bool(new_server.get("REQUIRE_KEY_PROOF"))
    if old_server.get("MESH_LISTENERS_PORT_RANGE") != new_server.get("MESH_LISTENERS_PORT_RANGE"):
        from lib.st_global import DefaultValues
        live_server["MESH_LISTENERS_PORT_RANGE"] = new_server.get("MESH_LISTENERS_PORT_RANGE",
                                                                  DefaultValues.DEFAULT_PORT_RANGE)
    return _restart_keys(old_disk, new_disk)


def _herald_changed(old_disk, new_disk):
    """Réglages des courriels ou destinataires d'un mesh group modifiés."""
    old_g, new_g = old_disk.get("GLOBAL", {}) or {}, new_disk.get("GLOBAL", {}) or {}
    emails = lambda cfg: {g.get("UID"): g.get("ALERT_EMAIL") for g in cfg.get("MESH_GROUP", []) or []}  # noqa: E731
    return any(old_g.get(k) != new_g.get(k) for k in st_herald.KEYS) or emails(old_disk) != emails(new_disk)


def _restart_keys(old_disk, new_disk):
    """Réglages modifiés qui ne prennent effet qu'au redémarrage du serveur : ["SERVER.SERVER_PORT", "GLOBAL", ...]."""
    keys = []
    for section in sorted(set(old_disk) | set(new_disk)):
        if section in LIVE_SECTIONS:
            continue
        old, new = old_disk.get(section), new_disk.get(section)
        live_keys = {"SERVER": SERVER_LIVE_KEYS, "GLOBAL": GLOBAL_LIVE_KEYS}.get(section)
        if live_keys is not None and isinstance(old or {}, dict) and isinstance(new or {}, dict):
            old, new = old or {}, new or {}
            keys += [f"{section}.{k}" for k in sorted(set(old) | set(new))
                     if k not in live_keys and old.get(k) != new.get(k)]
        elif old != new:
            keys.append(section)
    return keys


# ---------------------------------------------------------------------------------------- journalisation

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
LOGGING_FIELDS = ("LOG_LEVEL", "LOG_FORWARD_LEVEL", "LOG_MAX_SIZE_PER_FILE_MB", "LOG_FILE_TO_KEEP", "LOG_RETENTION_DAYS")
LOGGING_DEFAULTS = {"LOG_LEVEL": "INFO", "LOG_FORWARD_LEVEL": "INFO", "LOG_MAX_SIZE_PER_FILE_MB": "10",
                    "LOG_FILE_TO_KEEP": "5", "LOG_RETENTION_DAYS": ""}
GLOBAL_LIVE_KEYS = st_herald.KEYS + ("LOG_LEVEL", "LOG_FORWARD_LEVEL", "LOG_RETENTION_DAYS", "WATCHDOG_CHECK_RATE",
                    "IPERF3_TIME_SKEW_THRESHOLD", "IPERF3_CONNECT_TIMEOUT", "LATENCY", "LATENCY_PORT", "BASELINE",
                    "BASELINE_SENSITIVITY", "BASELINE_MARGIN_LOSS", "BASELINE_MARGIN_JITTER", "BASELINE_MARGIN_RTT",
                    "BASELINE_MARGIN_MOS", "BASELINE_MARGIN_TCP", "BASELINE_OPEN_AFTER",
                    "BASELINE_CLOSE_AFTER", "PATH_TRACE_ON_ALERT", "REACHABILITY_CHECK", "UPDATE_CHECK", "UPDATE_PROXY", "INTERNAL_NETWORKS",
                    "VPN_NETWORKS", "VPN_MODE",
                    "CLOCK_OFFSET_MAX_MS",
                    "CLOCK_DRIFT_MAX_PPM") + st_syslog.KEYS
# Réglages transmis aux clients à leur connexion : un changement les fait se reconnecter pour les recevoir
GLOBAL_SENT_TO_CLIENTS = (("LOG_FORWARD_LEVEL", "INFO"), ("IPERF3_TIME_SKEW_THRESHOLD", None),
                          ("IPERF3_CONNECT_TIMEOUT", None), ("LATENCY", True), ("LATENCY_PORT", "8620"))
LOGGING_MESSAGES = {
    "LOG_LEVEL": "DEBUG, INFO, WARNING, ERROR or CRITICAL",
    "LOG_FORWARD_LEVEL": "DEBUG, INFO, WARNING, ERROR or CRITICAL",
    "LOG_MAX_SIZE_PER_FILE_MB": "An integer between 1 and 100",
    "LOG_FILE_TO_KEEP": "An integer between 1 and 50",
    "LOG_RETENTION_DAYS": "Empty (no age limit), or a number of days between 1 and 3650",
}


def get_logging(state):
    g = read_disk(state).get("GLOBAL", {})
    row = {k: str(g.get(k, LOGGING_DEFAULTS[k])) for k in LOGGING_FIELDS}
    row["LIVE_KEYS"] = list(GLOBAL_LIVE_KEYS)
    return row


def update_logging(state, values, actor, dry_run=False):
    v = {k: str(values.get(k, "") or "").strip() for k in LOGGING_FIELDS}
    errors = {}
    for key in ("LOG_LEVEL", "LOG_FORWARD_LEVEL"):
        if v[key].upper() not in LOG_LEVELS:
            errors[key] = LOGGING_MESSAGES[key]
    for key, low, high in (("LOG_MAX_SIZE_PER_FILE_MB", 1, 100), ("LOG_FILE_TO_KEEP", 1, 50)):
        if not (_digits(v[key]) and low <= int(v[key]) <= high):
            errors[key] = LOGGING_MESSAGES[key]
    if v["LOG_RETENTION_DAYS"] and not (_digits(v["LOG_RETENTION_DAYS"]) and 1 <= int(v["LOG_RETENTION_DAYS"]) <= 3650):
        errors["LOG_RETENTION_DAYS"] = LOGGING_MESSAGES["LOG_RETENTION_DAYS"]
    _raise(errors)
    cfg = read_disk(state)
    g = cfg.setdefault("GLOBAL", {})
    for key in LOGGING_FIELDS:
        value = v[key].upper() if key in ("LOG_LEVEL", "LOG_FORWARD_LEVEL") else v[key]
        if value == LOGGING_DEFAULTS[key] and key not in g:
            continue  # valeur par défaut d'un réglage absent du fichier : il reste absent
        if value:
            g[key] = value
        else:
            g.pop(key, None)
    return _commit(state, cfg, actor, "UPDATE_LOGGING", "Logging settings updated", dry_run)


def _apply_live_global(live, old_disk, new_disk):
    """Reporte à chaud les réglages de journalisation ; renvoie True si le niveau transmis par les clients change."""
    old_g, new_g = old_disk.get("GLOBAL", {}), new_disk.get("GLOBAL", {})
    live_g = live.setdefault("GLOBAL", {})
    for key in GLOBAL_LIVE_KEYS:
        if old_g.get(key) != new_g.get(key):
            if key in new_g:
                live_g[key] = new_g[key]
            else:
                live_g.pop(key, None)
    if old_g.get("LOG_LEVEL") != new_g.get("LOG_LEVEL") and new_g.get("LOG_LEVEL"):
        level = logging.getLevelName(str(new_g["LOG_LEVEL"]).upper())
        if isinstance(level, int):
            syntraf_logger = logging.getLogger("syntraf")
            syntraf_logger.setLevel(level)
            for handler in syntraf_logger.handlers:
                if not handler.__class__.__name__ == "ForwardHandler":
                    handler.setLevel(level)
    if any(old_g.get(k) != new_g.get(k) for k in st_syslog.KEYS):
        st_syslog.install(live_g)
    return old_g.get("LOG_FORWARD_LEVEL", "INFO") != new_g.get("LOG_FORWARD_LEVEL", "INFO")


# ---------------------------------------------------------------------------------------- renvoi syslog

SYSLOG_BOOLS = ("SYSLOG_INCLUDE_CLIENTS", "SYSLOG_TLS_VERIFY")


def get_syslog(state):
    g = read_disk(state).get("GLOBAL", {})
    row = {k: "" if g.get(k) is None else str(g.get(k)) for k in st_syslog.KEYS}
    row["STATUS"] = st_syslog.FORWARDER.status()
    return row


def update_syslog(state, values, actor, dry_run=False):
    """Collecteur syslog (SIEM) ; sans hôte, le renvoi est désactivé. Appliqué à chaud."""
    v = {k: str(values.get(k, "") if values.get(k) is not None else "").strip() for k in st_syslog.KEYS}
    _raise(st_syslog.setting_errors(v))
    cfg = read_disk(state)
    g = cfg.setdefault("GLOBAL", {})
    for key in st_syslog.KEYS:
        value = v[key]
        if key in SYSLOG_BOOLS:
            value = _bool_text(value) if value else None
        elif key in ("SYSLOG_PROTOCOL", "SYSLOG_FORMAT", "SYSLOG_FACILITY"):
            value = value.lower()
        elif key == "SYSLOG_LEVEL":
            value = value.upper()
        if value is None or value == "":
            g.pop(key, None)
        else:
            g[key] = value
    return _commit(state, cfg, actor, "UPDATE_SYSLOG", "Syslog forwarding updated", dry_run)


def syslog_test(state, actor):
    if not st_syslog.FORWARDER.settings.enabled:
        raise OpError(409, "Syslog forwarding is not configured: set a collector first")
    return st_syslog.FORWARDER.send_test(actor)


# ---------------------------------------------------------------------------------- courriels d'alerte (HERALD)

def get_notifications(state):
    """Réglages des courriels d'alerte, sans le mot de passe du relais (seulement s'il est défini), et leur état."""
    g = read_disk(state).get("GLOBAL", {})
    row = {k: "" if g.get(k) is None else str(g.get(k)) for k in st_herald.KEYS if k != "SMTP_PASSWORD"}
    row["SMTP_PASSWORD_SET"] = bool(g.get("SMTP_PASSWORD"))
    row["STATUS"] = st_herald.HERALD.status()
    return row


def _password_reusable(new, old):
    """Un mot de passe enregistré peut resservir : même relais, même utilisateur, et ni chiffrement ni vérification du
    certificat affaiblis (sinon il partirait en clair ou vers un relais non vérifié) ; les renforcer ne le redemande pas."""
    n, o = st_herald.Settings.from_global(new), st_herald.Settings.from_global(old)
    # en clair < chiffré sans vérification < chiffré vérifié (la vérification n'agit pas en clair ; starttls et ssl
    # chiffrent tous deux)
    level = lambda s: 0 if s.security == "none" else (2 if s.tls_verify else 1)  # noqa: E731
    return (n.host, n.user) == (o.host, o.user) and level(n) >= level(o)


def update_notifications(state, values, actor, dry_run=False):
    """Relais SMTP et destinataires par défaut ; sans relais, les courriels sont désactivés. Appliqué à chaud.
    Mot de passe vide : celui du fichier est gardé pour le même utilisateur (la page ne le reçoit jamais) ; sans
    utilisateur ou sans relais, il est retiré."""
    v = {k: str(values.get(k, "") if values.get(k) is not None else "").strip() for k in st_herald.KEYS}
    v["SMTP_PASSWORD"] = str(values.get("SMTP_PASSWORD") or "")  # un mot de passe peut commencer par une espace
    _raise(st_herald.setting_errors(dict(values, **{k: v[k] for k in v if k != "SMTP_PASSWORD"},
                                         SMTP_PASSWORD=v["SMTP_PASSWORD"])))
    cfg = read_disk(state)
    g = cfg.setdefault("GLOBAL", {})
    if not v["SMTP_HOST"]:
        v["SMTP_PASSWORD"] = ""  # désactivé : les autres réglages restent, pas le mot de passe
    elif not v["SMTP_PASSWORD"] and v["SMTP_USER"]:
        # un compte, c'est un relais et un utilisateur : le mot de passe n'est gardé que pour les mêmes, jamais envoyé à
        # un autre hôte ; un utilisateur sans mot de passe ne pourrait pas s'authentifier
        if not (_password_reusable(v, g) and g.get("SMTP_PASSWORD")):
            _raise({"SMTP_PASSWORD": "Enter the password of this user"})
        v["SMTP_PASSWORD"] = str(g["SMTP_PASSWORD"])
    if not v["SMTP_USER"]:
        v["SMTP_PASSWORD"] = ""
    for key in st_herald.KEYS:
        value = v[key]
        if key in st_herald.BOOLS:
            value = _bool_text(value) if value else None
        elif key in ("SMTP_SECURITY", "ALERT_EMAIL_LANGUAGE"):
            value = value.lower()
        elif key == "ALERT_EMAIL_TO":
            value = ", ".join(st_herald.parse_addresses(value))
        if value is None or value == "":
            g.pop(key, None)
        else:
            g[key] = value
    return _commit(state, cfg, actor, "UPDATE_NOTIFICATIONS", "Alert emails updated", dry_run)


def notifications_test(state, values, actor):
    """Courriel d'essai à la liste par défaut, ou aux adresses données (TO) ; attend la réponse du relais."""
    to_text = str((values or {}).get("TO") or "").strip()
    if to_text and not (st_herald.addresses_ok(to_text) and st_herald.parse_addresses(to_text)):
        raise OpError(400, "Some fields are invalid", {"TO": st_herald.MESSAGES["ALERT_EMAIL_TO"]})
    to = tuple(st_herald.parse_addresses(to_text)) or None
    if not st_herald.HERALD.settings.enabled:
        raise OpError(409, "Alert emails are not configured: set an SMTP relay first")
    try:
        result = st_herald.HERALD.send_test(to, actor=actor)
    except ValueError as exc:
        raise OpError(409, str(exc))
    to_text = ", ".join(result["to"])
    # deux phrases entières : chacune a sa traduction dans l'interface
    summary = f"Test email sent to {to_text}" if result["ok"] else f"Test email to {to_text} failed: {result['error']}"
    store.log_event(state["config_file_path"], actor, "NOTIFICATIONS_TEST", summary)
    return result


# ------------------------------------------------------------------------------------------ section GLOBAL

def _bool_text(v):
    return str(v).strip().lower() in ("true", "1", "yes", "on")


def _check_float_range(low, high):
    def check(v):
        try:
            return low <= float(v) <= high
        except ValueError:
            return False
    return check


GLOBAL_FIELDS = {
    # clé : (contrôle, message, booléen ?)
    "WATCHDOG_CHECK_RATE": (_check_float_range(0.1, 86400), "Seconds between two watchdog passes, 0.1 to 86400", False),
    "IPERF3_TIME_SKEW_THRESHOLD": (lambda v: _digits(v) and 1 <= int(v) <= 86400,
                                   "Seconds of clock difference tolerated by iperf3 authentication, 1 to 86400", False),
    "IPERF3_CONNECT_TIMEOUT": (lambda v: _digits(v) and 1 <= int(v) <= 60,
                               "Seconds given to iperf3 to connect to its peer, 1 to 60", False),
    "LATENCY": (lambda v: True, "", True),
    "LATENCY_PORT": (lambda v: _digits(v) and 1 <= int(v) <= 65535, "A UDP port, 1 to 65535", False),
    "BASELINE": (lambda v: True, "", True),
    "PATH_TRACE_ON_ALERT": (lambda v: True, "", True),
    "UPDATE_CHECK": (lambda v: True, "", True),
    "INTERNAL_NETWORKS": (lambda v: (lambda r: bool(r[0]) and not r[1])(
                              __import__("lib.st_addresses", fromlist=["x"]).parse_networks(v)),
                          "Networks separated by commas, e.g. 10.0.0.0/8, 172.16.0.0/12", False),
    "VPN_NETWORKS": (lambda v: (lambda r: bool(r[0]) and not r[1])(
                         __import__("lib.st_addresses", fromlist=["x"]).parse_networks(v)),
                     "Networks separated by commas, e.g. 10.251.0.0/16", False),
    "VPN_MODE": (lambda v: v.lower() in ("split", "full"), "split (split tunneling) or full (full tunnel)", False),
    "UPDATE_PROXY": (lambda v: __import__("lib.st_github_update", fromlist=["x"]).valid_proxy(v),
                     "A proxy URL: http://proxy.example:3128 (user:password@ allowed)", False),
    "REACHABILITY_CHECK": (lambda v: True, "", True),
    "CLOCK_OFFSET_MAX_MS": (_check_float_range(1, 3600000), "Milliseconds, 1 to 3600000", False),
    "CLOCK_DRIFT_MAX_PPM": (_check_float_range(0.1, 10000), "Parts per million, 0.1 to 10000", False),
    "BASELINE_SENSITIVITY": (_check_float_range(1, 10),
                             "Width of the baseline band, in robust deviations: 1 (strict) to 10 (lenient)", False),
    "BASELINE_MARGIN_LOSS": (_check_float_range(0, 100), "Loss percentage points, 0 to 100", False),
    "BASELINE_MARGIN_JITTER": (_check_float_range(0, 10000), "Milliseconds, 0 to 10000", False),
    "BASELINE_MARGIN_RTT": (_check_float_range(0, 10000), "Milliseconds, 0 to 10000", False),
    "BASELINE_MARGIN_MOS": (_check_float_range(0, 4), "MOS points, 0 to 4", False),
    "BASELINE_MARGIN_TCP": (_check_float_range(0, 100), "Percent of the usual bitrate, 0 to 100", False),
    "BASELINE_OPEN_AFTER": (lambda v: _digits(v) and 1 <= int(v) <= 60, "Minutes, 1 to 60", False),
    "BASELINE_CLOSE_AFTER": (lambda v: _digits(v) and 1 <= int(v) <= 60, "Minutes, 1 to 60", False),
    "LOG_TO": (lambda v: v.lower() in ("stdout", "file", "all"), "stdout, file or all", False),
    "IPERF3_AUTH": (lambda v: True, "", True),
    "LOG_PURGE_ON_START": (lambda v: True, "", True),
}
GLOBAL_READ_ONLY = ("LOGDIR",)  # imposé par l'option -l au démarrage
# Un programme exécuté par le serveur et le dossier où il écrit ses clés : jamais modifiables à distance (un
# appelant de l'API ferait exécuter n'importe quel fichier) ; seulement dans le fichier de configuration
GLOBAL_FILE_ONLY = ("IPERF3_BINARY_PATH", "IPERF3_RSA_KEY_DIRECTORY")
GLOBAL_TRUE_BY_DEFAULT = ("LATENCY", "BASELINE", "PATH_TRACE_ON_ALERT", "REACHABILITY_CHECK", "UPDATE_CHECK")
FILE_ONLY_MESSAGE = "Set in the configuration file on the server only"



def get_global(state):
    g = read_disk(state).get("GLOBAL", {})
    live = state["config"].get("GLOBAL", {})
    row = {k: ("" if g.get(k) is None else str(g.get(k))) for k in GLOBAL_FIELDS}
    row["RUNNING"] = {k: str(live.get(k)) for k in GLOBAL_FIELDS if live.get(k) is not None}
    for k in GLOBAL_TRUE_BY_DEFAULT:  # absents du fichier : actifs (la page ne doit pas les montrer éteints)
        row["RUNNING"].setdefault(k, "True")
    from lib.st_github_update import mask_proxy  # jamais le mot de passe du proxy hors du fichier
    for d in (row, row["RUNNING"]):
        if d.get("UPDATE_PROXY"):
            d["UPDATE_PROXY"] = mask_proxy(d["UPDATE_PROXY"])
    row["READ_ONLY"] = {k: live.get(k) for k in GLOBAL_READ_ONLY if live.get(k)}
    row["FILE_ONLY"] = {k: str(g.get(k) or live.get(k) or "") for k in GLOBAL_FILE_ONLY}
    row["LIVE_KEYS"] = [k for k in GLOBAL_FIELDS if k in GLOBAL_LIVE_KEYS]
    return row


def _default_switch(key):
    """Valeur d'un interrupteur GLOBAL absent de la configuration (None : inconnue, il sera écrit)."""
    from lib.st_global import DefaultValues
    if key in GLOBAL_TRUE_BY_DEFAULT:
        return True
    return {"IPERF3_AUTH": DefaultValues.DEFAULT_IPERF3_AUTH,
            "LOG_PURGE_ON_START": DefaultValues.DEFAULT_LOG_PURGE_ON_START}.get(key)


def update_global(state, values, actor, dry_run=False):
    """Réglages GLOBAL hors journalisation (celle-ci : update_logging). Vides : valeur par défaut au démarrage."""
    # Un interrupteur décoché arrive à False : « false », pas vide (vide = réglage retiré, donc valeur par défaut,
    # si bien qu'on ne pouvait rien désactiver depuis l'interface)
    v = {k: ("false" if values.get(k) is False else str(values.get(k, "") or "").strip()) for k in GLOBAL_FIELDS}
    errors = {k: GLOBAL_FIELDS[k][1] for k in GLOBAL_FIELDS
              if v[k] and not GLOBAL_FIELDS[k][2] and not _ok(GLOBAL_FIELDS[k][0], v[k])}
    cfg = read_disk(state)
    current = cfg.get("GLOBAL", {})
    from lib.st_github_update import mask_proxy
    stored_proxy = str(current.get("UPDATE_PROXY") or "")
    if stored_proxy and v["UPDATE_PROXY"] == mask_proxy(stored_proxy):
        v["UPDATE_PROXY"] = stored_proxy  # renvoyé masqué par la page : inchangé
        errors.pop("UPDATE_PROXY", None)
    for key in GLOBAL_FILE_ONLY:  # absent ou inchangé : accepté (anciens appels) ; autre valeur : refusée
        given = str(values.get(key, "") or "").strip()
        if given and given != str(current.get(key, "") or ""):
            errors[key] = FILE_ONLY_MESSAGE
    _raise(errors)
    g = cfg.setdefault("GLOBAL", {})
    live = state["config"].get("GLOBAL", {})
    for key, (_, _, is_bool) in GLOBAL_FIELDS.items():
        running = live.get(key)
        if running is None and is_bool:  # absent en service aussi : c'est sa valeur par défaut qui s'applique
            running = _default_switch(key)
        same_as_running = running is not None and (
            (is_bool and _bool_text(v[key]) == (running if isinstance(running, bool) else _bool_text(running)))
            or (not is_bool and v[key].lower() == str(running).lower()))
        if key not in g and same_as_running:
            continue  # valeur par défaut en service d'un réglage absent du fichier : il reste absent
        if not v[key]:
            g.pop(key, None)
        elif is_bool:
            g[key] = _bool_text(v[key])
        else:
            g[key] = v[key].lower() if key in ("LOG_TO", "VPN_MODE") else v[key]
    return _commit(state, cfg, actor, "UPDATE_GLOBAL", "Global settings updated", dry_run)


# ------------------------------------------------------------------------------------------ redémarrage

def restart_server(state, actor):
    """Demande au superviseur (st_updater) d'arrêter proprement SYNTRAF et de le relancer, dans les 5 s.
    La réponse part avant : la webui se reconnecte quand le serveur est revenu."""
    from lib import st_updater
    from lib.st_global import DefaultValues
    if not os.environ.get(st_updater.ENV_CHILD):
        raise OpError(409, "This server is not started through its supervisor (syntraf.py run by the service): "
                           "restart the service itself (systemctl restart, or the Windows service)")
    store.log_event(state["config_file_path"], actor, "RESTART_SERVER", "Server restart requested")
    st_updater.request_restart(str(DefaultValues.SYNTRAF_INSTALL_DIR))
    log.warning(f"SERVER RESTART REQUESTED BY {actor}")
    return {"message": "Restarting: the server will be back in a few seconds"}


# --------------------------------------------------------------------------------------- jetons partagés

def list_tokens(state):
    """Jetons partagés ([SERVER.TOKEN]) : noms seulement, jamais les valeurs."""
    tokens = read_disk(state).get("SERVER", {}).get("TOKEN", {})
    return [{"NAME": name} for name in tokens]


def create_token(state, values, actor, dry_run=False):
    """Crée un jeton aléatoire ; sa valeur n'est renvoyée qu'ici, une seule fois."""
    import secrets
    name = str(values.get("NAME", "") or "").strip()
    if not TOKEN_NAME.match(name):
        raise OpError(400, "Some fields are invalid", {"NAME": "1 to 50 characters: letters, digits, '_', '.' or '-'"})
    cfg = read_disk(state)
    tokens = cfg.setdefault("SERVER", {}).setdefault("TOKEN", {})
    if name in tokens:
        raise OpError(409, f"Token '{name}' already exists", {"NAME": "This name is already used"})
    value = secrets.token_urlsafe(32)
    tokens[name] = value
    result = _commit(state, cfg, actor, "CREATE_TOKEN", f"Token '{name}' created", dry_run)
    return dict(result, name=name, token=None if dry_run else value)


def delete_token(state, name, actor, dry_run=False):
    cfg = read_disk(state)
    tokens = cfg.get("SERVER", {}).get("TOKEN", {})
    if name not in tokens:
        raise OpError(404, f"Token '{name}' not found")
    relying = [c["UID"] for c in cfg.get("SERVER_CLIENT", []) if not c.get("TOKEN")]
    if len(tokens) == 1 and relying:
        raise OpError(409, f"'{name}' is the last shared token and {len(relying)} client(s) still use a shared token: "
                           f"{', '.join(relying)}. Give them their own token first.")
    del tokens[name]
    return _commit(state, cfg, actor, "DELETE_TOKEN", f"Token '{name}' revoked", dry_run)


def reveal_token(state, name, actor):
    """Valeur d'un jeton, pour configurer un client ; chaque consultation est inscrite au journal d'audit."""
    tokens = read_disk(state).get("SERVER", {}).get("TOKEN", {})
    if name not in tokens:
        raise OpError(404, f"Token '{name}' not found")
    store.log_event(state["config_file_path"], actor, "REVEAL_TOKEN", f"Token '{name}' revealed")
    return tokens[name]


# ------------------------------------------------------------------------------------------ mises à jour

def server_update_status(state):
    """Mise à jour du serveur depuis GitHub (lib/st_github_update.py) : dernière vérification et état du superviseur."""
    from lib import st_github_update as gu, st_updater
    from lib.st_global import DefaultValues
    st = dict(gu.CHECKER.status or {"latest": None, "available": False, "checked_at": None, "note": None,
                                     "error": None, "url": None, "published_at": None})
    st["current"] = DefaultValues.SYNTRAF_VERSION
    st["supervised"] = bool(os.environ.get(st_updater.ENV_CHILD))
    proxy = gu.proxy_of(state["config"])
    st["proxy"] = gu.mask_proxy(proxy) if proxy else None
    sv = st_updater.read_state(str(DefaultValues.SYNTRAF_INSTALL_DIR))
    st["release"] = os.environ.get(st_updater.ENV_RELEASE)
    st["pending"] = (sv.get("pending") or {}).get("id")
    st["last_failed"] = (sv.get("failed") or [None])[-1]
    st["enabled"] = str((state["config"].get("GLOBAL", {}) or {}).get("UPDATE_CHECK", True)).lower() \
        not in ("false", "0", "no", "off")
    return st


def server_update_check(state):
    from lib import st_github_update as gu
    from lib.st_global import DefaultValues
    gu.CHECKER.run_now(state["config"], DefaultValues.SYNTRAF_VERSION)
    return server_update_status(state)


def server_update_apply(state, actor):
    """Installe la dernière release signée de GitHub ; le superviseur bascule dessus dans les secondes qui suivent,
    et revient à la version actuelle si la nouvelle ne démarre pas."""
    import sys as _sys
    from lib import st_github_update as gu, st_updater
    from lib.st_global import DefaultValues
    if not os.environ.get(st_updater.ENV_CHILD):
        raise OpError(409, "This server is not started through its supervisor (syntraf.py run by the service): "
                           "update it with its installation package")
    repo = str((state["config"].get("GLOBAL", {}) or {}).get("UPDATE_REPOSITORY") or gu.REPOSITORY)
    proxy = gu.proxy_of(state["config"])
    try:
        out = gu.apply(lambda url: gu.http_get(url, proxy), DefaultValues.SYNTRAF_VERSION, str(DefaultValues.SYNTRAF_INSTALL_DIR),
                       _sys.executable, repo)
    except gu.UpdateError as exc:
        raise OpError(409, f"Not updated: {exc}")
    except (OSError, ValueError) as exc:
        detail = str(getattr(exc, "reason", None) or exc)
        via = f" through the proxy {gu.mask_proxy(proxy)}" if proxy else ""
        raise OpError(502, f"Not updated: GitHub unreachable{via} ({detail.replace(proxy, gu.mask_proxy(proxy)) if proxy else detail})")
    except st_updater.UpdateError as exc:
        raise OpError(409, f"Not updated: {exc}")
    store.log_event(state["config_file_path"], actor, "UPDATE_SERVER",
                    f"Server updated from GitHub to {out['version']} ({out['release']})")
    msg = f"Installing {out['version']}: the server restarts on it within seconds, and goes back to {DefaultValues.SYNTRAF_VERSION} by itself if it does not come up."
    return dict(out, message=msg)


def builtin_release():
    from lib import st_release
    from lib.st_global import DefaultValues
    return st_release.builtin(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_INSTALL_DIR,
                              DefaultValues.SYNTRAF_VERSION)


def updates_overview(state):
    """Release intégrée du serveur et, pour chaque client déclaré, où il en est."""
    from lib import st_release_memory
    release = builtin_release()
    rows = []
    for c in read_disk(state).get("SERVER_CLIENT", []):
        obj = state["dict_of_clients"].get(c["UID"])
        connected = obj is not None and obj.status == "CONNECTED"
        running = getattr(obj, "release_id", None) if obj is not None else None
        status = getattr(obj, "update_status", None) if obj is not None else None
        failed = getattr(obj, "update_failed", None) if obj is not None else None
        reported = status.get("STATE") if status and status.get("RELEASE") == release["id"] else None
        # La release en service (annoncée à l'AUTH) est un fait ; un « UP_TO_DATE » de compte rendu ne vaut que si elle
        # est inconnue : sonde revenue à une release antérieure, il serait périmé et bloquerait la mise à jour.
        if running == release["id"]:
            stage, detail = "UP_TO_DATE", ""
        elif failed and failed.get("id") == release["id"]:
            stage, detail = "ROLLED_BACK", failed.get("reason", "")
        elif reported == "FAILED":
            stage, detail = "FAILED", status.get("MESSAGE", "")
        elif reported == "STAGED":
            stage, detail = "SWITCHING", status.get("AT", "")
        elif reported == "QUEUED":  # demandée hors ligne : remise à sa reconnexion, jusqu'à son compte rendu
            stage, detail = "QUEUED", "" if connected else "sent when it reconnects"
        elif reported == "UP_TO_DATE" and running is None:
            stage, detail = "UP_TO_DATE", ""
        elif not connected:
            stage, detail = "OFFLINE", ""
        elif running is None:
            stage, detail = "NOT_SUPPORTED", "this client version cannot be updated remotely: install once by hand"
        else:
            stage, detail = "OUTDATED", ""
        # hors ligne : dernière release annoncée, gardée sur disque (jamais revenue depuis le redémarrage du serveur)
        last = running if running is not None or connected else st_release_memory.memory().last(c["UID"])
        rows.append({"uid": c["UID"], "group": c.get("DEPLOYMENT_GROUP", ""), "connected": connected,
                     "release": running, "last_release": last, "stage": stage, "detail": detail,
                     "iperf3": getattr(obj, "iperf3_version", None) if obj is not None else None})
    groups = {}
    for r in rows:
        g = groups.setdefault(r["group"], {"group": r["group"], "clients": 0, "up_to_date": 0})
        g["clients"] += 1
        g["up_to_date"] += r["stage"] == "UP_TO_DATE"
    # par nom, les clients sans groupe à la fin
    ordered = sorted(groups.values(), key=lambda g: (g["group"] == "", g["group"].lower()))
    from lib import st_iperf3_bundle
    from lib.st_global import DefaultValues
    _, index = st_iperf3_bundle.server_index(DefaultValues.SYNTRAF_ROOT_DIR, DefaultValues.SYNTRAF_INSTALL_DIR)
    iperf3v = {"version": index["version"], "platforms": sorted(index["bundles"])} if index else None
    return {"release": {k: release[k] for k in ("id", "version", "sha256", "size", "has_wheelhouse")}, "clients": rows,
            "iperf3v": iperf3v,
            "groups": ordered}


def request_updates(state, uids, actor, force=False, groups=()):
    """Envoie la release intégrée aux clients demandés (par nom, ou tous ceux des groupes de déploiement donnés)
    qui sont connectés, compatibles et pas encore à jour."""
    release = builtin_release()
    overview = {r["uid"]: r for r in updates_overview(state)["clients"]}
    known = {r["group"] for r in overview.values() if r["group"]}
    unknown = [g for g in groups if g not in known]
    if unknown:
        raise OpError(400, f"Unknown deployment group: {', '.join(unknown)}", {"GROUPS": "Unknown deployment group"})
    uids = list(dict.fromkeys(list(uids) + [u for u, r in overview.items() if r["group"] and r["group"] in groups]))
    queued, deferred, skipped = [], [], {}
    for uid in uids:
        row = overview.get(uid)
        # Hors ligne mais déjà vue avec sa release (depuis le démarrage du serveur, ou avant : carnet sur disque, B227) :
        # elle sait se mettre à jour à distance et revient sans doute d'un redémarrage ; la demande attend sa
        # reconnexion (B223)
        later = (row is not None and not row["connected"] and row["stage"] in ("OFFLINE", "QUEUED")
                 and row["last_release"] is not None)
        if row is None:
            skipped[uid] = "unknown client"
        elif (row["stage"] in ("OFFLINE", "NOT_SUPPORTED") and not later) or (
                not force and row["stage"] in ("UP_TO_DATE", "SWITCHING")) or (
                row["stage"] == "UP_TO_DATE" and row["release"] == release["id"]):
            # force passe outre un SWITCHING resté sans fin et un « à jour » tiré d'un compte rendu ; pas la release
            # réellement en service (la sonde répondrait « déjà en service »)
            skipped[uid] = row["stage"].lower().replace("_", " ")
        elif row["stage"] == "ROLLED_BACK" and not force:
            skipped[uid] = "rolled back from this release; force to try again"
        else:
            obj = state["dict_of_clients"].get(uid)
            action = {"ACTION": "UPDATE", "RELEASE": release["id"], "SHA256": release["sha256"], "SIZE": release["size"],
                      "FORCE": bool(force)}
            import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire)
            from lib import st_mesh
            offer = st_mesh.server_iperf3v_offer(None, getattr(obj, "platform", None))
            if offer:  # bundle iperf3v de sa plateforme : rangé avec la release avant la bascule
                action["IPERF3V"] = offer
            # une seule demande en attente : une seconde (force) remplace la première au lieu de s'y ajouter
            st_cc_commands.replace_action(state["dict_of_commands_for_network_clients"], uid, action)
            if obj is not None:
                obj.update_status = {"RELEASE": release["id"], "STATE": "QUEUED"} if later else None
            (deferred if later else queued).append(uid)
    group = f" (deployment group {', '.join(groups)})" if groups else ""
    if queued:
        store.log_event(state["config_file_path"], actor, "REQUEST_UPDATE",
                        f"Release {release['id']} sent to {', '.join(queued)}" + group)
    if deferred:
        store.log_event(state["config_file_path"], actor, "REQUEST_UPDATE",
                        f"Release {release['id']} queued for {', '.join(deferred)}, sent when they reconnect" + group)
    return {"release": release["id"], "queued": queued, "deferred": deferred, "skipped": skipped}


# --------------------------------------------------------------------------------------------------------- clients

LIVE_SECTIONS = ("MESH_GROUP", "IPERF3_PROFILE", "SERVER_CLIENT", "DATABASE", "TCP_TEST", "GRAFANA",
                 "MAINTENANCE", "TARGET")  # TCP_TEST : relu à chaque passage ; TARGET : recopiée par _commit
DYNAMIC_IP = "0.0.0.0"
CLIENT_MESSAGES = {
    "UID": FIELD_MESSAGES["UID"],
    "IP_ADDRESS": "An IP address or a host name, or 0.0.0.0 for a client with a dynamic IP",
    "MESH_GROUP_UID_LIST": "Existing mesh groups only",
    "MAX_BANDWIDTH": "Empty, or a positive rate such as 10M",
    "MESH_LISTENERS_PORT_RANGE": "Empty, or a port range such as 15000-15100",
    "DEPLOYMENT_GROUP": "Empty, or up to 32 letters, digits, dots, hyphens or underscores (e.g. pilot, wave-1)",
    "DESCRIPTION": "Up to 500 characters",
}
# Groupe de déploiement : étiquette libre pour les mises à jour par étapes (pilote, vague 1...). Description : notes
# libres de l'admin sur le nœud (emplacement, réseau, contact). Sans effet sur les mesures (absentes de la
# configuration générée des clients).
DEPLOYMENT_GROUP_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
CLIENT_DESCRIPTION_MAX = 500
METADATA_CLIENT_KEYS = {"DEPLOYMENT_GROUP", "DESCRIPTION"}
# Clés d'un client dont le changement ne demande pas de reconnexion : descriptives, ou qui ne jouent que sur les flux
# générés (une sonde qui sait recevoir sa configuration en direct la reçoit sans être déconnectée)
# EXTRA_ADDRESSES, OVERRIDE_DST_NODE_IP, PREFERRED_ADDRESS : seule l'adresse de quelques flux change
# (lib/st_addresses.py)
LIVE_CLIENT_KEYS = METADATA_CLIENT_KEYS | {"PAUSED", "EXTRA_ADDRESSES", "OVERRIDE_DST_NODE_IP", "PREFERRED_ADDRESS"}
LIVE_CONFIG = "LIVE_CONFIG"  # capacité annoncée par la sonde à sa connexion


def list_clients(state):
    """Clients tels que déclarés dans le fichier (SERVER_CLIENT)."""
    rows = copy.deepcopy(read_disk(state).get("SERVER_CLIENT", []))
    for c in rows:
        c["DYNAMIC"] = c.get("IP_ADDRESS") == DYNAMIC_IP
        c.setdefault("MESH_GROUP_UID_LIST", [])
        c["PINNED"] = bool(c.get("PUBLIC_KEY_SHA256"))
        c["OWN_TOKEN"] = bool(c.pop("TOKEN", None))  # jamais la valeur du jeton
        c["BEHIND_NAT"] = bool(c.get("BEHIND_NAT"))  # déclaré (formulaire)
        c["NAT_KEEPALIVE"] = st_nat.flag(c.get("NAT_KEEPALIVE"))  # maintien NAT (lib/st_nat.keepalive_wanted), éteint par défaut
        c["NO_INBOUND"] = c["UID"] in st_nat.NO_INBOUND  # annoncé par la sonde (installée sans droits admin)
        c["PAUSED"] = c.get("PAUSED") is True
        # NAT constaté à la dernière connexion : adresse vue par le serveur ≠ adresses du client
        c["NAT_DETECTED"] = getattr(state["dict_of_clients"].get(c["UID"]), "nat_detected", None)
    try:  # accessibilité entrante mesurée par les pairs (lib/st_reach.py) : le dernier test terminé
        from lib import st_reach
        reach = st_reach.store()
        for c in rows:
            c["REACHABILITY"] = st_reach.summary(reach.latest(c["UID"], finished=True))
    except Exception as exc:  # noqa: BLE001 - une indication : la liste s'affiche sans elle
        log.info(f"REACHABILITY NOT LISTED: {type(exc).__name__}:{exc}")
    for c in rows:
        c["LAST_SEEN"] = _last_seen(state, c["UID"])
        c["WIFI"] = _wifi(state, c["UID"])
    return rows


def _wifi(state, uid):
    """Résumé Wi-Fi de la sonde connectée (icône de la liste, lib/st_link.wifi_summary) ; None sinon."""
    from lib import st_host_stats, st_link
    try:
        host = st_host_stats.latest((state.get("dict_of_clients") or {}).get(uid))
    except Exception as exc:  # noqa: BLE001 - une indication : la liste s'affiche sans elle
        log.info(f"WI-FI NOT LISTED: {type(exc).__name__}:{exc}")
        return None
    return st_link.wifi_summary((host or {}).get("link"))


def _connected(state, uid):
    return getattr((state.get("dict_of_clients") or {}).get(uid), "status", None) == "CONNECTED"


def _last_seen(state, uid):
    """Adresse d'où la sonde s'est connectée en dernier et quand (lib/st_address_history.py) ; None si inconnue."""
    try:
        from lib import st_address_history
        last = st_address_history.store().last(uid)
    except Exception as exc:  # noqa: BLE001 - une indication : la liste s'affiche sans elle
        log.info(f"LAST SEEN ADDRESS NOT LISTED: {type(exc).__name__}:{exc}")
        return None
    return dict(last, connected=_connected(state, uid)) if last else None


def create_client(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    _raise(_client_field_errors(values, cfg, with_uid=True))
    if _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid) is not None:
        raise OpError(409, f"Client '{uid}' already exists", {"UID": "This name is already used"})
    c = {"UID": uid}
    _apply_client_form(c, values)
    cfg.setdefault("SERVER_CLIENT", []).append(c)
    return dict(_commit(state, cfg, actor, "CREATE_CLIENT", f"Client '{uid}' created", dry_run), uid=uid)


def update_client(state, uid, values, actor, dry_run=False):
    cfg = read_disk(state)
    c = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    _raise(_client_field_errors(values, cfg))
    left = _hub_groups_left(cfg, uid, _as_list(values.get("MESH_GROUP_UID_LIST")))
    if left:
        raise OpError(409, f"'{uid}' is a hub of {', '.join(left)}: choose another hub for it first",
                      {"MESH_GROUP_UID_LIST": f"Hub of {', '.join(left)}"})
    _apply_client_form(c, values)
    return dict(_commit(state, cfg, actor, "UPDATE_CLIENT", f"Client '{uid}' updated", dry_run), uid=uid)


# ------------------------------------------------------------------------------------------ adresses d'une sonde

_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                   r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def _valid_address(text, allow_prefix=False):
    """Adresse IPv4 (avec /préfixe si allow_prefix) ou nom d'hôte ; sans résolution DNS."""
    address, slash, prefix = str(text).strip().partition("/")
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        return not slash and bool(_HOST.match(address)) and not address.replace(".", "").isdigit()
    return not slash or (allow_prefix and _digits(prefix) and 0 <= int(prefix) <= 32)


def client_addresses(state, uid):
    """Adresses d'une sonde (apprises, ajoutées à la main) et celle par laquelle chacun de ses pairs la joint."""
    from lib import st_addresses
    disk_clients = read_disk(state).get("SERVER_CLIENT", [])
    c = _find_by(disk_clients, "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    live = {x["UID"]: x for x in state["config"].get("SERVER_CLIENT", [])}
    me = dict(live.get(uid) or c, EXTRA_ADDRESSES=c.get("EXTRA_ADDRESSES") or [],
              PREFERRED_ADDRESS=c.get("PREFERRED_ADDRESS") or "")
    entry = st_addresses.LEARNED.get(uid)
    learned = []
    if entry:
        if entry.get("observed"):
            learned.append({"address": entry["observed"], "source": "observed", "seen_at": entry["seen_at"]})
        learned += [dict(a, source="interface", seen_at=entry["seen_at"]) for a in entry["interfaces"]]
    groups = set(c.get("MESH_GROUP_UID_LIST") or [])
    peers = []
    for p in disk_clients:
        if p["UID"] == uid or not groups & set(p.get("MESH_GROUP_UID_LIST") or []):
            continue
        address, reason = st_addresses.choose(live.get(p["UID"]) or p, me)
        peers.append({"peer": p["UID"], "address": address, "reason": reason,
                      "forced": (p.get("OVERRIDE_DST_NODE_IP") or {}).get(uid)})
    declared = str(c.get("IP_ADDRESS") or "")
    try:
        from lib import st_address_history
        history = st_address_history.store().changes(uid)
    except Exception as exc:  # noqa: BLE001 - une indication : la fiche s'affiche sans elle
        log.info(f"ADDRESS HISTORY NOT LISTED: {type(exc).__name__}:{exc}")
        history = []
    return {"uid": uid, "declared": declared, "dynamic": declared == st_addresses.DYNAMIC,
            "history": history, "connected": _connected(state, uid),
            "current": str(me.get("IP_ADDRESS") or ""), "behind_nat": st_nat.outbound_only(c),
            "learned": learned, "manual": list(c.get("EXTRA_ADDRESSES") or []),
            "preferred": str(c.get("PREFERRED_ADDRESS") or ""),
            "peers": sorted(peers, key=lambda x: x["peer"])}


def update_client_addresses(state, uid, values, actor, dry_run=False):
    """Adresses ajoutées à la main (EXTRA_ADDRESSES : la liste complète), adresse préférée pour tous les pairs
    (PREFERRED : une adresse, ou "" pour la retirer ; absente = inchangée) et adresse forcée par pair (FORCED :
    {pair: adresse, ou "" pour revenir au choix automatique}). Appliqué en direct : seuls les pairs dont un flux
    change d'adresse reçoivent leur nouvelle configuration."""
    cfg = read_disk(state)
    clients = cfg.get("SERVER_CLIENT", [])
    c = _find_by(clients, "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    errors = {}
    extras = None
    if "EXTRA_ADDRESSES" in values:
        extras = [str(x).strip() for x in _as_list(values.get("EXTRA_ADDRESSES")) if str(x).strip()]
        bad = [x for x in extras if not _valid_address(x, allow_prefix=True)]
        if bad:
            errors["EXTRA_ADDRESSES"] = f"Not an IPv4 address (optionally /prefix) or a host name: {', '.join(bad)}"
    preferred = None
    if "PREFERRED" in values:
        preferred = str(values.get("PREFERRED") or "").strip()
        if preferred and not _valid_address(preferred):
            errors["PREFERRED"] = "An IPv4 address or a host name"
    forced = values.get("FORCED") or {}
    if not isinstance(forced, dict):
        raise OpError(400, "FORCED must be an object {peer: address}", {"FORCED": "Expected {peer: address}"})
    peers = {p["UID"]: p for p in clients if p["UID"] != uid}
    for peer, address in forced.items():
        address = str(address or "").strip()
        if peer not in peers:
            errors[f"FORCED.{peer}"] = "Unknown client"
        elif address and not _valid_address(address):
            errors[f"FORCED.{peer}"] = "An IPv4 address or a host name"
    _raise(errors)
    if extras is not None:
        if extras:
            c["EXTRA_ADDRESSES"] = extras
        else:
            c.pop("EXTRA_ADDRESSES", None)
    if preferred is not None:
        if preferred:
            c["PREFERRED_ADDRESS"] = preferred
        else:
            c.pop("PREFERRED_ADDRESS", None)
    for peer, address in forced.items():
        address = str(address or "").strip()
        overrides = peers[peer].setdefault("OVERRIDE_DST_NODE_IP", {})
        if address:
            overrides[uid] = address
        else:
            overrides.pop(uid, None)
        if not overrides:
            peers[peer].pop("OVERRIDE_DST_NODE_IP", None)
    return dict(_commit(state, cfg, actor, "UPDATE_CLIENT_ADDRESSES", f"Addresses of client '{uid}' updated",
                        dry_run), uid=uid)


def set_client_paused(state, uid, paused, actor, dry_run=False):
    """Pause d'une sonde : elle ne mesure plus rien et plus personne ne la mesure (ses flux sont retirés de la
    configuration générée), mais reste connectée et pilotable (statut « CONNECTED - PAUSED »). Gardée dans la
    configuration : elle survit aux redémarrages ; la reprise rend ses flux."""
    cfg = read_disk(state)
    c = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    if paused:
        c["PAUSED"] = True
    else:
        c.pop("PAUSED", None)
    action, summary = ("PAUSE_CLIENT", f"Client '{uid}' paused") if paused else \
        ("RESUME_CLIENT", f"Client '{uid}' resumed")
    return dict(_commit(state, cfg, actor, action, summary, dry_run), uid=uid, paused=bool(paused))


def _forget_addresses(uid):
    try:
        from lib import st_address_history
        st_address_history.store().drop(uid)  # recréée sous ce nom : un nouvel historique
    except Exception as exc:  # noqa: BLE001 - affichage seulement
        log.info(f"ADDRESS HISTORY OF {uid} NOT DROPPED: {type(exc).__name__}:{exc}")


def _rename_addresses(uid, new):
    try:
        from lib import st_address_history
        st_address_history.store().rename(uid, new)  # son historique d'adresses la suit
    except Exception as exc:  # noqa: BLE001 - affichage seulement
        log.info(f"ADDRESS HISTORY OF {uid} NOT RENAMED: {type(exc).__name__}:{exc}")


def delete_client(state, uid, actor, dry_run=False):
    """Retire un client ; s'il est connecté, il est invité à se reconnecter et sera alors refusé."""
    cfg = read_disk(state)
    c = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    left = _hub_groups_left(cfg, uid, [])
    if left:
        raise OpError(409, f"'{uid}' is a hub of {', '.join(left)}: choose another hub for it first")
    cfg["SERVER_CLIENT"].remove(c)
    from lib import st_disabled_flows
    st_disabled_flows.purge(cfg, uid)  # ses règles de flux désactivés partent avec elle (sinon des règles fantômes)
    from lib import st_targets
    st_targets.forget_client(cfg, uid)  # et ses attributions de cibles (une référence inconnue invalidait la cible)
    result = dict(_commit(state, cfg, actor, "DELETE_CLIENT", f"Client '{uid}' deleted", dry_run), uid=uid)
    obj = state["dict_of_clients"].get(uid)
    if not dry_run and obj is not None and getattr(obj, "status", "") != "CONNECTED":
        state["dict_of_clients"].pop(uid, None)  # hors ligne : plus rien à superviser (connecté : oublié après)
    if not dry_run:
        from lib import st_release_memory
        st_release_memory.memory().forget(uid)  # recréée sous ce nom : pas de release connue périmée (B235)
        _forget_addresses(uid)
        if obj is None or getattr(obj, "status", "") != "CONNECTED":  # hors ligne : rien ne lui sera remis
            (state.get("dict_of_commands_for_network_clients") or {}).pop(uid, None)
    return result


def forget_client(state, uid, actor):
    """Oublie un client qui n'est plus déclaré : il disparaît de la supervision, et ses demandes d'admission (en
    attente ou refusées) sont effacées (il pourra en refaire une). Ses mesures restent jusqu'à la rétention, ou se
    purgent sur la page Data."""
    if uid in {c.get("UID") for c in read_disk(state).get("SERVER_CLIENT", [])}:
        raise OpError(409, f"Client '{uid}' is declared: delete it on the Clients page")
    e = _enrollment(state)
    found = state["dict_of_clients"].pop(uid, None) is not None
    found |= e.take(uid) is not None
    if e.is_rejected(uid):
        e.forgive(uid)
        found = True
    if not found:
        raise OpError(404, f"Client '{uid}' is not known")
    from lib import st_release_memory
    st_release_memory.memory().forget(uid)  # B235
    store.log_event(state["config_file_path"], actor, "FORGET_CLIENT", f"Client '{uid}' forgotten")
    return {"uid": uid}


MAX_PREVIOUS_UIDS = 5


def rename_client(state, uid, values, actor, dry_run=False):
    """Renomme un client sans perdre son historique :
    - la configuration suit (hubs des mesh groups, adresses forcées des autres clients) ;
    - l'ancien nom reste reconnu (PREVIOUS_UIDS) : le client, même hors ligne pendant le renommage, est admis
      sous son nouveau nom à sa prochaine connexion et le reçoit (SET_UID) ;
    - les séries VictoriaMetrics sont réécrites sous le nouveau nom, en arrière-plan (journal d'audit)."""
    new = str(values.get("NEW_UID", "") or "").strip()
    cfg = read_disk(state)
    clients = cfg.get("SERVER_CLIENT", [])
    c = _find_by(clients, "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    if not new or new == uid or not validate_uid(new):
        raise OpError(400, "Invalid new name", {"NEW_UID": FIELD_MESSAGES["UID"] if new != uid else "Same name"})
    taken = next((o["UID"] for o in clients if o is not c and (o["UID"] == new or new in (o.get("PREVIOUS_UIDS") or []))),
                 None)
    if taken:
        raise OpError(409, f"'{new}' is already used by '{taken}'", {"NEW_UID": f"Used by '{taken}'"})
    c["UID"] = new
    c["PREVIOUS_UIDS"] = ([p for p in (c.get("PREVIOUS_UIDS") or []) if p not in (uid, new)] + [uid])[-MAX_PREVIOUS_UIDS:]
    for g in cfg.get("MESH_GROUP", []):
        if g.get("HUBS"):
            g["HUBS"] = [new if h == uid else h for h in g["HUBS"]]
    from lib import st_disabled_flows
    st_disabled_flows.rename(cfg, uid, new)  # ses flux désactivés le suivent
    from lib import st_targets
    st_targets.rename_client(cfg, uid, new)  # ses cibles aussi
    for other in clients:
        overrides = other.get("OVERRIDE_DST_NODE_IP")
        if isinstance(overrides, dict) and uid in overrides:
            overrides[new] = overrides.pop(uid)
    result = _commit(state, cfg, actor, "RENAME_CLIENT", f"Client '{uid}' renamed '{new}'", dry_run)
    history = []
    if not dry_run:
        from lib import st_addresses
        st_addresses.LEARNED.rename(uid, new)  # ses adresses apprises le suivent
        _rename_addresses(uid, new)
        from lib import st_release_memory
        st_release_memory.memory().rename(uid, new)  # sa dernière release aussi (B235)
        # Le client connecté sous l'ancien nom reçoit le nouveau, l'écrit et se reconnecte
        # (en tête : avant la reconnexion demandée par _commit)
        st_cc_commands.enqueue(state.setdefault("dict_of_commands_for_network_clients", {}), uid,
                               {"ACTION": "SET_UID", "UID": new}, first=True)
        objs = state.get("dict_of_clients")
        if objs is not None and uid in objs:  # l'état de connexion suit le client (sinon une ligne « fantôme »)
            obj = objs.pop(uid)
            obj.client_uid = new
            objs.setdefault(new, obj)
            # sa session lit ses commandes sous le nom courant de la fiche : SET_UID et les autres la suivent
            st_cc_commands.rename_queue(state["dict_of_commands_for_network_clients"], uid, new)
        history = _rename_history(state, cfg, uid, new, actor)
    return dict(result, uid=new, previous_uid=uid, history=history)


def _rename_history(state, cfg, old, new, actor):
    """Réécrit l'historique dans chaque base VictoriaMetrics ; renvoie leurs noms. Après un délai, pour que le client
    ait reçu son nouveau nom et que les points écrits sous l'ancien soient compris dans l'export."""
    dbs = [d for d in cfg.get("DATABASE", []) if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"]
    if not dbs:
        return []
    path = state["config_file_path"]

    def run():
        from lib.st_vm_admin import VmAdmin
        factory = state.get("vm_admin_factory", VmAdmin)
        for db in dbs:
            try:
                admin = factory(db)
                r = admin.rename_node(old, new)
                # Seconde passe : un client garde ses mesures en tampon ; celles prises sous l'ancien nom peuvent
                # arriver après la suppression des anciennes séries
                time.sleep(state.get("history_sweep_delay_s", 60) or 0)
                late = admin.rename_node(old, new, since_s=7200)
                store.log_event(path, actor, "RENAME_HISTORY",
                                f"History of '{old}' moved to '{new}' in {db['DB_UID']}: "
                                f"{r['points'] + late['points']} points")
            except Exception as exc:  # noqa: BLE001 - signalé dans l'audit, l'ancien historique reste en place
                store.log_event(path, actor, "RENAME_HISTORY_FAILED",
                                f"History of '{old}' not moved in {db.get('DB_UID')}: {type(exc).__name__}: {exc}")

    delay = state.get("history_rename_delay_s", 20)
    if delay is None:
        run()
    else:
        threading.Timer(delay, run).start()
    return [d["DB_UID"] for d in dbs]


# --------------------------------------------------------------------------- admission : approbation et jetons

def _enrollment(state):
    from lib.st_enrollment import Enrollment
    return Enrollment(state["config_file_path"] + ".pending.json")


def _drop_stale_requests(state, e):
    """Une demande d'admission d'un client déclaré depuis (fichier modifié, page Clients) est caduque : le client
    se connecte normalement. Seules restent, pour un client déclaré, les demandes de changement de clé."""
    declared = {c.get("UID") for c in read_disk(state).get("SERVER_CLIENT", [])}
    for p in e.pending():
        if p["UID"] in declared and not p.get("KEY_CHANGE"):
            e.take(p["UID"])


def list_pending(state):
    """Demandes d'admission en attente (sans la clé complète) et clients refusés."""
    e = _enrollment(state)
    _drop_stale_requests(state, e)
    pending = [{k: v for k, v in p.items() if k != "PUBLIC_KEY"} for p in e.pending()]
    import time as _time
    from lib import st_preauth  # adresses qui raccrochent avant de s'identifier (clé du serveur non reconnue ?)
    return {"pending": pending, "rejected": e.rejected(), "unidentified": st_preauth.DROPS.recent(_time.time())}


def approve_client(state, uid, values, actor, dry_run=False):
    """Déclare un client en attente : sa clé est épinglée et un jeton propre est généré ; il lui est remis à sa
    prochaine tentative (il se présente encore avec le jeton partagé, sa clé prouve son identité)."""
    import secrets
    _drop_stale_requests(state, _enrollment(state))
    request = next((p for p in _enrollment(state).pending() if p["UID"] == uid), None)
    if request is None:
        raise OpError(404, f"No pending request for '{uid}'")
    cfg = read_disk(state)
    existing = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if request.get("KEY_CHANGE") and existing is not None:
        # Client déclaré qui s'est présenté avec une nouvelle clé : on ré-épingle, le reste de sa déclaration est gardé
        existing["PUBLIC_KEY_SHA256"] = request["PUBLIC_KEY_SHA256"]
        existing["TOKEN"] = secrets.token_urlsafe(32)
        result = _commit(state, cfg, actor, "APPROVE_KEY_CHANGE",
                         f"New key of client '{uid}' approved ({request['PUBLIC_KEY_SHA256'][:19]}…)", dry_run)
        if not dry_run:
            _enrollment(state).take(uid)
        return dict(result, uid=uid)
    if existing is not None:
        raise OpError(409, f"Client '{uid}' is already declared")
    dynamic = str(values.get("IP_MODE", "static")).lower() == "dynamic"
    form = {"IP_ADDRESS": DYNAMIC_IP if dynamic else request.get("IP_ADDRESS", ""),
            "MESH_GROUP_UID_LIST": values.get("MESH_GROUP_UID_LIST")}
    _raise(_client_field_errors(form, cfg))
    client = {"UID": uid}
    _apply_client_form(client, form)
    client["PUBLIC_KEY_SHA256"] = request["PUBLIC_KEY_SHA256"]
    client["TOKEN"] = secrets.token_urlsafe(32)
    cfg.setdefault("SERVER_CLIENT", []).append(client)
    result = _commit(state, cfg, actor, "APPROVE_CLIENT",
                     f"Client '{uid}' approved (key {request['PUBLIC_KEY_SHA256'][:19]}…)", dry_run)
    if not dry_run:
        _enrollment(state).take(uid)
    return dict(result, uid=uid)


def reject_client(state, uid, actor):
    _enrollment(state).reject(uid, actor)
    store.log_event(state["config_file_path"], actor, "REJECT_CLIENT", f"Client '{uid}' rejected")
    return {"uid": uid}


def forgive_client(state, uid, actor):
    _enrollment(state).forgive(uid)
    store.log_event(state["config_file_path"], actor, "FORGIVE_CLIENT", f"Client '{uid}' may ask again")
    return {"uid": uid}


def secure_client(state, uid, actor, dry_run=False):
    """Client déclaré à l'ancienne (jeton partagé, clé non épinglée) : épingle la clé de sa connexion actuelle et lui
    remet un jeton propre."""
    connected = state["dict_of_clients"].get(uid)
    fp = getattr(connected, "public_key_sha256", None)
    if not fp:
        raise OpError(409, f"Client '{uid}' must be connected once with this version so that its key is known")
    return _issue_token(state, uid, actor, dry_run, "SECURE_CLIENT", f"Client '{uid}' secured (key {fp[:19]}…)", pin=fp)


def rotate_client_token(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    c = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    if not c.get("PUBLIC_KEY_SHA256"):
        raise OpError(409, f"Client '{uid}' must be secured first (pinned key), otherwise it could not recover a token "
                           f"rotated while it is offline")
    return _issue_token(state, uid, actor, dry_run, "ROTATE_CLIENT_TOKEN", f"Token of client '{uid}' rotated")


def _issue_token(state, uid, actor, dry_run, action, summary, pin=None):
    import secrets
    cfg = read_disk(state)
    c = _find_by(cfg.get("SERVER_CLIENT", []), "UID", uid)
    if c is None:
        raise OpError(404, f"Client '{uid}' not found")
    if pin:
        c["PUBLIC_KEY_SHA256"] = pin
    c["TOKEN"] = secrets.token_urlsafe(32)
    result = _commit(state, cfg, actor, action, summary, dry_run)
    if not dry_run:
        connected = state["dict_of_clients"].get(uid)
        if connected is not None and connected.status == "CONNECTED":
            st_cc_commands.enqueue(state["dict_of_commands_for_network_clients"], uid,
                                   {"ACTION": "SET_TOKEN", "TOKEN": c["TOKEN"]})
    return dict(result, uid=uid)


def _client_field_errors(values, cfg, with_uid=False):
    errors = {}
    if with_uid and not _ok(validate_uid, str(values.get("UID", "")).strip()):
        errors["UID"] = CLIENT_MESSAGES["UID"]
    if not _valid_host(str(values.get("IP_ADDRESS", "")).strip()):
        errors["IP_ADDRESS"] = CLIENT_MESSAGES["IP_ADDRESS"]
    known = {g["UID"] for g in cfg.get("MESH_GROUP", [])}
    if any(g not in known for g in _as_list(values.get("MESH_GROUP_UID_LIST"))):
        errors["MESH_GROUP_UID_LIST"] = CLIENT_MESSAGES["MESH_GROUP_UID_LIST"]
    max_bw = str(values.get("MAX_BANDWIDTH", "") or "").strip()
    if max_bw and not _ok(lambda x: validate_bandwidth(x) > 0, max_bw):
        errors["MAX_BANDWIDTH"] = CLIENT_MESSAGES["MAX_BANDWIDTH"]
    port_range = str(values.get("MESH_LISTENERS_PORT_RANGE", "") or "").strip()
    if port_range and not _valid_port_range(port_range):
        errors["MESH_LISTENERS_PORT_RANGE"] = CLIENT_MESSAGES["MESH_LISTENERS_PORT_RANGE"]
    group = str(values.get("DEPLOYMENT_GROUP", "") or "").strip()
    if group and not DEPLOYMENT_GROUP_RE.match(group):
        errors["DEPLOYMENT_GROUP"] = CLIENT_MESSAGES["DEPLOYMENT_GROUP"]
    if len(str(values.get("DESCRIPTION", "") or "").strip()) > CLIENT_DESCRIPTION_MAX:
        errors["DESCRIPTION"] = CLIENT_MESSAGES["DESCRIPTION"]
    return errors


def _apply_client_form(c, values):
    c["IP_ADDRESS"] = str(values.get("IP_ADDRESS", "")).strip()
    c["MESH_GROUP_UID_LIST"] = _as_list(values.get("MESH_GROUP_UID_LIST"))
    for key in ("MAX_BANDWIDTH", "MESH_LISTENERS_PORT_RANGE"):
        value = str(values.get(key, "") or "").strip()
        if value:
            c[key] = value
        else:
            c.pop(key, None)
    if "BEHIND_NAT" in values:  # absent d'un ancien appel : inchangé
        if _bool_text(values.get("BEHIND_NAT")):
            c["BEHIND_NAT"] = True
        else:
            c.pop("BEHIND_NAT", None)
    if "NAT_KEEPALIVE" in values:  # idem
        if _bool_text(values.get("NAT_KEEPALIVE")):
            c["NAT_KEEPALIVE"] = True
        else:
            c.pop("NAT_KEEPALIVE", None)
    if "DEPLOYMENT_GROUP" in values:  # idem
        group = str(values.get("DEPLOYMENT_GROUP") or "").strip()
        if group:
            c["DEPLOYMENT_GROUP"] = group
        else:
            c.pop("DEPLOYMENT_GROUP", None)
    if "DESCRIPTION" in values:  # idem
        description = str(values.get("DESCRIPTION") or "").strip()
        if description:
            c["DESCRIPTION"] = description
        else:
            c.pop("DESCRIPTION", None)
    # Les autres clés (EXCLUDED_CLIENT_UID, OVERRIDE_DST_NODE_IP...) ne sont pas dans le formulaire : conservées.


def _validate_clients(cfg):
    clients = cfg.get("SERVER_CLIENT", [])
    uids = [c.get("UID") for c in clients]
    if len(uids) != len(set(uids)):
        raise OpError(409, "Client names must be unique")
    probe = copy.deepcopy(cfg)
    for c in probe.get("SERVER_CLIENT", []):
        if _client_field_errors(c, probe):
            raise OpError(422, f"Invalid declaration for client '{c.get('UID')}'")
        if "EXCLUDED_CLIENT_UID" in c and not validate_excluded_client(c, probe):
            raise OpError(422, f"EXCLUDED_CLIENT_UID of client '{c['UID']}' refers to an unknown client or group")
        if "OVERRIDE_DST_NODE_IP" in c and not validate_override_dst_node_ip(c, probe):
            raise OpError(422, f"OVERRIDE_DST_NODE_IP of client '{c['UID']}' is invalid")


def _live_clients(disk_clients, live, dynamic_uids):
    """Clients pour la config en mémoire : ceux du fichier, avec l'IP apprise des clients déjà dynamiques."""
    learned = {c["UID"]: c.get("IP_ADDRESS") for c in live.get("SERVER_CLIENT", [])}
    clients = copy.deepcopy(disk_clients)
    for c in clients:
        if (c.get("IP_ADDRESS") == DYNAMIC_IP and c["UID"] in dynamic_uids
                and learned.get(c["UID"]) not in (None, DYNAMIC_IP)):
            c["IP_ADDRESS"] = learned[c["UID"]]
    return clients


def _dynamic_uids(state):
    """Clients dynamiques du serveur (st_mesh.DYNAMIC_UIDS), ensemble partagé avec la boucle de contrôle."""
    if "dynamic_uids" not in state:
        try:
            from lib import st_mesh
            state["dynamic_uids"] = st_mesh.DYNAMIC_UIDS
        except Exception:  # noqa: BLE001 - hors serveur (outils, tests) : un ensemble local suffit
            state["dynamic_uids"] = set()
    return state["dynamic_uids"]


# ------------------------------------------------------------------------------------------------------- databases

DB_ENGINES = {"VICTORIAMETRICS": "VictoriaMetrics", "INFLUXDB2": "InfluxDB2"}
DB_OPTIONAL = ("DB_ORG", "DB_BUCKET", "DB_USE_WEB_PROXY", "DB_CONNECTION_POOL_MAXSIZE", "DB_RETENTION")
DB_NOT_CONNECTION = ("DB_RETENTION",)  # réglages qui ne demandent pas de recréer la connexion
DB_MESSAGES = {
    "DB_UID": FIELD_MESSAGES["UID"],
    "DB_ENGINE": "VictoriaMetrics or InfluxDB2",
    "DB_SERVER": "An IP address or a host name",
    "DB_PORT": "A port between 1 and 65534",
    "DB_TOKEN": "Required for InfluxDB2",
    "DB_ORG": "Required for InfluxDB2",
    "DB_BUCKET": "Required for InfluxDB2",
    "DB_USE_WEB_PROXY": "Empty, or a proxy URL such as http://proxy:3128",
    "DB_CONNECTION_POOL_MAXSIZE": "Empty, or a positive integer",
    "DB_RETENTION": "Empty, or a duration such as 30d, 12w or 1y",
}


def list_databases(state):
    """Bases déclarées, sans jamais renvoyer le jeton (DB_TOKEN_SET dit seulement s'il y en a un)."""
    rows = []
    for d in read_disk(state).get("DATABASE", []):
        row = {k: v for k, v in d.items() if k != "DB_TOKEN"}
        row["DB_TOKEN_SET"] = bool(d.get("DB_TOKEN"))
        rows.append(row)
    return rows


def create_database(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    uid = str(values.get("DB_UID", "")).strip()
    _raise(_db_field_errors(values, None, with_uid=True))
    if _find_by(cfg.get("DATABASE", []), "DB_UID", uid) is not None:
        raise OpError(409, f"Database '{uid}' already exists", {"DB_UID": "This name is already used"})
    d = {"DB_UID": uid}
    _apply_db_form(d, values)
    cfg.setdefault("DATABASE", []).append(d)
    return dict(_commit(state, cfg, actor, "CREATE_DATABASE", f"Database '{uid}' created", dry_run), uid=uid)


def update_database(state, uid, values, actor, dry_run=False):
    cfg = read_disk(state)
    d = _find_by(cfg.get("DATABASE", []), "DB_UID", uid)
    if d is None:
        raise OpError(404, f"Database '{uid}' not found")
    _raise(_db_field_errors(values, d))
    _apply_db_form(d, values)
    return dict(_commit(state, cfg, actor, "UPDATE_DATABASE", f"Database '{uid}' updated", dry_run), uid=uid)


def delete_database(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    d = _find_by(cfg.get("DATABASE", []), "DB_UID", uid)
    if d is None:
        raise OpError(404, f"Database '{uid}' not found")
    cfg["DATABASE"].remove(d)
    return dict(_commit(state, cfg, actor, "DELETE_DATABASE", f"Database '{uid}' deleted", dry_run), uid=uid)


def test_database(state, values):
    """Ouvre une connexion d'essai avec ces paramètres, sans rien enregistrer : {"status": "ONLINE", ...}."""
    uid = str(values.get("DB_UID", "")).strip() or "CONNECTION_TEST"
    existing = _find_by(read_disk(state).get("DATABASE", []), "DB_UID", uid)
    _raise(_db_field_errors(values, existing))
    d = dict(copy.deepcopy(existing or {}), DB_UID=uid)
    _apply_db_form(d, values)
    probe = {"DATABASE": [d]}
    if not config_validation_database(probe):
        raise OpError(422, "Invalid database parameters (see the server log)")
    try:
        conn = _db_factory(state)(probe, uid)
    except Exception as exc:  # noqa: BLE001 - un pilote de base peut lever n'importe quoi
        return {"status": "ERROR", "message": f"{type(exc).__name__}: {exc}"}
    return {"status": getattr(conn, "status", "UNKNOWN")}


def _db_field_errors(values, existing, with_uid=False):
    keys = ("DB_UID", "DB_ENGINE", "DB_SERVER", "DB_PORT", "DB_TOKEN") + DB_OPTIONAL
    v = {k: str(values.get(k, "") or "").strip() for k in keys}
    errors = {}
    if with_uid and not _ok(validate_uid, v["DB_UID"]):
        errors["DB_UID"] = DB_MESSAGES["DB_UID"]
    engine = DB_ENGINES.get(v["DB_ENGINE"].upper())
    if engine is None:
        errors["DB_ENGINE"] = DB_MESSAGES["DB_ENGINE"]
    if not _valid_host(v["DB_SERVER"]):
        errors["DB_SERVER"] = DB_MESSAGES["DB_SERVER"]
    if not (_digits(v["DB_PORT"]) and 1 <= int(v["DB_PORT"]) <= 65534):
        errors["DB_PORT"] = DB_MESSAGES["DB_PORT"]
    if engine == "InfluxDB2":
        has_token = bool(v["DB_TOKEN"]) or (_token_may_follow(existing, values)
                                            and not _truthy(values.get("DB_TOKEN_CLEAR")))
        if not has_token:
            errors["DB_TOKEN"] = DB_MESSAGES["DB_TOKEN"]
        for key in ("DB_ORG", "DB_BUCKET"):
            if not v[key]:
                errors[key] = DB_MESSAGES[key]
    if v["DB_USE_WEB_PROXY"] and not re.match(r"^https?://[^\s:/]+(:\d+)?/?$", v["DB_USE_WEB_PROXY"]):
        errors["DB_USE_WEB_PROXY"] = DB_MESSAGES["DB_USE_WEB_PROXY"]
    pool = v["DB_CONNECTION_POOL_MAXSIZE"]
    if pool and not (_digits(pool) and int(pool) > 0):
        errors["DB_CONNECTION_POOL_MAXSIZE"] = DB_MESSAGES["DB_CONNECTION_POOL_MAXSIZE"]
    if v["DB_RETENTION"] and parse_retention(v["DB_RETENTION"]) is None:
        errors["DB_RETENTION"] = DB_MESSAGES["DB_RETENTION"]
    return errors


def _db_endpoint(d):
    """Où part le jeton : adresse, port, TLS et mandataire."""
    return (str(d.get("DB_SERVER", "")).strip().lower(), str(d.get("DB_PORT", "")).strip(),
            bool(_truthy(d.get("DB_SERVER_USE_SSL"))), str(d.get("DB_USE_WEB_PROXY", "") or "").strip())


def _token_may_follow(existing, values):
    """Le jeton enregistré n'est gardé que vers la même adresse : sinon il partirait vers l'hôte choisi par
    l'appelant (test de connexion, modification)."""
    return bool((existing or {}).get("DB_TOKEN")) and _db_endpoint(existing) == _db_endpoint(values)


def _apply_db_form(d, values):
    keep_token = _token_may_follow(d, values)
    d["DB_ENGINE"] = DB_ENGINES[str(values.get("DB_ENGINE", "")).strip().upper()]
    d["DB_SERVER"] = str(values.get("DB_SERVER", "")).strip()
    d["DB_PORT"] = str(values.get("DB_PORT", "")).strip()
    d["DB_SERVER_USE_SSL"] = _truthy(values.get("DB_SERVER_USE_SSL"))
    token = str(values.get("DB_TOKEN", "") or "").strip()
    if token:
        d["DB_TOKEN"] = token  # laissé vide : le jeton enregistré est gardé, vers la même adresse seulement
    elif _truthy(values.get("DB_TOKEN_CLEAR")) or not keep_token:
        d.pop("DB_TOKEN", None)
    for key in DB_OPTIONAL:
        value = str(values.get(key, "") or "").strip()
        if value:
            d[key] = value
        else:
            d.pop(key, None)
    if d["DB_ENGINE"] == "InfluxDB2":
        d.setdefault("DB_CONNECTION_POOL_MAXSIZE", "100")


def _db_connection_params(d):
    return None if d is None else {k: v for k, v in d.items() if k not in DB_NOT_CONNECTION}


def _db_factory(state):
    factory = state.get("db_factory")
    if factory is None:
        from lib.st_db_factory import make_db_connection
        factory = make_db_connection
    return factory


def _rebuild_connections(state, live, recreated):
    """Met à jour la liste des connexions, partagée avec le thread serveur : garde celles qui n'ont pas changé."""
    conn_db = state.get("conn_db")
    if conn_db is None:
        return
    existing = {getattr(c, "DB_UID", None): c for c in conn_db}
    rebuilt = []
    for d in live.get("DATABASE", []):
        uid = d["DB_UID"]
        if uid in recreated or uid not in existing:
            try:
                rebuilt.append(_db_factory(state)(live, uid))
            except Exception as exc:  # noqa: BLE001
                log.error(f"DATABASE '{uid}': CONNECTION COULD NOT BE CREATED: {type(exc).__name__}:{exc}")
        else:
            rebuilt.append(existing[uid])
    conn_db[:] = rebuilt


_RETENTION_RE = re.compile(r"^(\d+)([hdwy])$", re.IGNORECASE)
_RETENTION_HOURS = {"h": 1, "d": 24, "w": 24 * 7, "y": 24 * 365}


def parse_retention(value):
    """Durée au format -retentionPeriod de VictoriaMetrics (48h, 30d, 12w, 1y ; un nombre seul compte en mois),
    convertie en heures. None si invalide."""
    value = str(value or "").strip()
    if _digits(value):
        return int(value) * 24 * 31 if int(value) > 0 else None
    m = _RETENTION_RE.match(value)
    if not m or int(m.group(1)) == 0:
        return None
    return int(m.group(1)) * _RETENTION_HOURS[m.group(2).lower()]


# ---------------------------------------------------------------------------------------------------- utilitaires

def _digits(text):
    """Chiffres ASCII seulement : '²'.isdigit() est vrai mais int('²') lève ValueError (500)."""
    return text.isascii() and text.isdigit()


def _raise(errors):
    if errors:
        raise OpError(400, "Some fields are invalid", errors)


def _ok(check, value):
    try:
        with _quiet():
            return bool(value) and bool(check(value))
    except Exception:  # noqa: BLE001 - les fonctions de validation lèvent parfois sur une entrée invalide
        return False


def _truthy(value):
    return value is True or str(value).strip().lower() in ("true", "1", "yes", "on")


def _as_list(value):
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    if not isinstance(value, (list, tuple)):  # un nombre ou un booléen n'est pas itérable : TypeError (500)
        raise OpError(400, "Expected a list or comma-separated text")
    return [str(x).strip() for x in value if str(x).strip()]


def _valid_host(value):
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(re.match(r"^[A-Za-z0-9.-]+$", value)) and FQDN(value).is_valid


def _valid_port_range(value):
    m = re.match(r"^(\d+)-(\d+)$", value)
    return bool(m) and 1 <= int(m.group(1)) < int(m.group(2)) <= 65534


def _find_by(items, key, uid):
    return next((i for i in items if i.get(key) == uid), None)


# -------------------------------------------------------------------------------------------------------- versions

def restore(state, version, actor, dry_run=False):
    """Revient à une version gardée du fichier. Mesh groups, clients et bases de données sont appliqués à chaud ;
    les autres sections (SERVER, GLOBAL) sont écrites mais demandent un redémarrage du serveur."""
    try:
        text = store.read_version(state["config_file_path"], version)
    except KeyError:
        raise OpError(404, f"Version '{version}' not found")
    try:
        target = st_toml.loads(text)
    except st_toml.DecodeError as exc:
        raise OpError(422, f"Version '{version}' is not valid TOML: {exc}")
    result = _commit(state, target, actor, "RESTORE_CONFIG", f"Configuration restored to version {version}", dry_run)
    return dict(result, version=version)


# --------------------------------------------------------------------------------------------------------- interne

def _commit(state, disk_cfg, actor, action, summary, dry_run):
    live = state["config"]
    old_disk = read_disk(state)
    groups = copy.deepcopy(disk_cfg.get("MESH_GROUP", []))
    profiles = copy.deepcopy(disk_cfg.get("IPERF3_PROFILE", []))
    if not validate_group(dict(live, MESH_GROUP=groups, IPERF3_PROFILE=profiles,
                               SERVER_CLIENT=copy.deepcopy(disk_cfg.get("SERVER_CLIENT", []))), "MESH_GROUP"):
        raise OpError(422, "Invalid mesh group parameters (see the server log)")

    # Clients : remplacés seulement si leur déclaration a changé ; l'IP apprise d'un client dynamique est gardée.
    old_clients = {c["UID"]: c for c in old_disk.get("SERVER_CLIENT", [])}
    new_clients = {c["UID"]: c for c in disk_cfg.get("SERVER_CLIENT", [])}
    changed_clients = {u for u in set(old_clients) | set(new_clients) if old_clients.get(u) != new_clients.get(u)}
    # Clés descriptives (groupe de déploiement) : un client dont seules elles changent ne se reconnecte pas
    measured = lambda c: {k: v for k, v in c.items() if k not in LIVE_CLIENT_KEYS} if c else c  # noqa: E731
    reconnecting = {u for u in changed_clients if measured(old_clients.get(u)) != measured(new_clients.get(u))}
    live_clients = live.get("SERVER_CLIENT", [])
    if changed_clients:
        _validate_clients(disk_cfg)
        live_clients = _live_clients(disk_cfg.get("SERVER_CLIENT", []), live, _dynamic_uids(state))

    # Bases de données : connexion recréée pour chaque base ajoutée ou dont les paramètres de connexion changent.
    old_dbs = {d["DB_UID"]: d for d in old_disk.get("DATABASE", [])}
    new_dbs = {d["DB_UID"]: d for d in disk_cfg.get("DATABASE", [])}
    recreated = [u for u in new_dbs if _db_connection_params(old_dbs.get(u)) != _db_connection_params(new_dbs[u])]
    live_dbs = None
    if old_dbs != new_dbs:
        live_dbs = copy.deepcopy(disk_cfg.get("DATABASE", []))
        if not config_validation_database({"DATABASE": live_dbs}):
            raise OpError(422, "Invalid database parameters (see the server log)")

    probe_server = dict(live.get("SERVER", {}))
    probe_server["TOKEN"] = dict(probe_server.get("TOKEN", {}))  # copie : _apply_live_server la modifie sur place
    probe_live = dict(copy.deepcopy({k: v for k, v in live.items() if k != "SERVER"}),
                      SERVER=probe_server, MESH_GROUP=copy.deepcopy(groups),
                      SERVER_CLIENT=copy.deepcopy(live_clients))
    _apply_live_server(probe_live, old_disk, disk_cfg)
    scratch = copy.deepcopy(state["_dict_by_node_generated_config"])  # mêmes ports que la régénération réelle
    try:
        _, tuples = generate_client_config_mesh(probe_live, scratch)
    except PortExhausted as exc:
        raise OpError(409, f"Not applied: {exc}")
    except (SystemExit, Exception) as exc:  # noqa: BLE001 - sys.exit() quand un client dépasse son MAX_BANDWIDTH
        log.error(f"{action} REFUSED, CLIENT CONFIG GENERATION FAILED: {type(exc).__name__}:{exc}")
        raise OpError(409, "Not applied: a client would exceed its MAX_BANDWIDTH, or the client configuration "
                           "could not be generated (see the server log)")

    current = state["_dict_by_node_generated_config"]
    sent_changed = any(old_disk.get("GLOBAL", {}).get(k, d) != disk_cfg.get("GLOBAL", {}).get(k, d)
                       for k, d in GLOBAL_SENT_TO_CLIENTS)
    everyone = set(new_clients) if sent_changed else set()  # ces réglages leur parviennent à la reconnexion
    affected = sorted({uid for uid in set(current) | set(scratch) if _edges(current.get(uid)) != _edges(scratch.get(uid))}
                      | reconnecting | everyone)
    assessment = st_capacity.assess(st_capacity.measure(current), st_capacity.measure(scratch),
                                    st_capacity.limits(disk_cfg.get("SERVER", {})))
    if assessment["violations"]:
        raise OpError(409, "Not applied: " + "; ".join(assessment["violations"]) + _hub_suggestion(disk_cfg))
    impact = _impact(assessment)
    if impact["alert"] and not dry_run and not CONFIRMED.get():
        raise OpError(428, f"Large change ({impact['alert_reason']}): review it and confirm explicitly")
    old_text = _read_text(state["config_file_path"])
    new_text = st_toml.dumps(disk_cfg)
    try:  # un fichier qui ne se relirait pas à l'identique n'est jamais écrit (le serveur ne redémarrerait plus)
        reread = st_toml.loads(new_text)
    except st_toml.DecodeError:
        reread = None
    if reread != disk_cfg:
        log.error(f"{action} NOT APPLIED: THE CONFIGURATION WOULD NOT READ BACK IDENTICALLY")
        raise OpError(422, "Not applied: a value cannot be written to the configuration file as it is")
    result = {"impact": impact, "message": summary, "diff": store.redacted_diff(old_text, new_text), "affected_clients": affected,
              "reconnected_clients": [], "reconfigured_clients": [], "recreated_databases": recreated,
              "restart_required": _restart_keys(old_disk, disk_cfg), "dry_run": dry_run}
    if dry_run:
        return result

    try:
        entry = store.save_text(state["config_file_path"], new_text, actor, action, summary)
    except OSError as exc:
        log.error(f"{action} NOT APPLIED, UNABLE TO WRITE THE CONFIGURATION FILE: {exc}")
        raise OpError(500, f"Not applied: unable to write the configuration file ({exc})")

    # Sur place : les autres threads gardent une référence à ces listes.
    _apply_live_server(live, old_disk, disk_cfg)
    _apply_live_global(live, old_disk, disk_cfg)
    live.setdefault("MESH_GROUP", [])[:] = groups  # absente d'un serveur neuf (avant : KeyError après l'écriture)
    if _herald_changed(old_disk, disk_cfg):
        st_herald.install(live.get("GLOBAL", {}), groups, state.get("config_file_path"))
    live.setdefault("IPERF3_PROFILE", [])[:] = profiles
    # Cibles externes : lues par la surveillance (listes des sondes) et à la réception des résultats
    live.setdefault("TARGET", [])[:] = copy.deepcopy(disk_cfg.get("TARGET", []) or [])
    if changed_clients:
        live.setdefault("SERVER_CLIENT", [])[:] = live_clients
        dynamic = _dynamic_uids(state)
        # Sur place et sans jamais vider l'ensemble : une authentification entre-temps (server_auth) ne verrait plus
        # le client dynamique et ne mémoriserait pas son adresse
        fresh = {c["UID"] for c in disk_cfg.get("SERVER_CLIENT", []) if c.get("IP_ADDRESS") == DYNAMIC_IP}
        dynamic.intersection_update(fresh)
        dynamic.update(fresh)
        for uid in [u for u in current if u not in new_clients]:
            current.pop(uid, None)  # client retiré : plus de config générée pour lui
    _, state["_dict_by_group_of_generated_tuple_for_map"] = generate_client_config_mesh(live, current)
    if live_dbs is not None:
        live.setdefault("DATABASE", [])[:] = live_dbs
        _rebuild_connections(state, live, recreated)

    for uid in affected:
        client = state["dict_of_clients"].get(uid)
        if client is None or client.status != "CONNECTED":
            continue
        commands = state["dict_of_commands_for_network_clients"]
        if uid not in reconnecting | everyone and LIVE_CONFIG in (getattr(client, "capabilities", None) or ()):
            # Seuls ses flux changent : la configuration du moment lui est envoyée, sans reconnexion
            st_cc_commands.replace_action(commands, uid, {"ACTION": "NEWCONFIG"})  # la dernière suffit
            result["reconfigured_clients"].append(uid)
        else:
            st_cc_commands.enqueue(commands, uid, {"ACTION": "RECONNECT_CLIENT"})
            result["reconnected_clients"].append(uid)
    try:  # les tableaux de bord suivent tout de suite (flux retirés, rôles)
        st_flow_catalog.PUBLISHER.maybe(live, current, state.get("conn_db"), force=True)
    except Exception as exc:  # noqa: BLE001
        log.error(f"EXPECTED FLOWS NOT PUBLISHED: {type(exc).__name__}:{exc}")
    log.info(f"{action} BY {actor}: {summary}; RECONFIGURING {result['reconfigured_clients']}; "
             f"RECONNECTING {result['reconnected_clients']}; "
             f"RECREATED DATABASE CONNECTIONS {recreated}")
    return dict(result, version=entry["version"])


def _apply_members(cfg, group_uid, values):
    """MEMBER_UIDS du formulaire : appartenance exacte du groupe. Absent, null ou "" = inchangée (un script qui
    sérialise un champ non renseigné ne vide pas le groupe) ; [] = aucun membre hormis les hubs. Appelée avant
    _apply_topology, qui rajoute les hubs : un hub reste toujours membre."""
    raw = values.get("MEMBER_UIDS")
    if raw is None or raw == "":
        return
    wanted = set(_as_list(raw))
    clients = cfg.get("SERVER_CLIENT", [])
    if wanted - {c["UID"] for c in clients}:
        # signalée avec une éventuelle erreur de topologie (_apply_topology n'est pas encore passée)
        _raise(dict(st_topology.errors(_topology_probe(values), [c["UID"] for c in clients]),
                    MEMBER_UIDS=FIELD_MESSAGES["MEMBER_UIDS"]))
    for c in clients:
        groups = c.get("MESH_GROUP_UID_LIST") or []
        if c["UID"] in wanted and group_uid not in groups:
            c["MESH_GROUP_UID_LIST"] = groups + [group_uid]
        elif c["UID"] not in wanted and group_uid in groups:
            groups.remove(group_uid)  # liste déjà présente : on ne crée pas la clé chez un client qui ne l'a pas


def _topology_probe(values):
    """Topologie du formulaire (MESH par défaut) et ses hubs, sous la forme lue par st_topology.errors."""
    topology = str(values.get("TOPOLOGY", "") or "MESH").strip().upper()
    return {"TOPOLOGY": topology, "HUBS": _as_list(values.get("HUBS")) if topology != "MESH" else []}


def _apply_topology(cfg, g, values):
    """Topologie du formulaire (MESH par défaut) ; un hub qui n'est pas encore membre du groupe le rejoint."""
    probe = _topology_probe(values)
    topology, hubs = probe["TOPOLOGY"], probe["HUBS"]
    _raise(st_topology.errors(probe, [c["UID"] for c in cfg.get("SERVER_CLIENT", [])]))
    if topology == "MESH":
        g.pop("TOPOLOGY", None)
        g.pop("HUBS", None)
        return
    g["TOPOLOGY"], g["HUBS"] = topology, hubs
    for hub in hubs:
        client = _find_by(cfg.get("SERVER_CLIENT", []), "UID", hub)
        if g["UID"] not in client.setdefault("MESH_GROUP_UID_LIST", []):
            client["MESH_GROUP_UID_LIST"].append(g["UID"])


def _hub_groups_left(cfg, uid, new_groups):
    """Groupes dont le client est hub et qu'il quitterait."""
    return [g["UID"] for g in cfg.get("MESH_GROUP", []) if uid in (g.get("HUBS") or []) and g["UID"] not in new_groups]


def _impact(assessment):
    """Résumé de l'impact d'un changement, pour l'aperçu."""
    before, after = assessment["before"], assessment["after"]
    busiest = assessment["busiest"]
    entry = after["clients"].get(busiest) if busiest else None
    return {"flows_before": before["total_flows"], "flows_after": after["total_flows"],
            "added_flows": assessment["added_flows"],
            "points_per_s_before": before["points_per_s"], "points_per_s_after": after["points_per_s"],
            "busiest": dict(entry, uid=busiest) if entry else None,
            "alert": assessment["alert"], "alert_reason": assessment["alert_reason"], "limits": assessment["limits"]}


def _hub_suggestion(cfg):
    """Pour les grands groupes en maillage complet : ce que donnerait une topologie à deux hubs."""
    hints = []
    for g in cfg.get("MESH_GROUP", []):
        n = len(_members(cfg, g["UID"]))
        if st_topology.topology(g) == "MESH" and n >= 6 and not g.get("DISABLED"):
            hints.append(f"{g['UID']} ({n} members): {n * (n - 1)} flows as a full mesh, "
                         f"{st_topology.flow_count({'TOPOLOGY': 'DUAL_HUB'}, n)} with a dual hub")
    return (". Consider a hub topology: " + "; ".join(hints)) if hints else ""


def _edges(generated):
    """Flux d'un client dans la config générée. send_config y ajoute CLIENT et GLOBAL à chaque connexion : ces clés
    ne disent rien d'un changement de mesh group."""
    generated = generated or {}
    return {k: generated.get(k) or {} for k in ("LISTENERS", "CONNECTORS")}


def _apply_form(g, values):
    for k in EDITABLE_FIELDS:
        value = str(values.get(k, "") or "").strip()
        if value:
            g[k] = value
        else:
            g.pop(k, None)  # seulement possible avec un profil, qui fournit alors la valeur
    g.pop("PACKET_PER_SECOND", None)  # le formulaire fixe le débit et la taille : le 3e est recalculé
    for key in ("DESCRIPTION", "IPERF3_PROFILE"):
        value = str(values.get(key, "") or "").strip()
        if value:
            g[key] = value
        else:
            g.pop(key, None)
    if "ALERT_EMAIL" in values:  # absent d'une requête (ancien appelant) : inchangé
        value = st_herald.group_value(values.get("ALERT_EMAIL"))  # false, none… : off, comme à la validation
        if value == st_herald.OFF:
            g["ALERT_EMAIL"] = st_herald.OFF
        elif value:
            g["ALERT_EMAIL"] = ", ".join(st_herald.parse_addresses(value))
        else:
            g.pop("ALERT_EMAIL", None)


def _raise_on_field_errors(values, with_uid=False, optional=False):
    errors = field_errors(values, with_uid, optional)
    if errors:
        raise OpError(400, "Some fields are invalid", errors)


def _find(cfg, uid):
    return next((g for g in cfg.get("MESH_GROUP", []) if g["UID"] == uid), None)


def _require(cfg, uid):
    g = _find(cfg, uid)
    if g is None:
        raise OpError(404, f"Mesh group '{uid}' not found")
    return g


def _members(cfg, uid):
    return [c["UID"] for c in cfg.get("SERVER_CLIENT", []) if uid in c.get("MESH_GROUP_UID_LIST", [])]


def _read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


# ---------------------------------------------------------------------------------- certificats signés (CSR)

def _cert_store(state):
    from lib import st_certs
    from lib.st_global import DefaultValues
    return st_certs.CertStore(state.get("crypto_dir") or os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "crypto"))


def _current_cert_paths(state, service):
    """(certificat, clé) en service : donnés dans la configuration, sinon les autosignés générés."""
    live = state["config"].get("SERVER", {})
    if service == "control":
        return live.get("SERVER_X509_CERTIFICATE"), live.get("SERVER_X509_PRIVATE_KEY")
    cert, key = live.get("WEBUI_X509_CERTIFICATE"), live.get("WEBUI_X509_PRIVATE_KEY")
    if cert and key:
        return cert, key
    d = os.path.join(_cert_store(state).directory, "WEBUI_X509_SELFSIGNED_DIRECTORY")
    return os.path.join(d, "certificate_webui.pem"), os.path.join(d, "private_key_webui.pem")


def certificates(state):
    """Pour l'interface web et le canal de contrôle : certificat en service et requête en cours."""
    from lib import st_certs
    store, out = _cert_store(state), {}
    for service in st_certs.SERVICES:
        cert, _ = _current_cert_paths(state, service)
        current = None
        if cert and os.path.isfile(cert):
            try:
                with open(cert, encoding="utf-8") as f:
                    current = st_certs.describe(f.read())
            except st_certs.CertError:
                current = None
        out[service] = {"CURRENT": current, "PENDING": store.pending(service)}
    out["webui"]["HTTPS"] = bool(state["config"].get("SERVER", {}).get("WEBUI_TLS"))
    return out


def certificate_request(state, service, values, actor):
    """Requête de signature (CSR). KEY : « reuse » (clé actuelle ; par défaut pour le canal de contrôle, dont les
    sondes ont épinglé la clé), ou un type de clé neuve (rsa2048, rsa3072, rsa4096, ec256, ec384)."""
    from lib import st_certs
    key = str(values.get("KEY") or ("reuse" if service == "control" else "rsa3072")).strip().lower()
    names = [n.strip() for n in re.split(r"[,\s]+", str(values.get("NAMES", "") or "")) if n.strip()]
    reuse = None
    if key == "reuse":
        _, reuse = _current_cert_paths(state, service)
        if not reuse or not os.path.isfile(reuse):
            raise OpError(409, "No current key to reuse: choose a key type", {"KEY": "No current key"})
    try:
        csr = _cert_store(state).create_csr(service, values.get("COMMON_NAME"), names, values.get("ORGANIZATION", ""),
                                            values.get("COUNTRY", ""), key_type=None if reuse else key,
                                            reuse_key=reuse)
    except st_certs.CertError as exc:
        raise OpError(400, str(exc), {"COMMON_NAME": str(exc)})
    store.log_event(state["config_file_path"], actor, "CREATE_CSR",
                    f"Certificate request for the {service} ({values.get('COMMON_NAME')}, {'current key' if reuse else key})")
    return {"CSR": csr}


def cancel_certificate_request(state, service, actor):
    _cert_store(state).cancel(service)
    store.log_event(state["config_file_path"], actor, "CANCEL_CSR", f"Certificate request for the {service} cancelled")
    return {"ok": True}


def install_certificate(state, service, values, actor, dry_run=False):
    """Installe le certificat signé retourné par l'autorité (et sa chaîne) ; redémarrage nécessaire."""
    from lib import st_certs
    pem = str(values.get("PEM", "") or "")
    cs = _cert_store(state)
    try:
        certs, _ = cs.check(service, pem)
    except st_certs.CertError as exc:
        raise OpError(400, str(exc), {"PEM": str(exc)})
    info = st_certs.describe(pem)
    if service == "control":
        cert, _ = _current_cert_paths(state, service)
        try:
            with open(cert, encoding="utf-8") as f:
                same_key = st_certs.describe(f.read())["KEY_SHA256"] == info["KEY_SHA256"]
        except (OSError, TypeError, st_certs.CertError):
            same_key = False
        if not same_key and not _bool_text(values.get("CONFIRM_NEW_KEY")):
            msg = ("This certificate has a new key: clients that pinned the current key will refuse the server until their SERVER_CERT_SHA256 (or syntraf_server_pin) is updated. Confirm to install it anyway.")  # noqa: E501
            raise OpError(409, msg, {"PEM": "New key"})
    if dry_run:
        return {"certificate": info, "dry_run": True}
    cs.install(service, pem)
    cert_file, key_file = cs.installed_paths(service)
    cfg = read_disk(state)
    server = cfg.setdefault("SERVER", {})
    if service == "control":
        server["SERVER_X509_CERTIFICATE"], server["SERVER_X509_PRIVATE_KEY"] = cert_file, key_file
    else:
        server["WEBUI_X509_CERTIFICATE"], server["WEBUI_X509_PRIVATE_KEY"] = cert_file, key_file
        server["WEBUI_TLS"] = True
    result = _commit(state, cfg, actor, "INSTALL_CERTIFICATE",
                     f"Certificate of the {service} installed ({info['SUBJECT']}, issued by {info['ISSUER']}, until {info['NOT_AFTER'][:10]})", False)
    return dict(result, certificate=info)


# ---------------------------------------------------------------------------------- carte en direct

def _replay_instant(at):
    import time as _time
    try:
        at = int(float(at))
    except (TypeError, ValueError, OverflowError):  # « inf » et « 1e999 » : OverflowError
        raise OpError(400, "Invalid instant", {"at": "Seconds since 1970 (Unix time)"})
    if at < 0:  # un négatif géant partait tel quel vers VictoriaMetrics
        raise OpError(400, "Invalid instant", {"at": "Seconds since 1970 (Unix time)"})
    if at > _time.time() + 60:
        raise OpError(400, "Invalid instant", {"at": "This instant is in the future"})
    return at


def live_topology(state, mesh_group=None, at=None):
    """Sondes (état, NAT) et liens attendus, colorés selon la qualité de la dernière minute (lib/st_live_map.py) ;
    at (secondes Unix) : l'état du réseau à cet instant passé, pour rejouer un incident."""
    from lib import st_flow_catalog, st_host_stats, st_link, st_live_map
    cfg = state["config"]
    mesh_group = _map_group(cfg, mesh_group)
    flows = st_flow_catalog.expected_flows(cfg, state.get("_dict_by_node_generated_config") or {})
    clients = []
    for c in read_disk(state).get("SERVER_CLIENT", []):
        obj = state["dict_of_clients"].get(c["UID"])
        clients.append({"uid": c["UID"], "status": getattr(obj, "status", "NEVER_SEEN") if obj else "NEVER_SEEN",
                        "behind_nat": st_nat.outbound_only(c) or bool(getattr(obj, "nat_detected", False)),
                        # déclaré ou annoncé par la sonde : c'est lui qui décide des flux générés (et des règles NAT
                        # des flux désactivés)
                        "nat_declared": st_nat.outbound_only(c),
                        "mesh_groups": c.get("MESH_GROUP_UID_LIST", []),
                        "host": st_host_stats.latest(obj)})  # charge du poste : CPU, mémoire, carte réseau
        clients[-1]["wifi"] = st_link.wifi_summary((clients[-1]["host"] or {}).get("link"))  # icône Wi-Fi
    vm = next((d for d in cfg.get("DATABASE", []) if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"), None)
    metrics = {k: {} for k in st_live_map.QUERIES}
    alerts = []
    if at is not None:
        at = _replay_instant(at)
        if vm is None:
            raise OpError(409, "Replaying needs a VictoriaMetrics database")
        from lib.st_vm_admin import VmAdmin
        admin = VmAdmin(vm)
        metrics = st_live_map.read_metrics(admin, at=at)
        past = st_live_map.read_status(admin, at)  # sans collecte de /metrics : état inconnu
        hosts = st_live_map.read_host(admin, at)  # charge des postes à cet instant (historisée par /metrics)
        wifi = st_live_map.read_wifi(admin, at)  # icône Wi-Fi à cet instant
        for c in clients:
            c["status"] = past.get(c["uid"], "UNKNOWN")
            c["host"] = hosts.get(c["uid"])
            c["wifi"] = wifi.get(c["uid"])
        alerts = st_live_map.read_alerts(admin, at)
    else:
        if vm is not None:
            from lib.st_vm_admin import VmAdmin
            metrics = st_live_map.read_metrics(VmAdmin(vm))
        from lib import st_baseline
        alerts = [a for a in st_baseline.BOOK.open() if a.get("CLIENT")]
    if mesh_group is None:  # aucun mesh group : carte vide (jamais tous les groupes mêlés)
        flows, clients = [], []
    # Chemin de chaque sens (réseau local ou Internet) d'après les connecteurs en service ; en relecture aussi
    # (les adresses d'alors ne sont pas historisées)
    from lib import st_addresses
    networks, vpn = st_addresses.internal_networks(cfg), st_addresses.vpn_networks(cfg)
    full = st_addresses.full_tunnel(cfg)
    on_vpn = st_addresses.vpn_clients(cfg.get("SERVER_CLIENT", []), vpn)
    paths = st_live_map.flow_paths(state.get("_dict_by_node_generated_config") or {}, networks, vpn, on_vpn, full)
    from lib import st_disabled_flows, st_topology
    generated = state.get("_dict_by_node_generated_config") or {}
    disabled = st_disabled_flows.map_state(cfg, generated, flows)
    result = st_live_map.build(flows, clients, metrics, mesh_group=mesh_group, alerts=alerts, paths=paths,
                               disabled=disabled)
    # Groupes où chaque paire est retenue : la fenêtre de désactivation propose de les traiter ensemble
    common = {}
    for g, a, b in st_topology.selected_pairs(cfg):
        common.setdefault((a, b), []).append(g)
    for link in result["links"]:
        link["common_groups"] = sorted(common.get((min(link["a"], link["b"]), max(link["a"], link["b"])), []))
    result["internal_networks"] = [str(n) for n in networks]
    result["vpn_networks"] = [str(n) for n in vpn]
    result["vpn_mode"] = "full" if full else "split"
    result["at"] = at
    result["mesh_group"] = mesh_group
    result["mesh_groups"] = sorted(g["UID"] for g in cfg.get("MESH_GROUP", []) if not g.get("DISABLED"))
    # Hubs des mesh groups affichés (placement : au centre)
    from lib import st_topology
    shown = [g for g in cfg.get("MESH_GROUP", []) if not g.get("DISABLED") and g.get("UID") == mesh_group]
    result["hubs"] = sorted({h for g in shown for h in st_topology.hubs(g)})
    result["metrics_available"] = vm is not None
    return result


def _map_group(cfg, mesh_group):
    """La carte montre un seul mesh group : celui demandé, sinon le premier (par nom) ; None s'il n'y en a aucun."""
    groups = sorted(g["UID"] for g in cfg.get("MESH_GROUP", []) if not g.get("DISABLED"))
    if mesh_group in (None, ""):
        return groups[0] if groups else None
    if mesh_group not in groups:
        raise OpError(404, f"Mesh group '{mesh_group}' not found (or disabled)")
    return mesh_group


def topology_timeline(state, start, end, mesh_group=None):
    """Frise de la carte : pire état de chaque pas (environ 360 sur la fenêtre) et alertes ouvertes, de start à end."""
    import time as _time
    from lib import st_live_map
    start, end = _replay_instant(start), _replay_instant(end if end not in (None, "") else _time.time())
    if end <= start or end - start > 31 * 86400:
        raise OpError(400, "Invalid window", {"from": "Before 'to', and at most 31 days earlier"})
    vm = next((d for d in state["config"].get("DATABASE", [])
               if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"), None)
    if vm is None:
        raise OpError(409, "Replaying needs a VictoriaMetrics database")
    from lib.st_vm_admin import VmAdmin
    step = max(60, ((end - start) // 360) // 60 * 60)
    start = start // step * step
    mesh_group = _map_group(state["config"], mesh_group)
    return dict(st_live_map.timeline(VmAdmin(vm), start, end, step, mesh_group), step=step, mesh_group=mesh_group)


# ---------------------------------------------------------------------------------- tests TCP planifiés

TCP_FIELDS = ("MESH_GROUP", "EVERY", "DURATION", "DIRECTION", "PARALLEL", "WINDOW", "BANDWIDTH", "MSS", "CONGESTION",
              "DSCP", "OMIT", "MODE", "AUTO_FACTOR", "DESCRIPTION")


def list_tcp_tests(state):
    return copy.deepcopy(read_disk(state).get("TCP_TEST", []))


def _tcp_apply(t, values):
    for key in TCP_FIELDS:
        value = str(values.get(key, "") or "").strip()
        if value:
            t[key] = value.lower() if key in ("DIRECTION", "MODE", "CONGESTION") else value
        else:
            t.pop(key, None)
    for key, default in (("ENABLED", True), ("AUTO_PACING", False)):
        if key in values:
            t[key] = values[key] is True or _bool_text(values[key])
        else:
            t.setdefault(key, default)


def _tcp_errors(cfg, values, with_uid):
    from lib import st_tcp_tests as tt
    groups = {g["UID"] for g in cfg.get("MESH_GROUP", [])}
    return tt.field_errors(values, mesh_groups=groups, with_uid=with_uid)


def create_tcp_test(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    _raise(_tcp_errors(cfg, values, True))
    if _find_by(cfg.get("TCP_TEST", []), "UID", uid) is not None:
        raise OpError(409, f"TCP test '{uid}' already exists", {"UID": "This name is already used"})
    t = {"UID": uid}
    _tcp_apply(t, values)
    cfg.setdefault("TCP_TEST", []).append(t)
    return dict(_commit(state, cfg, actor, "CREATE_TCP_TEST", f"TCP test '{uid}' created", dry_run), uid=uid)


def update_tcp_test(state, uid, values, actor, dry_run=False):
    cfg = read_disk(state)
    t = _find_by(cfg.get("TCP_TEST", []), "UID", uid)
    if t is None:
        raise OpError(404, f"TCP test '{uid}' not found")
    _raise(_tcp_errors(cfg, values, False))
    _tcp_apply(t, values)
    return dict(_commit(state, cfg, actor, "UPDATE_TCP_TEST", f"TCP test '{uid}' updated", dry_run), uid=uid)


def delete_tcp_test(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    t = _find_by(cfg.get("TCP_TEST", []), "UID", uid)
    if t is None:
        raise OpError(404, f"TCP test '{uid}' not found")
    cfg["TCP_TEST"].remove(t)
    return dict(_commit(state, cfg, actor, "DELETE_TCP_TEST", f"TCP test '{uid}' deleted", dry_run), uid=uid)


def run_tcp_test_now(state, uid, actor):
    from lib import st_tcp_tests as tt
    if _find_by(read_disk(state).get("TCP_TEST", []), "UID", uid) is None:
        raise OpError(404, f"TCP test '{uid}' not found")
    tt.SCHEDULER.run_now(uid)
    store.log_event(state["config_file_path"], actor, "RUN_TCP_TEST", f"TCP test '{uid}' started by hand")
    return {"uid": uid, "queued": True}


# ---------------------------------------------------------------------------------------- cibles externes

LOAD_WARNING_PROBES = 20      # instance synchronisée : autant de sondes vers un même hôte dans la même seconde
_RATE = {"": 1, "K": 1e3, "M": 1e6, "G": 1e9}


def list_targets(state):
    return copy.deepcopy(read_disk(state).get("TARGET", []))


def _target_errors(cfg, values, with_uid, uid=None):
    """Erreurs par champ, y compris l'espacement des sondes d'un serveur iperf3."""
    from lib import st_targets
    groups = {g["UID"] for g in cfg.get("MESH_GROUP", [])}
    clients = {c["UID"] for c in cfg.get("SERVER_CLIENT", [])}
    errors = st_targets.field_errors(values, groups, clients, with_uid=with_uid)
    if not errors and str(values.get("TYPE", "")).strip().upper() == "IPERF3":
        candidate = st_targets.normalize(dict(values, UID=uid or values.get("UID")))
        offsets, enough = st_targets.iperf3_offsets(candidate, cfg)
        if not enough:
            need = math.ceil(len(offsets) * st_targets.pass_seconds(candidate) * 1.5)
            errors["EVERY"] = f"Too short for {len(offsets)} probes: at least {need} s"
    if not errors and str(values.get("TYPE", "")).strip().upper() == "STUN":
        errors.update(_stun_port_errors(cfg, st_targets.normalize(dict(values, UID=uid or values.get("UID")))))
    return errors


STUN_PORT_HOLD_MAX_MS = 4000   # au-delà, une autre instance au même port source attend plus que PORT_WAIT_S (5 s)


def _stun_port_errors(cfg, target):
    """Deux instances STUN au même port source fixe : la seconde attend que la première le libère (5 s au plus) ;
    refusé si l'une le garde trop longtemps (rafale + attente de la dernière réponse)."""
    from lib import st_targets

    def hold_ms(t):
        p = st_targets._params(st_targets.TYPES["STUN"], t.get("PARAMS"))[0]
        return p["COUNT"] * p["SPACING_MS"] + p["TIMEOUT_MS"], p.get("SOURCE_PORT") or 0
    mine, port = hold_ms(target)
    if not port:
        return {}
    limit = STUN_PORT_HOLD_MAX_MS // 1000
    for other in cfg.get("TARGET", []) or []:
        if not isinstance(other, dict) or other.get("UID") == target["UID"] \
                or str(other.get("TYPE", "")).upper() != "STUN":
            continue
        theirs, other_port = hold_ms(other)
        if other_port == port and max(mine, theirs) > STUN_PORT_HOLD_MAX_MS:
            used = other["UID"]
            return {"PARAMS.SOURCE_PORT": f"Also used by {used}, and a run holds it more than {limit} s: choose another port"}
    return {}


def create_target(state, values, actor, dry_run=False):
    from lib import st_targets
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    _raise(_target_errors(cfg, values, True))
    if _find_by(cfg.get("TARGET", []), "UID", uid) is not None:
        raise OpError(409, f"Target '{uid}' already exists", {"UID": "This name is already used"})
    cfg.setdefault("TARGET", []).append(st_targets.normalize(values))
    return dict(_commit(state, cfg, actor, "CREATE_TARGET", f"Target '{uid}' created", dry_run), uid=uid)


def update_target(state, uid, values, actor, dry_run=False):
    from lib import st_targets
    cfg = read_disk(state)
    t = _find_by(cfg.get("TARGET", []), "UID", uid)
    if t is None:
        raise OpError(404, f"Target '{uid}' not found")
    _raise(_target_errors(cfg, values, False, uid))
    cfg["TARGET"][cfg["TARGET"].index(t)] = st_targets.normalize(dict(values, UID=uid))
    return dict(_commit(state, cfg, actor, "UPDATE_TARGET", f"Target '{uid}' updated", dry_run), uid=uid)


def delete_target(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    t = _find_by(cfg.get("TARGET", []), "UID", uid)
    if t is None:
        raise OpError(404, f"Target '{uid}' not found")
    cfg["TARGET"].remove(t)
    if not cfg["TARGET"]:
        del cfg["TARGET"]   # sinon « TARGET = [] » en tête du fichier
    return dict(_commit(state, cfg, actor, "DELETE_TARGET", f"Target '{uid}' deleted", dry_run), uid=uid)


def run_target_now(state, uid, actor):
    from lib import st_targets_server
    if _find_by(read_disk(state).get("TARGET", []), "UID", uid) is None:
        raise OpError(404, f"Target '{uid}' not found")
    probes = st_targets_server.run_now(state["config"], uid, state["dict_of_clients"],
                                       state["dict_of_commands_for_network_clients"])
    store.log_event(state["config_file_path"], actor, "RUN_TARGET", f"Target '{uid}' started by hand")
    return {"uid": uid, "probes": probes}


def targets_status(state):
    from lib import st_targets_server
    return st_targets_server.grid(state["config"], state["dict_of_clients"])


def target_types():
    """Registre des types (paramètres, plateformes, métriques, seuils) et modèles, pour l'interface."""
    from lib import st_targets
    types = {name: {"label": t.label, "description": t.description, "platforms": list(t.platforms or []),
                    "requires": t.requires, "min_every_s": t.min_every_s, "exclusive": t.exclusive,
                    "metrics": list(t.metrics), "main_metric": t.main_metric, "host_param": t.host_param,
                    "units": {m: st_targets.unit(m) for m in t.metrics},
                    "thresholds": {m: list(v) for m, v in t.thresholds.items()},
                    "params": [p._asdict() | {"choices": list(p.choices or [])} for p in t.params]}
             for name, t in st_targets.TYPES.items()}
    templates = [dict(v, id=k) for k, v in st_targets.TEMPLATES.items()]
    return {"types": types, "templates": copy.deepcopy(templates)}


def _size(megabytes):
    return f"{round(megabytes / 1000, 1):g} GB" if megabytes >= 1000 else f"{round(megabytes, 1):g} MB"


def _iperf3_traffic(target, n, every_s):
    params = target.get("PARAMS") or {}
    udp = str(params.get("PROTOCOL", "TCP")).upper() == "UDP"
    rate = str(params.get("BANDWIDTH") or "").strip().upper() or ("10M" if udp else "")
    if not rate:
        return "unlimited"
    bits = float(rate.rstrip("KMG") or 0) * _RATE[rate[-1] if rate[-1] in "KMG" else ""]
    directions = 2 if str(params.get("DIRECTION", "both")).lower() == "both" else 1
    per_pass = bits * int(params.get("DURATION_S") or 10) * directions * n / 8 / 1e6
    return f"{_size(per_pass)} per pass, {_size(per_pass * 86400 / every_s)} per day"


def target_preview(state, values):
    """Sondes qui exécuteront l'instance, celles écartées (et pourquoi), avertissement de charge, trafic iperf3."""
    from lib import st_targets, st_targets_server
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    errors = _target_errors(cfg, values, False, uid or "PREVIEW")
    out = {"runs_on": [], "skipped": {}, "load_warning": None, "errors": errors}
    type_def = st_targets.TYPES.get(str(values.get("TYPE", "")).strip().upper())
    if type_def is None:
        return out
    clients = state["dict_of_clients"]
    for probe in st_targets.effective_probes(values, cfg):
        client = clients.get(probe)
        platform = getattr(client, "platform", None)
        reason = None
        if client is not None and getattr(client, "status", None) == "CONNECTED":   # trop ancienne : le dit
            reason = st_targets.skip_reason(type_def.name, getattr(client, "target_types", None), platform)
        elif platform and type_def.platforms and not any(str(platform).startswith(p) for p in type_def.platforms):
            reason = "Windows only" if type_def.platforms == ("windows",) else "Not for this platform"
        if reason:
            out["skipped"][probe] = reason
        else:
            out["runs_on"].append(probe)
    if errors:
        return out
    target = st_targets.normalize(dict(values, UID=uid or "PREVIEW"))
    host, warnings = st_targets_server._host(target), []
    if host and target["SYNCHRONIZED"] and len(out["runs_on"]) >= LOAD_WARNING_PROBES:
        warnings.append(f"{len(out['runs_on'])} probes will query {host} in the same second")
    if type_def.name == "IPERF3":
        port = (target.get("PARAMS") or {}).get("PORT", 5201)
        same = [t.get("UID") for t in cfg.get("TARGET", []) if t.get("UID") != uid
                and str(t.get("TYPE", "")).upper() == "IPERF3"
                and (t.get("PARAMS") or {}).get("HOST") == host and (t.get("PARAMS") or {}).get("PORT", 5201) == port]
        if same:
            warnings.append(f"{', '.join(same)} also tests {host}:{port}: their passes may meet the server busy")
        out["traffic"] = _iperf3_traffic(target, len(out["runs_on"]), st_targets.parse_every(target["EVERY"]))
    out["load_warning"] = "; ".join(warnings) or None
    return out


def trace_target(state, uid, client, actor):
    """Trace du chemin d'une sonde de l'instance vers l'hôte de la cible (comme à l'ouverture d'une alerte)."""
    from lib import st_paths, st_targets, st_targets_server
    t = _find_by(state["config"].get("TARGET", []) or [], "UID", uid)
    if t is None:
        raise OpError(404, f"Target '{uid}' not found")
    if str(client or "") not in st_targets.effective_probes(t, state["config"]):
        raise OpError(400, "Invalid path trace", {"client": "A probe this target is assigned to"})
    host = st_targets_server._host(t)
    if not host:
        raise OpError(409, "This target has no host to trace")
    rec = st_paths.store().request(client, uid, "manual", address=host)
    store.log_event(state["config_file_path"], actor, "TRACE_PATH", f"Path trace {client} -> {host} ({uid}) requested")
    return rec


def target_history(state, uid, client=None, start=None, end=None):
    """Métrique principale et échecs d'une instance (par sonde), pas de 60 s, 31 jours au plus."""
    import time as _time
    from lib import st_targets
    t = _find_by(state["config"].get("TARGET", []) or [], "UID", uid)
    if t is None:
        raise OpError(404, f"Target '{uid}' not found")
    if client not in (None, "") and not st_targets.UID_RE.match(str(client)):
        raise OpError(400, "Invalid client", {"client": "A probe name"})
    end = _replay_instant(end) if end not in (None, "") else int(_time.time())
    start = _replay_instant(start) if start not in (None, "") else end - 86400
    if end <= start or end - start > 31 * 86400:
        raise OpError(400, "Invalid window", {"from": "Before 'to', and at most 31 days earlier"})
    vm = next((d for d in state["config"].get("DATABASE", [])
               if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"), None)
    if vm is None:
        raise OpError(409, "The history needs a VictoriaMetrics database")
    from lib.st_vm_admin import VmAdmin, VmError
    type_def = st_targets.TYPES.get(str(t.get("TYPE", "")).upper())
    main = type_def.main_metric if type_def else None
    selector = f'TARGET="{uid}"' + (f',SERVER="{client}"' if client else "")
    series = []
    try:
        admin = VmAdmin(vm)
        for metric in [m for m in (main, "FAILED") if m]:
            for s in admin.query_range(f"avg_over_time(SYNTRAF_TARGET_{metric}{{{selector}}}[60s])", start, end, 60):
                series.append({"client": (s.get("metric") or {}).get("SERVER"), "metric": metric,
                               "values": [[float(ts), float(v)] for ts, v in s.get("values", [])]})
    except VmError as exc:
        raise OpError(503, f"VictoriaMetrics unreachable ({exc})")
    return {"uid": uid, "step": 60, "from": start, "to": end, "unit": st_targets.unit(main) if main else "",
            "series": series}


def _query_limit(value, default, cap):
    """Nombre de lignes demandé (paramètre de requête) : 400 si ce n'est pas un entier."""
    try:
        return max(1, min(int(value or default), cap))
    except (TypeError, ValueError):
        raise OpError(400, "Invalid limit", {"limit": "Must be a whole number"})


def list_paths(state, source=None, destination=None, both=False, limit=100):
    """Traces du chemin, les plus récentes d'abord (lib/st_paths.py)."""
    from lib import st_paths
    return st_paths.store().list(source=source or None, destination=destination or None, both=both,
                                 limit=_query_limit(limit, 100, st_paths.KEEP))


def get_path(state, rid):
    from lib import st_paths
    rec = st_paths.store().get(rid)
    if rec is None:
        raise OpError(404, f"Path trace '{rid}' not found")
    return rec


def compare_paths(state, first, second):
    """Deux traces alignées saut par saut (lib/st_paths.compare)."""
    from lib import st_paths
    recs = [get_path(state, rid) for rid in (first, second)]
    try:
        return st_paths.compare(*recs)
    except ValueError as exc:
        raise OpError(409, str(exc))


def request_path(state, body, actor):
    """Trace du chemin de SOURCE vers DESTINATION, faite par la sonde SOURCE au prochain passage de la surveillance."""
    from lib import st_paths
    probes = {c.get("UID") for c in state["config"].get("SERVER_CLIENT", [])}
    source, destination = str(body.get("SOURCE", "")), str(body.get("DESTINATION", ""))
    errors = {}
    if source not in probes:
        errors["SOURCE"] = "Unknown probe"
    if destination not in probes:
        errors["DESTINATION"] = "Unknown probe"
    elif destination == source:
        errors["DESTINATION"] = "Choose another probe than the source"
    if errors:
        raise OpError(400, "Invalid path trace", errors)
    rec = st_paths.store().request(source, destination, "manual")
    store.log_event(state["config_file_path"], actor, "TRACE_PATH", f"Path trace {source} -> {destination} requested")
    return rec


def list_reachability(state, client=None, limit=50):
    """Tests d'accessibilité entrante, les plus récents d'abord (lib/st_reach.py)."""
    from lib import st_reach
    return st_reach.store().list(target=client or None, limit=_query_limit(limit, 50, st_reach.KEEP))


def get_reachability(state, rid):
    from lib import st_reach
    rec = st_reach.store().get(rid)
    if rec is None:
        raise OpError(404, f"Reachability test '{rid}' not found")
    return rec


def request_reachability(state, body, actor):
    """Test de l'accessibilité entrante de CLIENT : il ouvre ses ports un instant, ses pairs essaient de les joindre."""
    from lib import st_reach
    probes = {c.get("UID") for c in state["config"].get("SERVER_CLIENT", [])}
    client = str(body.get("CLIENT", ""))
    if client not in probes:
        raise OpError(400, "Invalid reachability test", {"CLIENT": "Unknown probe"})
    obj = state["dict_of_clients"].get(client)
    if obj is None or getattr(obj, "status", "") != "CONNECTED":
        raise OpError(409, f"Probe '{client}' is not connected")
    rec = st_reach.store().request(client, "manual")
    store.log_event(state["config_file_path"], actor, "TEST_REACHABILITY", f"Reachability test of {client} requested")
    return rec


def _selftest_probe(state, uid):
    """(sonde connectée ou None, ses capacités) ; 404 si la sonde n'existe pas."""
    known = {c.get("UID") for c in state["config"].get("SERVER_CLIENT", [])} | set(state.get("dict_of_clients") or {})
    if uid not in known:
        raise OpError(404, f"Client '{uid}' not found")
    obj = (state.get("dict_of_clients") or {}).get(uid)
    connected = obj is not None and getattr(obj, "status", "") == "CONNECTED"
    return (obj if connected else None), set(getattr(obj, "capabilities", None) or ())


def request_host_selftest(state, uid, actor, params=None):
    """Auto-test du poste de la sonde uid (lib/st_host_selftest.py) : une action en file, un seul à la fois.
    params : {RATE_MBPS, DURATION_S}, chacun facultatif (débit proposé, 30 s par passe)."""
    from lib import st_host_selftest as hst
    obj, caps = _selftest_probe(state, uid)
    if obj is None:
        raise OpError(409, f"Probe '{uid}' is not connected")
    if hst.CAPABILITY not in caps:
        raise OpError(409, f"Probe '{uid}' is too old for the host self-test: update it")
    proposed = hst.plan(state.get("_dict_by_node_generated_config") or {}, uid)
    try:
        rate, duration = hst.requested(params if isinstance(params, dict) else {}, proposed["RATE_BPS"])
    except ValueError as exc:
        raise OpError(400, str(exc))
    if duration > hst.OLD_MAX_DURATION_S and hst.CAPABILITY_V2 not in caps:
        raise OpError(409, f"Probe '{uid}' runs at most {hst.OLD_MAX_DURATION_S} seconds per pass: update it for a longer self-test")
    command = hst.new_command(dict(proposed, RATE_BPS=rate), duration)
    if not hst.reserve(uid, command, actor=actor):  # vérifié et réservé d'un bloc : deux demandes simultanées, une seule part
        raise OpError(409, f"A self-test of probe '{uid}' is already running")
    st_cc_commands.enqueue(state.setdefault("dict_of_commands_for_network_clients", {}), uid, command)
    store.log_event(state["config_file_path"], actor, "HOST_SELFTEST",
                    f"Host self-test of {uid} requested ({command['RATE_BPS']} bit/s, {command['LENGTH']} bytes, {duration} s per pass)")
    return hst.status(uid)


def stop_host_selftest(state, uid, actor):
    """Arrête l'auto-test en cours de uid : annulé s'il n'est pas encore parti, sinon arrêté par la sonde."""
    from lib import st_host_selftest as hst
    obj, caps = _selftest_probe(state, uid)
    outcome = hst.stop(uid, can_stop=hst.CAPABILITY_V2 in caps)  # vérifié et décidé d'un bloc
    if outcome is None:
        raise OpError(409, f"No self-test of probe '{uid}' is running")
    if outcome == "refused":
        raise OpError(409, f"Probe '{uid}' is too old to stop a self-test: it ends by itself")
    # "stopping" : l'action HOST_SELFTEST_STOP part au prochain échange avec la sonde (st_mesh, next_stop)
    store.log_event(state["config_file_path"], actor, "HOST_SELFTEST", f"Host self-test of {uid} stopped")
    return hst.status(uid)


def host_selftest_status(state, uid):
    """Dernier résultat, test en cours, débit proposé, limites de la sonde et historique."""
    from lib import st_host_selftest as hst
    obj, caps = _selftest_probe(state, uid)
    proposed = hst.plan(state.get("_dict_by_node_generated_config") or {}, uid)
    v2 = hst.CAPABILITY_V2 in caps
    return hst.status(uid) | {
        "plan": {"RATE_MBPS": round(proposed["RATE_BPS"] / 1e6, 2), "LENGTH": proposed["LENGTH"],
                 "DURATION_S": hst.DURATION_S},
        "connected": obj is not None, "capable": hst.CAPABILITY in caps, "can_stop": v2,
        "max_duration_s": hst.MAX_DURATION_S if v2 else hst.OLD_MAX_DURATION_S,
        "history": hst.history(uid)}


def host_selftests_overview(state):
    """Une ligne par sonde (déclarée ou connectée) : auto-test en cours, dernier résultat, nombre de tests gardés."""
    from lib import st_host_selftest as hst
    clients = state.get("dict_of_clients") or {}
    uids = {c.get("UID") for c in state["config"].get("SERVER_CLIENT", []) if c.get("UID")} | set(clients)
    rows = hst.overview(uids)
    for r in rows:
        obj = clients.get(r["uid"])
        caps = set(getattr(obj, "capabilities", None) or ())
        r.update(connected=obj is not None and getattr(obj, "status", "") == "CONNECTED",
                 capable=hst.CAPABILITY in caps, can_stop=hst.CAPABILITY_V2 in caps,
                 known=r["uid"] in uids)
    return rows


def tcp_tests_status(state):
    from lib import st_tcp_tests as tt
    if not tt.seeded():  # serveur redémarré : derniers résultats connus, lus une fois dans la base
        dbs = [d for d in state["config"].get("DATABASE", [])
               if str(d.get("DB_ENGINE", "")).lower() == "victoriametrics"]
        if dbs:
            try:
                from lib.st_vm_admin import VmAdmin
                tt.seed(tt.results_from_vm(VmAdmin(dbs[0])))
            except Exception as exc:  # noqa: BLE001 - la base peut être injoignable : page sans historique
                log.info(f"TCP TEST RESULTS NOT READ FROM THE DATABASE: {type(exc).__name__}:{exc}")
    return {"queue": tt.SCHEDULER.queued(), "results": tt.recent_results(100)}


def tcp_tests_tick(state, now=None):
    """Passage de la surveillance du serveur : tâches échues → un test à la fois, envoyé aux deux sondes."""
    import time as _time
    from lib import st_flow_catalog, st_quality, st_tcp_tests as tt
    cfg = read_disk(state)
    tests = [t for t in cfg.get("TCP_TEST", []) if not _tcp_errors(cfg, t, True)]
    if not tests:
        return []
    from lib import st_disabled_flows, st_topology
    live = state["config"]
    # Paires retenues du groupe (et non les flux UDP attendus) : une paire dont l'UDP est désactivé reste testée en TCP
    flows = [{"MESH_GROUP": g, "CLIENT": a, "SERVER": b} for g, a, b in sorted(st_topology.selected_pairs(live))]
    groups = {g.get("UID"): g for g in live.get("MESH_GROUP", [])}

    def allowed(t, initiator, responder, direction):
        sender, receiver = (initiator, responder) if direction == "upload" else (responder, initiator)
        return "iperf3-tcp" not in st_disabled_flows.cut(groups.get(t.get("MESH_GROUP")), sender, receiver)

    declared = {c["UID"]: c for c in live.get("SERVER_CLIENT", [])}
    probes = {}
    for uid, c in declared.items():
        obj = state["dict_of_clients"].get(uid)
        if obj is None or getattr(obj, "status", "") != "CONNECTED":
            continue
        address = getattr(obj, "ip_address", None) or c.get("IP_ADDRESS")
        probes[uid] = {"address": address, "nat": st_nat.outbound_only(c) or bool(getattr(obj, "nat_detected", False))}
    def oriented(t):
        """Paires du test ; si l'initiateur ne joint pas le répondeur (TCP coupé dans ce sens, l'autre gardé) et qu'aucun
        n'est derrière un NAT, l'autre sonde ouvre la connexion (paire inversée : le planificateur échange upload et
        download, le sens des données de la tâche ne change pas). Une sonde déconnectée est absente de probes."""
        out = []
        for initiator, responder, address in tt.pairs(flows, t.get("MESH_GROUP"), probes):
            g = groups.get(t.get("MESH_GROUP"))
            blocked = "iperf3-tcp" in st_disabled_flows.cut(g, initiator, responder)
            other = "iperf3-tcp" in st_disabled_flows.cut(g, responder, initiator)
            reach = probes.get(initiator, {}).get("address")
            if (blocked and not other and not probes.get(initiator, {}).get("nat")
                    and not probes.get(responder, {}).get("nat") and reach and reach != "0.0.0.0"):
                out.append((responder, initiator, reach, True))
            else:
                out.append((initiator, responder, address, False))
        return out

    jobs = tt.SCHEDULER.tick(now if now is not None else _time.time(), tests, oriented, allowed=allowed)
    port = int(str(live.get("GLOBAL", {}).get("TCP_TEST_PORT") or tt.DEFAULT_PORT))
    for job in jobs:
        t = job["test"]
        if (t.get("MODE") or "fixed") == "auto":
            rtt = st_quality.latest_rtt({"CLIENT": job["initiator"], "SERVER": job["responder"]})
            cap = tt.capacity_bps(t, declared.get(job["initiator"], {}).get("MAX_BANDWIDTH"),
                                  declared.get(job["responder"], {}).get("MAX_BANDWIDTH"))
            job["auto"] = tt.auto_params(cap, rtt, factor=float(t.get("AUTO_FACTOR") or 2.0),
                                         pacing=bool(t.get("AUTO_PACING")))
            if not job["auto"]:
                log.info(f"TCP TEST {t.get('UID')}: AUTO MODE WITHOUT {'CAPACITY' if not cap else 'RTT'} FOR "
                         f"{job['initiator']}-{job['responder']}: TCP LEFT TO THE OPERATING SYSTEM")
        tt.dispatch(job, state["dict_of_commands_for_network_clients"], port=port)
        log.info(f"TCP TEST {t.get('UID')} ({job['direction']}): {job['initiator']} -> {job['responder']} "
                 f"AT {job['start_at']:.0f}")
    return jobs


# ------------------------------------------------------------------------------- déploiement vers Grafana

GRAFANA_TEXT = ("URL", "FOLDER", "DATASOURCE_URL")


def get_grafana(state):
    from lib import st_grafana_deploy as gd
    g = read_disk(state).get("GRAFANA", {})
    row = {k: g.get(k, "") for k in GRAFANA_TEXT}
    row["VERIFY_TLS"] = g.get("VERIFY_TLS", True) is not False
    row["TOKEN_SET"] = bool(g.get("TOKEN"))
    row["DEFAULT_DATASOURCE_URL"] = gd.default_datasource_url(state["config"])
    row["DEFAULT_FOLDER"] = gd.DEFAULT_FOLDER
    return row


def _grafana_errors(values):
    import re as _re
    errors = {}
    url = str(values.get("URL", "") or "").strip()
    if url and not _re.match(r"^https?://[^\s/]+", url):
        errors["URL"] = "The address of Grafana, e.g. https://grafana.example.com"
    ds = str(values.get("DATASOURCE_URL", "") or "").strip()
    if ds and not _re.match(r"^https?://[^\s/]+", ds):
        errors["DATASOURCE_URL"] = "The address of VictoriaMetrics as Grafana reaches it, e.g. http://10.0.0.5:8428"
    folder = str(values.get("FOLDER", "") or "").strip()
    if len(folder) > 60:
        errors["FOLDER"] = "60 characters at most"
    return errors


def update_grafana(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    _raise(_grafana_errors(values))
    g = cfg.setdefault("GRAFANA", {})
    for key in GRAFANA_TEXT:
        value = str(values.get(key, "") or "").strip()
        if value:
            g[key] = value
        else:
            g.pop(key, None)
    token = str(values.get("TOKEN", "") or "").strip()
    if token:  # vide : jeton inchangé (il n'est jamais renvoyé à l'interface)
        g["TOKEN"] = token
    if "VERIFY_TLS" in values:
        if values.get("VERIFY_TLS") is False or str(values.get("VERIFY_TLS")).lower() == "false":
            g["VERIFY_TLS"] = False
        else:
            g.pop("VERIFY_TLS", None)
    return _commit(state, cfg, actor, "UPDATE_GRAFANA", "Grafana settings updated", dry_run)


def _grafana_settings(state, values=None):
    from lib import st_grafana_deploy as gd
    g = dict(read_disk(state).get("GRAFANA", {}))
    for key, value in (values or {}).items():  # valeurs du formulaire pas encore enregistrées (bouton Tester)
        if key in GRAFANA_TEXT + ("TOKEN",) and str(value or "").strip():
            g[key] = str(value).strip()
        if key == "VERIFY_TLS":
            g[key] = value is not False and str(value).lower() != "false"
    g.setdefault("DATASOURCE_URL", gd.default_datasource_url(state["config"]))
    g.setdefault("FOLDER", gd.DEFAULT_FOLDER)
    return g


def grafana_test(state, values=None):
    from lib import st_grafana_deploy as gd
    try:
        return gd.test(_grafana_settings(state, values))
    except gd.GrafanaError as exc:
        raise OpError(502, str(exc))


def grafana_deploy(state, actor, dry_run=False):
    from lib import st_grafana_deploy as gd
    settings = _grafana_settings(state)
    try:
        result = gd.deploy(settings, dry_run=dry_run)
    except gd.GrafanaError as exc:
        raise OpError(502, str(exc))
    if not dry_run:
        done = sum(d["status"] == "deployed" for d in result["dashboards"])
        store.log_event(state["config_file_path"], actor, "DEPLOY_GRAFANA",
                        f"{done} dashboard(s) and the VictoriaMetrics data source deployed to {settings.get('URL')}")
    return result


# --------------------------------------------------------------------------------- fenêtres de maintenance

MAINTENANCE_TEXT = ("TARGET_TYPE", "TARGET", "MODE", "START", "END", "FROM", "TO", "DESCRIPTION")


def list_maintenance(state):
    return copy.deepcopy(read_disk(state).get("MAINTENANCE", []))


def _maintenance_errors(cfg, values, with_uid):
    from lib import st_maintenance
    nodes = {c["UID"] for c in cfg.get("SERVER_CLIENT", [])}
    groups = {g["UID"] for g in cfg.get("MESH_GROUP", [])}
    return st_maintenance.field_errors(values, nodes=nodes, groups=groups, with_uid=with_uid)


def _maintenance_apply(w, values):
    for key in MAINTENANCE_TEXT:
        value = str(values.get(key, "") or "").strip()
        if value:
            w[key] = value
        else:
            w.pop(key, None)
    raw_days = values.get("DAYS")
    days = [str(d).lower()[:3] for d in raw_days] if isinstance(raw_days, (list, tuple)) else []
    if (w.get("MODE") or "once") == "weekly" and days:
        w["DAYS"] = days
    else:
        w.pop("DAYS", None)
    if (w.get("MODE") or "once") == "weekly":
        w.pop("START", None), w.pop("END", None)
    else:
        w.pop("FROM", None), w.pop("TO", None)
    w["ENABLED"] = values.get("ENABLED", True) is not False and str(values.get("ENABLED", True)).lower() != "false"


def create_maintenance(state, values, actor, dry_run=False):
    cfg = read_disk(state)
    uid = str(values.get("UID", "")).strip()
    _raise(_maintenance_errors(cfg, values, True))
    if _find_by(cfg.get("MAINTENANCE", []), "UID", uid) is not None:
        raise OpError(409, f"Maintenance window '{uid}' already exists", {"UID": "This name is already used"})
    w = {"UID": uid}
    _maintenance_apply(w, values)
    cfg.setdefault("MAINTENANCE", []).append(w)
    return dict(_commit(state, cfg, actor, "CREATE_MAINTENANCE", f"Maintenance window '{uid}' created", dry_run),
                uid=uid)


def update_maintenance(state, uid, values, actor, dry_run=False):
    cfg = read_disk(state)
    w = _find_by(cfg.get("MAINTENANCE", []), "UID", uid)
    if w is None:
        raise OpError(404, f"Maintenance window '{uid}' not found")
    _raise(_maintenance_errors(cfg, values, False))
    _maintenance_apply(w, values)
    return dict(_commit(state, cfg, actor, "UPDATE_MAINTENANCE", f"Maintenance window '{uid}' updated", dry_run),
                uid=uid)


def delete_maintenance(state, uid, actor, dry_run=False):
    cfg = read_disk(state)
    w = _find_by(cfg.get("MAINTENANCE", []), "UID", uid)
    if w is None:
        raise OpError(404, f"Maintenance window '{uid}' not found")
    cfg["MAINTENANCE"].remove(w)
    return dict(_commit(state, cfg, actor, "DELETE_MAINTENANCE", f"Maintenance window '{uid}' deleted", dry_run),
                uid=uid)
