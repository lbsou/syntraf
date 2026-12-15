"""API REST v1 de la webui (/api/v1/...), plus /healthz et /metrics pour la supervision.

Erreurs : {"error": {"message": "...", "fields": {"CHAMP": "message"}}} avec le code HTTP correspondant.
Toute requête qui modifie la configuration accepte ?dry_run=1 : rien n'est écrit, la réponse donne le diff du
fichier et les clients qui se reconnecteraient.
"""
import collections
import datetime as dt
import json
import os
import re
import time

from flask import Blueprint, Response, current_app, g, jsonify, request, send_file

from lib import st_config_store as store
from lib import st_mesh_group_ops as ops
from lib import st_log_search
from lib.webui import st_status
from lib.st_vm_admin import VmAdmin, VmError

try:
    from gevent import sleep as _sleep  # la webui tourne dans un WSGIServer gevent : ne pas bloquer son hub
except ImportError:  # pragma: no cover
    _sleep = time.sleep

st_api_v1 = Blueprint("st_api_v1", __name__, url_prefix="/api/v1")
st_ops_bp = Blueprint("st_ops_bp", __name__)

EVENTS_PERIOD_SECONDS = 3
EVENTS_STREAM_SECONDS = 300  # le navigateur rouvre le flux tout seul (EventSource)


def _state():
    return current_app.config


def _actor():
    from lib.webui.st_auth import actor
    return actor()


def _dry_run():
    return request.args.get("dry_run", "").lower() in ("1", "true", "yes")


def _body():
    # JSON seulement : un formulaire (envoyable depuis n'importe quel site) n'est plus lu
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _error(status, message, fields=None):
    return jsonify({"error": {"message": message, "fields": fields or {}}}), status


@st_api_v1.before_request
def _large_change_confirmation():
    # ?confirm=1 : l'utilisateur a confirmé un changement qui franchit le seuil d'alerte de capacité
    g._st_confirm_token = ops.CONFIRMED.set(request.args.get("confirm") == "1")


@st_api_v1.teardown_request
def _large_change_confirmation_reset(_exc):
    token = g.pop("_st_confirm_token", None)
    if token is not None:
        ops.CONFIRMED.reset(token)


@st_api_v1.errorhandler(ops.OpError)
def _op_error(exc):
    return _error(exc.status, exc.message, exc.fields)


@st_api_v1.errorhandler(404)
def _not_found(_exc):
    return _error(404, "Not found")


@st_api_v1.errorhandler(405)
def _not_allowed(_exc):
    return _error(405, "Method not allowed")


# ------------------------------------------------------------------------------------------------------ mesh groups

@st_api_v1.get("/mesh-groups")
def list_mesh_groups():
    return jsonify(ops.list_groups(_state()))


@st_api_v1.get("/mesh-groups/<uid>")
def get_mesh_group(uid):
    return jsonify(ops.get_group(_state(), uid))


@st_api_v1.post("/mesh-groups")
def create_mesh_group():
    result = ops.create(_state(), _body(), _actor(), _dry_run())
    return jsonify(result), (200 if result["dry_run"] else 201)


@st_api_v1.put("/mesh-groups/<uid>")
def update_mesh_group(uid):
    return jsonify(ops.update(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.patch("/mesh-groups/<uid>")
def patch_mesh_group(uid):
    body = _body()
    disabled = body.get("DISABLED")
    if isinstance(disabled, str):
        disabled = {"true": True, "false": False}.get(disabled.lower())
    if not isinstance(disabled, bool):
        return _error(400, "Only DISABLED (true or false) can be patched", {"DISABLED": "Must be true or false"})
    return jsonify(ops.set_disabled(_state(), uid, disabled, _actor(), _dry_run()))


@st_api_v1.delete("/mesh-groups/<uid>")
def delete_mesh_group(uid):
    return jsonify(ops.delete(_state(), uid, _actor(), _dry_run()))


@st_api_v1.post("/mesh-groups/<uid>/duplicate")
def duplicate_mesh_group(uid):
    result = ops.duplicate(_state(), uid, _actor(), _dry_run())
    return jsonify(result), (200 if result["dry_run"] else 201)


@st_api_v1.post("/config/disabled_flows")
def set_disabled_flows():
    return jsonify(ops.set_disabled_flows(_state(), _body(), _actor(), _dry_run()))


# ------------------------------------------------------------------------------- clients et bases (configuration)

def _created(result):
    return jsonify(result), (200 if result["dry_run"] else 201)


@st_api_v1.get("/config/clients")
def list_client_configs():
    return jsonify(ops.list_clients(_state()))


@st_api_v1.get("/config/clients/<uid>")
def get_client_config(uid):
    row = next((c for c in ops.list_clients(_state()) if c["UID"] == uid), None)
    return jsonify(row) if row else _error(404, f"Client '{uid}' not found")


@st_api_v1.post("/config/clients")
def create_client_config():
    return _created(ops.create_client(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.put("/config/clients/<uid>")
def update_client_config(uid):
    return jsonify(ops.update_client(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/clients/<uid>")
def delete_client_config(uid):
    return jsonify(ops.delete_client(_state(), uid, _actor(), _dry_run()))


@st_api_v1.get("/updates")
def updates():
    return jsonify(ops.updates_overview(_state()))


@st_api_v1.post("/updates")
def request_updates():
    body = _body()
    def names(key):  # liste JSON, ou texte séparé par des virgules
        value = body.get(key) or []
        if not isinstance(value, (str, list, tuple)):
            raise ops.OpError(400, f"{key} must be a list or comma-separated text", {key: "Must be a list"})
        return [c for c in value.split(",") if c] if isinstance(value, str) else [str(c) for c in value]
    clients, groups = names("CLIENTS"), names("GROUPS")
    if not clients and not groups:
        return _error(400, "Choose at least one client or deployment group",
                      {"CLIENTS": "Choose at least one client or deployment group"})
    return jsonify(ops.request_updates(_state(), clients, _actor(), force=str(body.get("FORCE", "")).lower() in
                                       ("1", "true", "yes"), groups=groups))


@st_api_v1.get("/clients/pending")
def pending_clients():
    return jsonify(ops.list_pending(_state()))


@st_api_v1.post("/clients/pending/<uid>/approve")
def approve_pending_client(uid):
    return _created(ops.approve_client(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.post("/clients/pending/<uid>/reject")
def reject_pending_client(uid):
    return jsonify(ops.reject_client(_state(), uid, _actor()))


@st_api_v1.delete("/clients/rejected/<uid>")
def forgive_rejected_client(uid):
    return jsonify(ops.forgive_client(_state(), uid, _actor()))


@st_api_v1.post("/config/clients/<uid>/secure")
def secure_client(uid):
    return jsonify(ops.secure_client(_state(), uid, _actor(), _dry_run()))


@st_api_v1.post("/config/clients/<uid>/rotate-token")
def rotate_client_token(uid):
    return jsonify(ops.rotate_client_token(_state(), uid, _actor(), _dry_run()))


@st_api_v1.post("/config/clients/<uid>/rename")
def rename_client(uid):
    return jsonify(ops.rename_client(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.get("/certificates")
def certificates():
    return jsonify(ops.certificates(_state()))


@st_api_v1.post("/certificates/<service>/request")
def certificate_request(service):
    if service not in ("webui", "control"):
        return _error(404, f"Unknown service '{service}'")
    return jsonify(ops.certificate_request(_state(), service, _body(), _actor()))


@st_api_v1.delete("/certificates/<service>/request")
def cancel_certificate_request(service):
    if service not in ("webui", "control"):
        return _error(404, f"Unknown service '{service}'")
    return jsonify(ops.cancel_certificate_request(_state(), service, _actor()))


@st_api_v1.post("/certificates/<service>/install")
def install_certificate(service):
    if service not in ("webui", "control"):
        return _error(404, f"Unknown service '{service}'")
    return jsonify(ops.install_certificate(_state(), service, _body(), _actor(), _dry_run()))


@st_api_v1.get("/server/update")
def server_update_status():
    return jsonify(ops.server_update_status(_state()))


@st_api_v1.post("/server/update/check")
def server_update_check():
    return jsonify(ops.server_update_check(_state()))


@st_api_v1.post("/server/update")
def server_update_apply():
    return jsonify(ops.server_update_apply(_state(), _actor())), 202


@st_api_v1.post("/server/restart")
def restart_server():
    return jsonify(ops.restart_server(_state(), _actor())), 202


@st_api_v1.get("/config/global")
def get_global_config():
    return jsonify(ops.get_global(_state()))


@st_api_v1.put("/config/global")
def update_global_config():
    return jsonify(ops.update_global(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.get("/config/server")
def get_server_config():
    return jsonify(ops.get_server(_state()))


@st_api_v1.put("/config/server")
def update_server_config():
    return jsonify(ops.update_server(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.get("/config/tokens")
def list_tokens():
    return jsonify(ops.list_tokens(_state()))


@st_api_v1.post("/config/tokens")
def create_token():
    return _created(ops.create_token(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/config/tokens/<name>/reveal")
def reveal_token(name):
    """POST : chaque consultation de la valeur d'un jeton est inscrite au journal d'audit."""
    return jsonify({"name": name, "token": ops.reveal_token(_state(), name, _actor())})


@st_api_v1.delete("/config/tokens/<name>")
def delete_token(name):
    return jsonify(ops.delete_token(_state(), name, _actor(), _dry_run()))


@st_api_v1.get("/config/profiles")
def list_profile_configs():
    return jsonify(ops.list_profiles(_state()))


@st_api_v1.get("/config/clients/<uid>/addresses")
def get_client_addresses(uid):
    return jsonify(ops.client_addresses(_state(), uid))


@st_api_v1.put("/config/clients/<uid>/addresses")
def update_client_addresses(uid):
    return jsonify(ops.update_client_addresses(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.post("/config/profiles/suggested")
def add_suggested_profiles():
    return jsonify(ops.add_suggested_profiles(_state(), _actor(), _dry_run()))


@st_api_v1.get("/config/profiles/<uid>")
def get_profile_config(uid):
    row = next((p for p in ops.list_profiles(_state()) if p["UID"] == uid), None)
    return jsonify(row) if row else _error(404, f"Profile '{uid}' not found")


@st_api_v1.post("/config/profiles")
def create_profile_config():
    return _created(ops.create_profile(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.put("/config/profiles/<uid>")
def update_profile_config(uid):
    return jsonify(ops.update_profile(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/profiles/<uid>")
def delete_profile_config(uid):
    return jsonify(ops.delete_profile(_state(), uid, _actor(), _dry_run()))


@st_api_v1.get("/config/tcp_tests")
def list_tcp_tests():
    return jsonify(ops.list_tcp_tests(_state()))


@st_api_v1.post("/config/tcp_tests")
def create_tcp_test():
    return _created(ops.create_tcp_test(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.put("/config/tcp_tests/<uid>")
def update_tcp_test(uid):
    return jsonify(ops.update_tcp_test(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/tcp_tests/<uid>")
def delete_tcp_test(uid):
    return jsonify(ops.delete_tcp_test(_state(), uid, _actor(), _dry_run()))


@st_api_v1.post("/config/tcp_tests/<uid>/run")
def run_tcp_test(uid):
    return jsonify(ops.run_tcp_test_now(_state(), uid, _actor()))


@st_api_v1.get("/tcp_tests/status")
def tcp_tests_status():
    return jsonify(ops.tcp_tests_status(_state()))


@st_api_v1.get("/config/targets")
def list_targets():
    return jsonify(ops.list_targets(_state()))


@st_api_v1.post("/config/targets")
def create_target():
    return _created(ops.create_target(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/config/targets/preview")
def preview_target():
    return jsonify(ops.target_preview(_state(), _body()))


@st_api_v1.put("/config/targets/<uid>")
def update_target(uid):
    return jsonify(ops.update_target(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/targets/<uid>")
def delete_target(uid):
    return jsonify(ops.delete_target(_state(), uid, _actor(), _dry_run()))


@st_api_v1.post("/config/targets/<uid>/run")
def run_target(uid):
    return jsonify(ops.run_target_now(_state(), uid, _actor()))


@st_api_v1.get("/targets/types")
def target_types():
    return jsonify(ops.target_types())


@st_api_v1.get("/targets/status")
def targets_status():
    return jsonify(off_loop(ops.targets_status, _state()))


@st_api_v1.post("/targets/<uid>/trace")
def trace_target(uid):
    return jsonify(ops.trace_target(_state(), uid, _body().get("client"), _actor()))


@st_api_v1.get("/targets/<uid>/history")
def target_history(uid):
    return jsonify(off_loop(ops.target_history, _state(), uid, request.args.get("client"),
                            request.args.get("from"), request.args.get("to")))


@st_api_v1.post("/clients/<uid>/pause")
def pause_client(uid):
    return jsonify(ops.set_client_paused(_state(), uid, True, _actor(), _dry_run()))


@st_api_v1.post("/clients/<uid>/resume")
def resume_client(uid):
    return jsonify(ops.set_client_paused(_state(), uid, False, _actor(), _dry_run()))


@st_api_v1.get("/paths")
def list_paths():
    a = request.args
    return jsonify(ops.list_paths(_state(), a.get("source"), a.get("destination"), a.get("both") in ("1", "true"),
                                  a.get("limit", 100)))


@st_api_v1.get("/paths/compare")
def compare_paths():
    """Deux traces côte à côte : ?a=<id>&b=<id> (la plus ancienne devient a)."""
    return jsonify(ops.compare_paths(_state(), request.args.get("a", ""), request.args.get("b", "")))


@st_api_v1.get("/paths/<rid>")
def get_path(rid):
    return jsonify(ops.get_path(_state(), rid))


@st_api_v1.post("/paths")
def request_path():
    return jsonify(ops.request_path(_state(), _body(), _actor())), 201


@st_api_v1.get("/reachability")
def list_reachability():
    a = request.args
    return jsonify(ops.list_reachability(_state(), a.get("client"), a.get("limit", 50)))


@st_api_v1.get("/reachability/<rid>")
def get_reachability(rid):
    return jsonify(ops.get_reachability(_state(), rid))


@st_api_v1.post("/reachability")
def request_reachability():
    return jsonify(ops.request_reachability(_state(), _body(), _actor())), 201


@st_api_v1.get("/config/databases")
def list_database_configs():
    return jsonify(ops.list_databases(_state()))


@st_api_v1.get("/config/databases/<uid>")
def get_database_config(uid):
    row = next((d for d in ops.list_databases(_state()) if d["DB_UID"] == uid), None)
    return jsonify(row) if row else _error(404, f"Database '{uid}' not found")


@st_api_v1.post("/config/databases")
def create_database_config():
    return _created(ops.create_database(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/config/databases/test")
def test_database_config():
    return jsonify(ops.test_database(_state(), _body()))


@st_api_v1.put("/config/databases/<uid>")
def update_database_config(uid):
    return jsonify(ops.update_database(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/databases/<uid>")
def delete_database_config(uid):
    return jsonify(ops.delete_database(_state(), uid, _actor(), _dry_run()))


# ------------------------------------------------------------------------------- données dans VictoriaMetrics

def _vm_admin(uid):
    db = next((d for d in ops.read_disk(_state()).get("DATABASE", []) if d["DB_UID"] == uid), None)
    if db is None:
        raise ops.OpError(404, f"Database '{uid}' not found")
    if db.get("DB_ENGINE", "").upper() != "VICTORIAMETRICS":
        raise ops.OpError(409, f"Data management is available for VictoriaMetrics only ('{uid}' is {db.get('DB_ENGINE')})")
    return _state().get("vm_admin_factory", VmAdmin)(db)


def _vm_call(fn):
    try:
        return fn()
    except ValueError as exc:
        raise ops.OpError(400, str(exc))
    except VmError as exc:
        raise ops.OpError(502, f"VictoriaMetrics: {exc}")


@st_api_v1.get("/data")
def data_status():
    """Par base : rétention réelle et cible, espace disque, plus ancienne donnée, instantanés, données orphelines."""
    cfg = ops.read_disk(_state())
    clients = {c["UID"] for c in cfg.get("SERVER_CLIENT", [])}
    groups = {g["UID"] for g in cfg.get("MESH_GROUP", [])}
    rows = []
    for db in cfg.get("DATABASE", []):
        if db.get("DB_ENGINE", "").upper() != "VICTORIAMETRICS":
            rows.append({"uid": db["DB_UID"], "engine": db.get("DB_ENGINE"), "supported": False})
            continue
        admin = _state().get("vm_admin_factory", VmAdmin)(db)
        try:
            row = dict(admin.status(), engine=db["DB_ENGINE"], supported=True, snapshots=admin.snapshots(),
                       orphans=admin.orphans(clients, groups))
        except VmError as exc:
            row = {"uid": db["DB_UID"], "engine": db["DB_ENGINE"], "supported": True, "error": str(exc)}
        rows.append(row)
    return jsonify(rows)


@st_api_v1.post("/data/<uid>/snapshots")
def data_create_snapshot(uid):
    name = _vm_call(lambda: _vm_admin(uid).create_snapshot())
    store.log_event(_state()["config_file_path"], _actor(), "CREATE_SNAPSHOT", f"Snapshot '{name}' created on '{uid}'")
    return jsonify({"snapshot": name}), 201


@st_api_v1.delete("/data/<uid>/snapshots/<name>")
def data_delete_snapshot(uid, name):
    _vm_call(lambda: _vm_admin(uid).delete_snapshot(name))
    store.log_event(_state()["config_file_path"], _actor(), "DELETE_SNAPSHOT", f"Snapshot '{name}' deleted on '{uid}'")
    return jsonify({"snapshot": name})


@st_api_v1.post("/data/<uid>/purge")
def data_purge(uid):
    """Supprime les séries d'un client ou d'un mesh group ({"kind": "client"|"mesh_group", "value": nom})."""
    body = _body()
    kind, value = str(body.get("kind", "")), str(body.get("value", ""))
    result = _vm_call(lambda: _vm_admin(uid).purge(kind, value, dry_run=_dry_run()))
    if not result["dry_run"]:
        store.log_event(_state()["config_file_path"], _actor(), "PURGE_DATA",
                        f"{result['series']} series of {kind.replace('_', ' ')} '{value}' deleted from '{uid}'")
    return jsonify(result)


# ------------------------------------------------------------------------------------------- état et supervision

@st_api_v1.get("/status")
def status():
    return jsonify(st_status.snapshot(_state(), refresh_databases=request.args.get("refresh") == "1"))


@st_api_v1.get("/clients")
def clients():
    return jsonify(st_status.clients(_state()))


@st_api_v1.get("/clients/<uid>/diagnosis")
def client_diagnosis(uid):
    """« Pourquoi cette sonde ne reçoit-elle rien ? » : les contrôles dans l'ordre, une cause et une action."""
    from lib import st_diagnosis
    state = _state()
    known = {c.get("UID") for c in state["config"].get("SERVER_CLIENT", [])} | set(state.get("dict_of_clients") or {})
    if uid not in known:
        return _error(404, f"Client '{uid}' not found")
    logdir, _ = log_files()
    return jsonify(st_diagnosis.diagnose(st_diagnosis.gather(state, uid, logdir=logdir or None)))


@st_api_v1.get("/clients/<uid>/host-selftest")
def client_host_selftest(uid):
    """Dernier auto-test du poste de la sonde (iperf3 en boucle locale), celui en cours et l'historique."""
    return jsonify(ops.host_selftest_status(_state(), uid))


@st_api_v1.post("/clients/<uid>/host-selftest")
def request_client_host_selftest(uid):
    return jsonify(ops.request_host_selftest(_state(), uid, _actor(), _body())), 202


@st_api_v1.post("/clients/<uid>/host-selftest/stop")
def stop_client_host_selftest(uid):
    return jsonify(ops.stop_host_selftest(_state(), uid, _actor()))


@st_api_v1.get("/host-selftests")
def host_selftests():
    """Auto-tests du poste de toutes les sondes : en cours, dernier résultat."""
    return jsonify({"probes": ops.host_selftests_overview(_state())})


@st_api_v1.get("/diagnostic-bundle")
def diagnostic_bundle():
    """Paquet de diagnostic (zip, secrets masqués) : client=<uid> pour une sonde, sinon toutes les sondes déclarées."""
    from lib import st_bundle
    state = _state()
    declared = [c.get("UID") for c in state["config"].get("SERVER_CLIENT", [])]
    known = set(declared) | set(state.get("dict_of_clients") or {})
    wanted = request.args.get("client", "").strip()
    if wanted and wanted not in known:
        return _error(404, f"Client '{wanted}' not found")
    logdir, _ = log_files()
    now = dt.datetime.now().astimezone()
    data = st_bundle.build(state, [wanted] if wanted else declared, logdir=logdir or None, now=now,
                           version=st_status.DefaultValues.SYNTRAF_VERSION)
    name = f"syntraf-diagnostic-{wanted + '-' if wanted else ''}{now:%Y%m%d-%H%M%S}.zip"
    store.log_event(state["config_file_path"], _actor(), "DIAGNOSTIC_BUNDLE",
                    f"Diagnostic bundle downloaded ({wanted or 'all probes'})")
    return Response(data, mimetype="application/zip", headers={"Content-Disposition": f"attachment; filename={name}"})


@st_api_v1.delete("/clients/<uid>")
def forget_client(uid):
    return jsonify(ops.forget_client(_state(), uid, _actor()))


@st_api_v1.get("/config/maintenance")
def list_maintenance():
    return jsonify(ops.list_maintenance(_state()))


@st_api_v1.post("/config/maintenance")
def create_maintenance():
    return _created(ops.create_maintenance(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.put("/config/maintenance/<uid>")
def update_maintenance(uid):
    return jsonify(ops.update_maintenance(_state(), uid, _body(), _actor(), _dry_run()))


@st_api_v1.delete("/config/maintenance/<uid>")
def delete_maintenance(uid):
    return jsonify(ops.delete_maintenance(_state(), uid, _actor(), _dry_run()))


@st_api_v1.get("/config/grafana")
def get_grafana():
    return jsonify(ops.get_grafana(_state()))


@st_api_v1.put("/config/grafana")
def update_grafana():
    return jsonify(ops.update_grafana(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/grafana/test")
def grafana_test():
    return jsonify(ops.grafana_test(_state(), _body()))


@st_api_v1.post("/grafana/deploy")
def grafana_deploy():
    return jsonify(ops.grafana_deploy(_state(), _actor(), _dry_run()))


@st_api_v1.get("/alerts")
def alerts():
    from lib import st_baseline
    # dans la boucle : un carnet n'écrit jamais sur disque en tenant son verrou (AlertBook._write_open)
    return jsonify(st_baseline.summary())


def _alert_label(alert):
    source = alert.get("SUBJECT") or alert.get("CLIENT") or alert.get("SERVER", "")
    dest = alert.get("TARGET") or (alert.get("SERVER", "") if alert.get("CLIENT") else "")
    flow = f"{source} -> {dest}" if dest else source
    return f"{alert.get('MESH_GROUP', '')} {flow} {alert.get('METRIC', '')}".strip()


@st_api_v1.post("/alerts/<alert_id>/ack")
def acknowledge_alert(alert_id):
    """Acquittement d'une alerte ouverte ({COMMENT}, facultatif) : elle garde son cours, le menu ne la compte plus."""
    from lib import st_baseline
    me = g.get("actor") or "anonymous"   # le nom du compte ou du jeton (« admin », « token:noc ») ; l'audit garde aussi l'adresse
    try:
        comment = st_baseline.ack_comment(_body().get("COMMENT"))   # avant le pool : un refus n'y laisse pas de trace
    except ValueError as exc:
        raise ops.OpError(400, str(exc), {"COMMENT": str(exc)})
    # hors de la boucle gevent : l'écriture des alertes ouvertes peut attendre le verrou de l'historique
    alert = off_loop(st_baseline.acknowledge, alert_id, me, comment)
    if alert is None:
        raise ops.OpError(404, "This alert is not open any more")
    if alert["ack"]["by"] != me:
        raise ops.OpError(409, f"Already acknowledged by {alert['ack']['by']}")
    comment = alert["ack"]["comment"]
    store.log_event(_state()["config_file_path"], _actor(), "ALERT_ACK",
                    f"Alert acknowledged: {_alert_label(alert)}" + (f" ({comment})" if comment else ""))
    return jsonify(alert)


@st_api_v1.delete("/alerts/<alert_id>/ack")
def unacknowledge_alert(alert_id):
    from lib import st_baseline
    alert, had = off_loop(st_baseline.unacknowledge, alert_id)
    if alert is None:
        raise ops.OpError(404, "This alert is not open any more")
    if had:
        store.log_event(_state()["config_file_path"], _actor(), "ALERT_UNACK",
                        f"Acknowledgement withdrawn: {_alert_label(alert)}")
    return jsonify(alert)


@st_api_v1.get("/alerts/history")
def alerts_history():
    """Alertes refermées, gardées sur disque (lib/st_alert_history.py) : since / until (15m, 6h, 7d ou ISO),
    kind (flow, health, target), metric, q (mots), limit (500 par défaut, 5000 au plus)."""
    from lib import st_alert_history
    since, until = _when(request.args.get("since")), _when(request.args.get("until"))
    kind = request.args.get("kind", "")
    if kind not in ("", "flow", "health", "target"):
        raise ops.OpError(400, f"Invalid kind '{kind}' (flow, health or target)")
    alerts = off_loop(st_alert_history.history().query, since=since.timestamp() if since else None,
                      until=until.timestamp() if until else None, kind=kind, metric=request.args.get("metric", ""),
                      text=request.args.get("q", ""),
                      limit=min(max(request.args.get("limit", 500, type=int), 1), 5000))
    return jsonify({"alerts": alerts, "retention_days": st_alert_history.history().days})


@st_api_v1.get("/topology/live")
def live_topology():
    return jsonify(ops.live_topology(_state(), request.args.get("mesh_group") or None, request.args.get("at") or None))


@st_api_v1.get("/topology/timeline")
def topology_timeline():
    a = request.args
    return jsonify(ops.topology_timeline(_state(), a.get("from"), a.get("to"), a.get("mesh_group") or None))


@st_api_v1.get("/databases")
def databases():
    return jsonify(st_status.databases(_state(), refresh=request.args.get("refresh") == "1"))


@st_api_v1.get("/events")
def events():
    """Server-Sent Events : un instantané de /status toutes les EVENTS_PERIOD_SECONDS secondes."""
    app = current_app._get_current_object()
    max_events = request.args.get("max", type=int)

    def stream():
        yield f"retry: {EVENTS_PERIOD_SECONDS * 1000}\n\n"
        sent, deadline = 0, time.monotonic() + EVENTS_STREAM_SECONDS
        while time.monotonic() < deadline and (max_events is None or sent < max_events):
            with app.app_context():
                payload = json.dumps(st_status.snapshot(app.config))
            yield f"event: status\ndata: {payload}\n\n"
            sent += 1
            if max_events is not None and sent >= max_events:
                break
            _sleep(EVENTS_PERIOD_SECONDS)

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@st_ops_bp.get("/healthz")
def healthz():
    code, body = st_status.health(_state())
    return jsonify(body), code


@st_ops_bp.get("/metrics")
def metrics():
    return Response(st_status.metrics(_state()), mimetype="text/plain; version=0.0.4")


# ------------------------------------------------------------------------------------------ audit et versions

@st_api_v1.get("/audit")
def audit():
    limit = min(max(request.args.get("limit", 100, type=int), 1), 1000)
    return jsonify(store.audit_entries(_state()["config_file_path"], limit))


@st_api_v1.get("/config/versions")
def config_versions():
    return jsonify(store.versions(_state()["config_file_path"]))


@st_api_v1.get("/config/versions/<version>")
def config_version(version):
    try:
        text = store.read_version(_state()["config_file_path"], version)
    except KeyError:
        return _error(404, f"Version '{version}' not found")
    return Response(store.redact(text), mimetype="text/plain")


@st_api_v1.get("/config/versions/<version>/diff")
def config_version_diff(version):
    """Ce que la restauration de cette version changerait dans le fichier actuel."""
    path = _state()["config_file_path"]
    try:
        text = store.read_version(path, version)
    except KeyError:
        return _error(404, f"Version '{version}' not found")
    with open(path, encoding="utf-8") as f:
        current = f.read()
    return Response(store.redacted_diff(current, text, "current", version), mimetype="text/plain")


@st_api_v1.post("/config/versions/<version>/restore")
def config_restore(version):
    return jsonify(ops.restore(_state(), version, _actor(), _dry_run()))


# ------------------------------------------------------------------------------------------------------- journaux

def off_loop(fn, *args, **kwargs):
    """Travail long (lecture de fichiers) dans le pool de fils de gevent : la boucle du serveur web continue de
    répondre aux autres pages pendant ce temps. Hors d'une requête servie par gevent (tests), appel direct."""
    try:
        import gevent
        if isinstance(gevent.getcurrent(), gevent.Greenlet):
            # l'exception revient à l'appelant (400, 404...) sans que le pool imprime sa trace sur stderr
            def run():
                try:
                    return True, fn(*args, **kwargs)
                except Exception as exc:  # noqa: BLE001 - relancée ci-dessous, dans la requête
                    return False, exc
            ok, value = gevent.get_hub().threadpool.apply(run)
            if not ok:
                raise value
            return value
    except ImportError:
        pass
    return fn(*args, **kwargs)


def log_files():
    logdir = _state()["config"].get("GLOBAL", {}).get("LOGDIR", "")
    if not logdir or not os.path.isdir(logdir):
        return logdir, []
    return logdir, sorted(f for f in os.listdir(logdir) if os.path.isfile(os.path.join(logdir, f)))


@st_api_v1.get("/config/syslog")
def get_syslog_config():
    return jsonify(ops.get_syslog(_state()))


@st_api_v1.put("/config/syslog")
def update_syslog_config():
    return jsonify(ops.update_syslog(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/logging/syslog/test")
def syslog_test():
    return jsonify(ops.syslog_test(_state(), _actor()))


@st_api_v1.get("/config/notifications")
def get_notifications_config():
    return jsonify(ops.get_notifications(_state()))


@st_api_v1.put("/config/notifications")
def update_notifications_config():
    return jsonify(ops.update_notifications(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.post("/notifications/test")
def notifications_test():
    return jsonify(ops.notifications_test(_state(), _body(), _actor()))


@st_api_v1.get("/config/logging")
def get_logging_config():
    return jsonify(ops.get_logging(_state()))


@st_api_v1.put("/config/logging")
def update_logging_config():
    return jsonify(ops.update_logging(_state(), _body(), _actor(), _dry_run()))


@st_api_v1.get("/logs/nodes")
def log_nodes():
    logdir, _ = log_files()
    return jsonify({"nodes": st_log_search.nodes(logdir) if logdir else [], "types": list(st_log_search.TYPES),
                    "levels": list(st_log_search.LEVELS)})


_RELATIVE = re.compile(r"^(\d+)([mhd])$")


def _when(value):
    """« 15m », « 6h », « 2d » (avant maintenant) ou une date ISO ; None si vide."""
    value = (value or "").strip()
    if not value:
        return None
    m = _RELATIVE.match(value)
    if m:
        seconds = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
        try:
            return dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=seconds)
        except OverflowError:  # « 99999999999d » : avant l'an 1
            raise ops.OpError(400, f"Invalid time '{value}' (too far in the past)")
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return t if t.tzinfo else t.astimezone()
    except ValueError:
        raise ops.OpError(400, f"Invalid time '{value}' (use 15m, 6h, 2d or an ISO date)")


@st_api_v1.get("/logs/search")
def log_search():
    """Journaux du serveur et des clients, filtrés : nodes, types (séparés par des virgules), level (minimum),
    q (mots, "expression", -exclu), since / until (15m, 6h, 2d ou ISO), limit ; format=text pour l'export ;
    with_stats=1 : {entries, lines (lues), truncated (budget de lecture atteint)}. Lu hors de la boucle du serveur
    web (B201 : une recherche longue figeait toute l'interface)."""
    logdir, _ = log_files()
    if not logdir:
        return jsonify({"entries": [], "lines": 0, "truncated": False} if request.args.get("with_stats") else [])
    split = lambda name: [x for x in request.args.get(name, "").split(",") if x]  # noqa: E731
    stats = {}
    entries = off_loop(st_log_search.search, logdir, nodes=split("nodes") or None, types=split("types") or None,
                       level=request.args.get("level", ""), query=request.args.get("q", ""),
                       since=_when(request.args.get("since")), until=_when(request.args.get("until")),
                       limit=min(max(request.args.get("limit", 1000, type=int), 1), 20000), stats=stats)
    if request.args.get("format") == "text":
        text = "".join(f"{e['time']} [{e['node']}] {e['level']} {e['module']} ({e['where']}) - {e['message']}\n{e['detail']}"
                       for e in reversed(entries))
        return Response(text, mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=syntraf-logs.txt"})
    if request.args.get("with_stats"):
        return jsonify({"entries": entries, "lines": stats.get("lines", 0), "truncated": stats.get("truncated", False)})
    return jsonify(entries)


@st_api_v1.get("/logs")
def logs():
    logdir, names = log_files()
    return jsonify([{"name": n, "size": os.path.getsize(os.path.join(logdir, n)),
                     "modified": time.strftime("%Y-%m-%d %H:%M:%S",
                                               time.localtime(os.path.getmtime(os.path.join(logdir, n))))}
                    for n in names])


@st_api_v1.get("/logs/<name>")
def log_file(name):
    logdir, names = log_files()
    if name not in names:
        return _error(404, f"Unknown log file '{name}'")
    path = os.path.join(logdir, name)
    if request.args.get("download") == "1":
        return send_file(path, mimetype="text/plain", as_attachment=True, download_name=name)
    lines = min(max(request.args.get("lines", 500, type=int), 1), 20000)
    level, query = request.args.get("level", ""), request.args.get("q", "")
    with open(path, encoding="utf-8", errors="replace") as f:
        if level or query:
            kept = collections.deque(st_status.filter_log_lines(f, level, query), maxlen=lines)
        else:
            kept = collections.deque(f, maxlen=lines)
    return Response("".join(kept), mimetype="text/plain")


# -------------------------------------------------------------------------------------------------------- OpenAPI

def _op(summary, body=False, dry_run=False, params=()):
    o = {"summary": summary, "responses": {"200": {"description": "OK"}, "4XX": {"$ref": "#/components/responses/Error"}}}
    p = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}} for n in params]
    if dry_run:
        p.append({"name": "dry_run", "in": "query", "schema": {"type": "boolean"},
                  "description": "Preview only: nothing is written, the diff and affected clients are returned"})
    if p:
        o["parameters"] = p
    if body:
        o["requestBody"] = {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/MeshGroupInput"}}}}
    return o


OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "SYNTRAF server API", "version": "1"},
    "paths": {
        "/api/v1/mesh-groups": {"get": _op("List mesh groups"), "post": _op("Create a mesh group", True, True)},
        "/api/v1/mesh-groups/{uid}": {
            "get": _op("Get a mesh group", params=("uid",)),
            "put": _op("Update a mesh group", True, True, ("uid",)),
            "patch": _op("Enable or disable a mesh group ({\"DISABLED\": true|false})", False, True, ("uid",)),
            "delete": _op("Delete an unused mesh group", False, True, ("uid",))},
        "/api/v1/mesh-groups/{uid}/duplicate": {"post": _op("Duplicate a mesh group", False, True, ("uid",))},
        "/api/v1/config/clients": {"get": _op("Declared clients (SERVER_CLIENT)"),
                                   "post": _op("Declare a client", False, True)},
        "/api/v1/config/clients/{uid}": {"get": _op("Get a client declaration", params=("uid",)),
                                         "put": _op("Update a client declaration", False, True, ("uid",)),
                                         "delete": _op("Remove a client", False, True, ("uid",))},
        "/api/v1/clients/{uid}": {"delete": _op("Forget a client no longer declared (supervision, admission requests)", params=("uid",))},
        "/api/v1/config/maintenance": {"get": _op("Maintenance windows (alerts suspended for a probe or a mesh group)"),
                                       "post": _op("Create a maintenance window (UID, TARGET_TYPE node|mesh_group, "
                                                   "TARGET, MODE once (START, END) | weekly (DAYS, FROM, TO), "
                                                   "ENABLED, DESCRIPTION)", False, True)},
        "/api/v1/config/maintenance/{uid}": {"put": _op("Update a maintenance window", False, True, ("uid",)),
                                             "delete": _op("Delete a maintenance window", False, True, ("uid",))},
        "/api/v1/config/grafana": {"get": _op("Grafana to deploy to (the token is never returned)"),
                                   "put": _op("Set the Grafana to deploy to (URL, TOKEN, FOLDER, DATASOURCE_URL, "
                                              "VERIFY_TLS); an empty TOKEN keeps the current one", False, True)},
        "/api/v1/grafana/test": {"post": _op("Test the connection and the token (saved settings, or the ones given)")},
        "/api/v1/grafana/deploy": {"post": _op("Deploy the VictoriaMetrics data source and the dashboards",
                                               False, True)},
        "/api/v1/alerts": {"get": _op("Out-of-baseline alerts: open ones, recently closed ones, flows watched or "
                                      "still learning their baseline")},
        "/api/v1/alerts/{id}/ack": {"post": _op("Acknowledge an open alert ({COMMENT}, optional, 200 characters at "
                                                "most): it still closes on its own; the menu no longer counts it",
                                                True, params=("id",)),
                                    "delete": _op("Withdraw the acknowledgement of an open alert", params=("id",))},
        "/api/v1/topology/live": {"get": _op("Live map of one mesh group (?mesh_group=, default: the first one): probes "
                                             "and expected links with the quality of each direction over the last "
                                             "minute ; ?at= (Unix time): the network as it was then")},
        "/api/v1/topology/timeline": {"get": _op("Worst state of the links and open alerts per step, to find an incident "
                                                 "to replay (?from=, ?to= Unix time, ?mesh_group=)")},
        "/api/v1/updates": {"get": _op("This server's release and where each client stands"),
                            "post": _op("Send this server's release to clients ({CLIENTS: [...], GROUPS: [deployment groups], FORCE})")},
        "/api/v1/clients/pending": {"get": _op("Clients waiting for approval, and rejected clients")},
        "/api/v1/clients/pending/{uid}/approve": {"post": _op("Approve a pending client ({MESH_GROUP_UID_LIST, "
                                                              "IP_MODE: static|dynamic}): its key is pinned, a token "
                                                              "of its own is issued", False, True, ("uid",))},
        "/api/v1/clients/pending/{uid}/reject": {"post": _op("Reject a pending client", params=("uid",))},
        "/api/v1/clients/rejected/{uid}": {"delete": _op("Allow a rejected client to ask again", params=("uid",))},
        "/api/v1/config/clients/{uid}/secure": {"post": _op("Pin the key of a connected client and issue its own "
                                                            "token", False, True, ("uid",))},
        "/api/v1/config/clients/{uid}/rename": {"post": _op("Rename a client ({NEW_UID}); its history follows", False, True)},
        "/api/v1/config/clients/{uid}/rotate-token": {"post": _op("Issue a new token to a client (sent to it if "
                                                                  "connected)", False, True, ("uid",))},
        "/api/v1/config/global": {"get": _op("Global settings (logging excluded: see /api/v1/config/logging)"),
                                  "put": _op("Update global settings", False, True)},
        "/api/v1/certificates": {"get": _op("Certificates in service (web interface, control channel) and pending requests")},
        "/api/v1/certificates/{service}/request": {"post": _op("Create a certificate signing request (CSR): {COMMON_NAME, NAMES, ORGANIZATION, COUNTRY, KEY}"),
                                                   "delete": _op("Cancel the pending request")},
        "/api/v1/certificates/{service}/install": {"post": _op("Install the signed certificate ({PEM}, chain included)", False, True)},
        "/api/v1/server/restart": {"post": _op("Restart SYNTRAF through its supervisor (answer 202, back in seconds)")},
        "/api/v1/server/update": {"get": _op("This server against the latest signed release on GitHub"),
                                  "post": _op("Update this server from GitHub (signed release only; the supervisor "
                                              "switches within seconds and goes back if it does not start)")},
        "/api/v1/server/update/check": {"post": _op("Check GitHub for a newer signed release now")},
        "/api/v1/config/server": {"get": _op("Server settings (tokens excluded) and the values in service"),
                                  "put": _op("Update server settings; the response lists those that need a restart",
                                             False, True)},
        "/api/v1/config/tokens": {"get": _op("Shared token names (values are never listed)"),
                                  "post": _op("Create a random token ({NAME}); its value is returned once", False, True)},
        "/api/v1/config/tokens/{name}": {"delete": _op("Revoke a token", False, True, ("name",))},
        "/api/v1/config/tokens/{name}/reveal": {"post": _op("Value of a token (audited)", params=("name",))},
        "/api/v1/clients/{uid}/diagnosis": {"get": _op("Why a probe receives nothing: checks in order, a cause and an action", params=("uid",))},
        "/api/v1/diagnostic-bundle": {"get": _op("Diagnostic bundle (zip, secrets masked); ?client=<uid> for one probe")},
        "/api/v1/clients/{uid}/host-selftest": {
            "get": _op("Last host self-test of a probe (UDP over its loopback, default then larger buffer) and the "
                       "one running", params=("uid",)),
            "post": _op("Run the host self-test of a connected probe: does the host keep up without the network? "
                        "Optional {RATE_MBPS, DURATION_S} (seconds per pass, up to 3600)", True, params=("uid",))},
        "/api/v1/clients/{uid}/host-selftest/stop": {
            "post": _op("Stop the running host self-test of a probe", params=("uid",))},
        "/api/v1/host-selftests": {"get": _op("Host self-tests of every probe: running, last result")},
        "/api/v1/config/clients/{uid}/addresses": {
            "get": _op("Addresses of a probe (learned from its interfaces, seen by the server, added by hand) and the "
                       "address each peer uses to reach it, with the reason (forced, same_network, declared)"),
            "put": _op("Addresses added by hand ({EXTRA_ADDRESSES: [...]}, /prefix allowed) and address forced per peer "
                       "({FORCED: {peer: address, or \"\" for automatic}}); applied live (?dry_run=1: preview)")},
        "/api/v1/config/profiles/suggested": {"post": _op("Add the suggested profiles that are missing (voice, video, "
                                                          "data, slow links); existing profiles are never changed")},
        "/api/v1/config/profiles": {"get": _op("iperf3 profiles and the mesh groups using them"),
                                    "post": _op("Create a profile", False, True)},
        "/api/v1/config/profiles/{uid}": {"get": _op("Get a profile", params=("uid",)),
                                          "put": _op("Update a profile (applied live to its mesh groups)",
                                                     False, True, ("uid",)),
                                          "delete": _op("Delete an unused profile", False, True, ("uid",))},
        "/api/v1/config/disabled_flows": {"post": _op(
            "Disable or re-enable measurements between two probes, direction by direction ({A, B, MESH_GROUPS, "
            "ACTION: disable|enable, DIRECTIONS: {\"A>B\": [echo, iperf3-udp, iperf3-tcp]}, REASON, COMMENT})",
            True, True)},
        "/api/v1/config/tcp_tests": {"get": _op("Scheduled short TCP tests"),
                                     "post": _op("Schedule a TCP test (UID, MESH_GROUP, EVERY, DURATION, DIRECTION, "
                                                 "PARALLEL, WINDOW, MSS, CONGESTION, BANDWIDTH, DSCP, OMIT, MODE "
                                                 "fixed|auto, AUTO_FACTOR, AUTO_PACING, ENABLED)", False, True)},
        "/api/v1/config/tcp_tests/{uid}": {"put": _op("Update a TCP test", False, True, ("uid",)),
                                           "delete": _op("Delete a TCP test", False, True, ("uid",))},
        "/api/v1/config/tcp_tests/{uid}/run": {"post": _op("Run a TCP test now (queued)", params=("uid",))},
        "/api/v1/tcp_tests/status": {"get": _op("Queued TCP tests and the latest results")},
        "/api/v1/config/targets": {"get": _op("External targets tested by the probes: ping, TCP connect, DNS, HTTP "
                                              "and HTTPS, STUN, MNAT, iperf3 server"),
                                   "post": _op("Create an external target (UID, TYPE, EVERY, SYNCHRONIZED, ENABLED, "
                                               "DESCRIPTION, MESH_GROUP_UID_LIST, CLIENT_UID_LIST, PARAMS, THRESHOLDS)",
                                               False, True)},
        "/api/v1/config/targets/{uid}": {"put": _op("Update an external target", False, True, ("uid",)),
                                         "delete": _op("Delete an external target", False, True, ("uid",))},
        "/api/v1/config/targets/{uid}/run": {"post": _op("Run an external target now on its connected probes",
                                                         params=("uid",))},
        "/api/v1/config/targets/preview": {"post": _op("Preview a target: probes that run it, probes left out and why, "
                                                       "load warning, iperf3 traffic; nothing is written")},
        "/api/v1/targets/types": {"get": _op("Target types (parameters, platforms, metrics, default thresholds) and "
                                             "templates")},
        "/api/v1/targets/status": {"get": _op("Targets × probes: latest result of each, or why it does not run")},
        "/api/v1/targets/{uid}/trace": {"post": _op("Trace the path from one of its probes (body: client) to the "
                                                    "host of a target", params=("uid",))},
        "/api/v1/targets/{uid}/history": {"get": _op("Main metric and failures of a target per probe (?client=, "
                                                     "?from=, ?to= in Unix seconds; 60 s step, 31 days at most)",
                                                     params=("uid",))},
        "/api/v1/paths": {"get": _op("Path traces (traceroute, like MTR), newest first; ?source=, ?destination=, "
                                     "?both=1 for both directions, ?limit="),
                          "post": _op("Trace the path from probe SOURCE to probe DESTINATION now (the source probe "
                                      "runs it)")},
        "/api/v1/paths/{id}": {"get": _op("One path trace with its hops")},
        "/api/v1/reachability": {"get": _op("Inbound reachability tests of the probes (NAT, firewall), newest first; "
                                            "?client=, ?limit="),
                                 "post": _op("Test now whether the peers of probe CLIENT can reach its ports (iperf3 "
                                             "TCP and UDP, latency reflector, TCP tests)")},
        "/api/v1/reachability/{id}": {"get": _op("One reachability test: ports, testers, state of each service, verdict")},
        "/api/v1/clients/{uid}/pause": {"post": _op("Pause a probe: it measures nothing and nobody measures it, it "
                                                    "stays connected (status CONNECTED - PAUSED); kept across restarts")},
        "/api/v1/clients/{uid}/resume": {"post": _op("Resume a paused probe: its flows come back")},
        "/api/v1/config/databases": {"get": _op("Declared databases (tokens are never returned)"),
                                     "post": _op("Declare a database", False, True)},
        "/api/v1/config/databases/test": {"post": _op("Test database parameters without saving them")},
        "/api/v1/config/databases/{uid}": {"get": _op("Get a database declaration", params=("uid",)),
                                           "put": _op("Update a database (empty DB_TOKEN keeps the current one)",
                                                      False, True, ("uid",)),
                                           "delete": _op("Remove a database", False, True, ("uid",))},
        "/api/v1/data": {"get": _op("Per database: actual and target retention, disk usage, oldest data, snapshots, orphan data")},
        "/api/v1/data/{uid}/snapshots": {"post": _op("Create a VictoriaMetrics snapshot", params=("uid",))},
        "/api/v1/data/{uid}/snapshots/{name}": {"delete": _op("Delete a snapshot", params=("uid", "name"))},
        "/api/v1/data/{uid}/purge": {"post": _op("Delete the series of a client or mesh group ({kind, value})",
                                                 False, True, ("uid",))},
        "/api/v1/status": {"get": _op("Server status snapshot (clients, databases, threads, queue)")},
        "/api/v1/events": {"get": _op("Status snapshots as Server-Sent Events")},
        "/api/v1/clients": {"get": _op("Clients and their state")},
        "/api/v1/databases": {"get": _op("Databases and their state (?refresh=1 to check now)")},
        "/api/v1/audit": {"get": _op("Configuration changes, newest first (?limit=)")},
        "/api/v1/config/versions": {"get": _op("Saved versions of the configuration file")},
        "/api/v1/config/versions/{version}": {"get": _op("Content of a saved version", params=("version",))},
        "/api/v1/config/versions/{version}/diff": {"get": _op("Diff between the current file and a version",
                                                              params=("version",))},
        "/api/v1/config/versions/{version}/restore": {"post": _op("Restore a version", False, True, ("version",))},
        "/api/v1/config/syslog": {"get": _op("Syslog forwarding settings and status"),
                                  "put": _op("Update syslog forwarding (empty host: disabled)", False, True)},
        "/api/v1/logging/syslog/test": {"post": _op("Send a test message to the syslog collector")},
        "/api/v1/config/notifications": {"get": _op("Alert email settings (the SMTP password is never returned) and "
                                                    "status"),
                                         "put": _op("Update alert emails (empty relay: disabled; empty password: "
                                                    "unchanged)", False, True)},
        "/api/v1/notifications/test": {"post": _op("Send a test email (TO: addresses, else the default recipients)")},
        "/api/v1/config/logging": {"get": _op("Logging settings (levels, file size and count, retention in days)"),
                                   "put": _op("Update logging settings", False, True)},
        "/api/v1/alerts/history": {"get": _op("Closed alerts kept on disk (since, until, kind=flow|health|target, metric, q, "
                                              "limit)")},
        "/api/v1/paths/compare": {"get": _op("Two path traces side by side, hop by hop (?a=&b=): same route, first "
                                             "difference, round trip and loss at the end, largest jump")},
        "/api/v1/logs/nodes": {"get": _op("Nodes with logs (server, clients), log types and levels")},
        "/api/v1/logs/search": {"get": _op("Search the server and client logs (nodes, types, level, q, since, until, "
                                           "limit; format=text to export)")},
        "/api/v1/logs": {"get": _op("Log files")},
        "/api/v1/logs/{name}": {"get": _op("Tail of a log file (?lines=&level=&q=, ?download=1)", params=("name",))},
        "/healthz": {"get": _op("Health check: 200 ok, 503 degraded")},
        "/metrics": {"get": _op("Prometheus metrics")},
    },
    "components": {
        "schemas": {"MeshGroupInput": {"type": "object", "required": ["BANDWIDTH", "DSCP", "PACKET_SIZE", "INTERVAL"],
                                       "properties": {"UID": {"type": "string", "description": "Create only"},
                                                      "DESCRIPTION": {"type": "string"},
                                                      "BANDWIDTH": {"type": "string", "example": "200K"},
                                                      "DSCP": {"type": "string", "example": "0"},
                                                      "PACKET_SIZE": {"type": "string", "example": "218"},
                                                      "INTERVAL": {"type": "string", "example": "1"},
                                                      "MEMBER_UIDS": {
                                                          "type": "array", "items": {"type": "string"},
                                                          "description": "Exact list of member clients; omit it "
                                                                         "(or send null) to leave membership "
                                                                         "unchanged, [] to keep only the hubs. Hubs "
                                                                         "always stay members."}}}},
        "responses": {"Error": {"description": "Error", "content": {"application/json": {"schema": {
            "type": "object", "properties": {"error": {"type": "object", "properties": {
                "message": {"type": "string"}, "fields": {"type": "object"}}}}}}}}},
    },
}


@st_api_v1.get("/openapi.json")
def openapi():
    return jsonify(OPENAPI)
