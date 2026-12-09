"""HERALD : réglages des courriels d'alerte et destinataires d'un mesh group (lib/st_mesh_group_ops.py)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_baseline, st_herald
    from lib import st_config_store as store
    from lib import st_mesh_group_ops as ops
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


class FakeClient:
    status = "CONNECTED"


GROUP = {"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}


@pytest.fixture
def state(tmp_path):
    cfg = {"SERVER": {"BIND_ADDRESS": "0.0.0.0", "SERVER_PORT": "6531", "MESH_LISTENERS_PORT_RANGE": "15000-15100"},
           "GLOBAL": {}, "MESH_GROUP": [dict(GROUP)],
           "SERVER_CLIENT": [{"UID": "NODE_A", "IP_ADDRESS": "10.0.0.1", "MESH_GROUP_UID_LIST": ["GROUP1"]},
                             {"UID": "NODE_B", "IP_ADDRESS": "10.0.0.2", "MESH_GROUP_UID_LIST": ["GROUP1"]}]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(cfg))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    yield {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
           "_dict_by_group_of_generated_tuple_for_map": tuples,
           "dict_of_clients": {"NODE_A": FakeClient(), "NODE_B": FakeClient()},
           "dict_of_commands_for_network_clients": {}, "dynamic_uids": set()}
    st_herald.HERALD.stop()
    st_herald.HERALD.configure(st_herald.Settings(), {})
    while st_herald.HERALD.notify in st_baseline.ALERT_LISTENERS:
        st_baseline.ALERT_LISTENERS.remove(st_herald.HERALD.notify)


def disk(state):
    return toml.load(state["config_file_path"])


def values(**over):
    return dict({"SMTP_HOST": "relay.example.com", "SMTP_PORT": "", "SMTP_SECURITY": "starttls",
                 "SMTP_USER": "syntraf", "SMTP_PASSWORD": "S3cr3t!", "SMTP_FROM": "syntraf@example.com",
                 "SMTP_TLS_VERIFY": "true", "ALERT_EMAIL_TO": "noc@example.com", "ALERT_EMAIL_CLOSE": "true",
                 "ALERT_EMAIL_LANGUAGE": "fr"}, **over)


def test_settings_are_written_and_applied_live(state):
    result = ops.update_notifications(state, values(), actor="x")
    g = disk(state)["GLOBAL"]
    assert g["SMTP_HOST"] == "relay.example.com" and g["SMTP_PASSWORD"] == "S3cr3t!"
    assert g["SMTP_TLS_VERIFY"] is True and g["ALERT_EMAIL_LANGUAGE"] == "fr"
    assert result["restart_required"] == [] and result["reconnected_clients"] == []
    assert st_herald.HERALD.settings.host == "relay.example.com" and st_herald.HERALD.settings.language == "fr"
    assert st_herald.HERALD.notify in st_baseline.ALERT_LISTENERS


def test_the_password_is_never_returned(state):
    ops.update_notifications(state, values(), actor="x")
    got = ops.get_notifications(state)
    assert "SMTP_PASSWORD" not in got and got["SMTP_PASSWORD_SET"] is True
    assert "S3cr3t!" not in str(got)
    assert "STATUS" in got and got["STATUS"]["enabled"]


def test_the_password_is_masked_in_the_change_preview(state):
    preview = ops.update_notifications(state, values(), actor="x", dry_run=True)
    assert "S3cr3t!" not in preview["diff"] and "SMTP_HOST" in preview["diff"]
    assert "SMTP_HOST" not in disk(state)["GLOBAL"]  # aperçu : rien d'écrit


def test_an_empty_password_keeps_the_current_one(state):
    ops.update_notifications(state, values(), actor="x")
    ops.update_notifications(state, values(SMTP_PASSWORD="", SMTP_PORT="2525"), actor="x")
    g = disk(state)["GLOBAL"]
    assert g["SMTP_PASSWORD"] == "S3cr3t!" and g["SMTP_PORT"] == "2525"


def test_clearing_the_user_removes_the_password(state):
    ops.update_notifications(state, values(), actor="x")
    ops.update_notifications(state, values(SMTP_USER="", SMTP_PASSWORD=""), actor="x")
    assert "SMTP_PASSWORD" not in disk(state)["GLOBAL"] and "SMTP_USER" not in disk(state)["GLOBAL"]


def test_no_relay_disables_and_clears(state):
    ops.update_notifications(state, values(), actor="x")
    ops.update_notifications(state, {"SMTP_HOST": ""}, actor="x")
    assert not any(k in disk(state)["GLOBAL"] for k in st_herald.KEYS)
    assert not st_herald.HERALD.settings.enabled


def test_invalid_settings_are_refused(state):
    with pytest.raises(ops.OpError) as err:
        ops.update_notifications(state, values(SMTP_FROM="", ALERT_EMAIL_TO="x"), actor="x")
    assert set(err.value.fields) == {"SMTP_FROM", "ALERT_EMAIL_TO"}


def test_test_without_relay_is_a_conflict(state):
    with pytest.raises(ops.OpError) as err:
        ops.notifications_test(state, {}, actor="x")
    assert err.value.status == 409


def test_test_is_recorded_in_the_audit_log(state, monkeypatch):
    ops.update_notifications(state, values(), actor="x")
    monkeypatch.setattr(st_herald.HERALD, "send_test", lambda to=None, actor="", **k: {"ok": True, "error": "", "to": ["a@b.c"]})
    assert ops.notifications_test(state, {"TO": ""}, actor="admin")["ok"]
    assert any(e.get("action") == "NOTIFICATIONS_TEST" for e in store.audit_entries(state["config_file_path"]))


def test_test_with_an_invalid_address_is_refused(state):
    ops.update_notifications(state, values(), actor="x")
    with pytest.raises(ops.OpError) as err:
        ops.notifications_test(state, {"TO": "not an address"}, actor="x")
    assert err.value.status == 400 and "TO" in err.value.fields


# ------------------------------------------------------------------------------------------ mesh group

def group(**over):
    return dict({k: v for k, v in GROUP.items() if k != "UID"}, **over)


def test_group_off_is_saved_without_reconnecting_and_reaches_herald(state):
    result = ops.update(state, "GROUP1", group(ALERT_EMAIL="off"), actor="x")
    assert disk(state)["MESH_GROUP"][0]["ALERT_EMAIL"] == "off"
    assert result["reconnected_clients"] == [] and result["reconfigured_clients"] == []
    assert st_herald.HERALD.groups == {"GROUP1": "off"}


def test_group_addresses_are_validated(state):
    with pytest.raises(ops.OpError) as err:
        ops.update(state, "GROUP1", group(ALERT_EMAIL="it@example.com\nBcc: x@y.z"), actor="x")
    assert "ALERT_EMAIL" in err.value.fields


def test_a_form_without_the_field_keeps_it_and_an_empty_one_clears_it(state):
    ops.update(state, "GROUP1", group(ALERT_EMAIL="it@example.com, noc@example.com"), actor="x")
    ops.update(state, "GROUP1", group(BANDWIDTH="200K"), actor="x")
    assert disk(state)["MESH_GROUP"][0]["ALERT_EMAIL"] == "it@example.com, noc@example.com"
    ops.update(state, "GROUP1", group(ALERT_EMAIL=""), actor="x")
    assert "ALERT_EMAIL" not in disk(state)["MESH_GROUP"][0]


def test_a_new_user_needs_its_own_password(state):
    """Relecture opus (B297) : l'ancien mot de passe ne passe pas à un autre utilisateur."""
    ops.update_notifications(state, values(), actor="x")
    with pytest.raises(ops.OpError) as e:
        ops.update_notifications(state, values(SMTP_USER="autre", SMTP_PASSWORD=""), actor="x")
    assert "SMTP_PASSWORD" in e.value.fields
    ops.update_notifications(state, values(SMTP_USER="autre", SMTP_PASSWORD="N0uveau"), actor="x")
    assert disk(state)["GLOBAL"]["SMTP_PASSWORD"] == "N0uveau"


def test_emptying_the_relay_keeps_the_other_settings_but_not_the_password(state):
    """Relecture opus (B297) : couper les courriels puis les remettre ne fait pas tout ressaisir."""
    ops.update_notifications(state, values(), actor="x")
    ops.update_notifications(state, values(SMTP_HOST="", SMTP_PASSWORD=""), actor="x")
    g = disk(state)["GLOBAL"]
    assert "SMTP_HOST" not in g and "SMTP_PASSWORD" not in g
    assert g["SMTP_FROM"] == "syntraf@example.com" and g["ALERT_EMAIL_TO"] == "noc@example.com"
    assert g["ALERT_EMAIL_LANGUAGE"] == "fr" and not st_herald.HERALD.settings.enabled


def test_the_same_user_on_another_relay_needs_the_password_again(state):
    """B304 : un compte, c'est le relais et l'utilisateur ; le mot de passe ne part pas vers un autre hôte."""
    ops.update_notifications(state, values(), actor="x")
    with pytest.raises(ops.OpError) as e:
        ops.update_notifications(state, values(SMTP_HOST="mailcatcher.test.local", SMTP_PASSWORD=""), actor="x")
    assert "SMTP_PASSWORD" in e.value.fields


def test_a_user_without_any_password_is_refused(state):
    """B304 : relais vidé puis remis, ou première configuration : un utilisateur sans mot de passe."""
    ops.update_notifications(state, values(), actor="x")
    ops.update_notifications(state, values(SMTP_HOST="", SMTP_PASSWORD=""), actor="x")
    with pytest.raises(ops.OpError) as e:
        ops.update_notifications(state, values(SMTP_PASSWORD=""), actor="x")
    assert "SMTP_PASSWORD" in e.value.fields


@pytest.mark.parametrize("value", [False, "none", "None", "false", "OFF"])
def test_hand_written_or_api_off_values_are_stored_as_off(state, value):
    """B301 : validé comme « off », écrit comme « off » (et non comme la liste par défaut ou le texte « none »)."""
    ops.update(state, "GROUP1", group(ALERT_EMAIL=value), actor="x")
    assert disk(state)["MESH_GROUP"][0]["ALERT_EMAIL"] == "off"


def test_a_weaker_security_needs_the_password_again(state):
    """B307 (audit 3) : même relais passé en clair (none) ou sans vérification du certificat : le mot de passe gardé
    partirait sans chiffrement ou vers un relais non vérifié."""
    ops.update_notifications(state, values(), actor="x")
    for change in ({"SMTP_SECURITY": "none"}, {"SMTP_TLS_VERIFY": "false"}):
        with pytest.raises(ops.OpError) as e:
            ops.update_notifications(state, values(SMTP_PASSWORD="", **change), actor="x")
        assert "SMTP_PASSWORD" in e.value.fields


def test_hand_written_spaces_do_not_make_another_account(state):
    """B307 (audit 3) : relais et utilisateur écrits à la main avec une espace : changer les destinataires suffit."""
    ops.update_notifications(state, values(), actor="x")
    cfg = disk(state)
    cfg["GLOBAL"]["SMTP_HOST"], cfg["GLOBAL"]["SMTP_USER"] = "relay.example.com ", " syntraf"
    Path(state["config_file_path"]).write_text(toml.dumps(cfg))
    ops.update_notifications(state, values(SMTP_PASSWORD="", ALERT_EMAIL_TO="it@example.com"), actor="x")
    assert disk(state)["GLOBAL"]["SMTP_PASSWORD"] == "S3cr3t!"


def test_a_stronger_security_keeps_the_password(state):
    """B307 (audit 4) : passer de none à starttls, ou cocher la vérification du certificat, ne demande pas de le
    ressaisir (seul un affaiblissement le demande)."""
    ops.update_notifications(state, values(SMTP_SECURITY="none", SMTP_TLS_VERIFY="false"), actor="x")
    ops.update_notifications(state, values(SMTP_PASSWORD="", SMTP_SECURITY="starttls", SMTP_TLS_VERIFY="true"), actor="x")
    assert disk(state)["GLOBAL"]["SMTP_PASSWORD"] == "S3cr3t!"


def test_from_clear_text_to_unverified_tls_keeps_the_password(state):
    """B309 (audit 5) : none → starttls sans vérification du certificat est un renforcement (un seul niveau :
    en clair < chiffré non vérifié < chiffré vérifié)."""
    ops.update_notifications(state, values(SMTP_SECURITY="none"), actor="x")
    ops.update_notifications(state, values(SMTP_PASSWORD="", SMTP_SECURITY="starttls", SMTP_TLS_VERIFY="false"), actor="x")
    assert disk(state)["GLOBAL"]["SMTP_PASSWORD"] == "S3cr3t!"
