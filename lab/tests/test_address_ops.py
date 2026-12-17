"""Adresses des sondes côté serveur : choix par paire dans les flux générés, lecture et modification depuis la webui
(ajouter une adresse, forcer celle d'un pair), et propagation quand une sonde annonce d'autres adresses."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_addresses, st_mesh_group_ops as ops
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


class FakeClient:
    def __init__(self):
        self.status, self.capabilities = "CONNECTED", {"LIVE_CONFIG"}


def iface(address, prefix, name="eth0"):
    return {"address": address, "prefix": prefix, "interface": name}


@pytest.fixture
def state(tmp_path, monkeypatch):
    store = st_addresses.Learned()
    store.record("X", [iface("10.0.0.5", 24, "ens192"), iface("203.0.113.7", 28, "ens224")], "203.0.113.7", now=1.0)
    store.record("INTERNE", [iface("10.0.0.21", 24)], "10.0.0.21", now=1.0)
    store.record("DISTANT", [iface("192.168.1.10", 24)], "198.51.100.40", now=1.0)
    monkeypatch.setattr(st_addresses, "LEARNED", store)
    cfg = {"SERVER": {"BIND_ADDRESS": "0.0.0.0", "SERVER_PORT": "6531", "MESH_LISTENERS_PORT_RANGE": "15000-15100",
                      "TOKEN": {"t": "secret-token"}},
           "GLOBAL": {},
           "MESH_GROUP": [{"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}],
           "SERVER_CLIENT": [{"UID": "X", "IP_ADDRESS": "203.0.113.7", "MESH_GROUP_UID_LIST": ["GROUP1"]},
                             {"UID": "INTERNE", "IP_ADDRESS": "10.0.0.21", "MESH_GROUP_UID_LIST": ["GROUP1"]},
                             {"UID": "DISTANT", "IP_ADDRESS": "198.51.100.40", "MESH_GROUP_UID_LIST": ["GROUP1"]}]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(cfg))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    return {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
            "_dict_by_group_of_generated_tuple_for_map": tuples,
            "dict_of_clients": {u: FakeClient() for u in ("X", "INTERNE", "DISTANT")},
            "dict_of_commands_for_network_clients": {}, "dynamic_uids": set()}


def destination(state, src, dst):
    connectors = state["_dict_by_node_generated_config"][src].get("CONNECTORS") or {}
    found = [c["DESTINATION_ADDRESS"] for k, c in connectors.items() if k.endswith(f"_CONNECTING_TO_{dst}")]
    assert len(found) == 1, (src, dst, list(connectors))
    return found[0]


def test_each_peer_reaches_the_probe_by_the_best_address(state):
    assert destination(state, "INTERNE", "X") == "10.0.0.5"         # même réseau interne
    assert destination(state, "DISTANT", "X") == "203.0.113.7"      # par Internet
    assert destination(state, "X", "INTERNE") == "10.0.0.21"


def test_the_addresses_of_a_probe_and_how_each_peer_reaches_it(state):
    a = ops.client_addresses(state, "X")
    assert [(x["address"], x["source"], x.get("interface")) for x in a["learned"]] == [
        ("203.0.113.7", "observed", None), ("10.0.0.5", "interface", "ens192"), ("203.0.113.7", "interface", "ens224")]
    peers = {p["peer"]: (p["address"], p["reason"]) for p in a["peers"]}
    assert peers == {"INTERNE": ("10.0.0.5", "same_network"), "DISTANT": ("203.0.113.7", "declared")}
    assert a["manual"] == [] and a["declared"] == "203.0.113.7"


def test_an_address_can_be_added_and_forced_for_one_peer_live(state):
    r = ops.update_client_addresses(state, "X", {"EXTRA_ADDRESSES": ["198.51.100.9"],
                                                 "FORCED": {"DISTANT": "198.51.100.9"}}, "admin")
    assert r["reconnected_clients"] == [] and "DISTANT" in r["reconfigured_clients"]
    disk = toml.load(state["config_file_path"])
    by = {c["UID"]: c for c in disk["SERVER_CLIENT"]}
    assert by["X"]["EXTRA_ADDRESSES"] == ["198.51.100.9"]
    assert by["DISTANT"]["OVERRIDE_DST_NODE_IP"] == {"X": "198.51.100.9"}
    assert destination(state, "DISTANT", "X") == "198.51.100.9"
    assert destination(state, "INTERNE", "X") == "10.0.0.5"         # les autres pairs ne changent pas
    peers = {p["peer"]: p for p in ops.client_addresses(state, "X")["peers"]}
    assert peers["DISTANT"]["reason"] == "forced" and peers["DISTANT"]["forced"] == "198.51.100.9"

    ops.update_client_addresses(state, "X", {"EXTRA_ADDRESSES": [], "FORCED": {"DISTANT": ""}}, "admin")
    by = {c["UID"]: c for c in toml.load(state["config_file_path"])["SERVER_CLIENT"]}
    assert "OVERRIDE_DST_NODE_IP" not in by["DISTANT"] and "EXTRA_ADDRESSES" not in by["X"]
    assert destination(state, "DISTANT", "X") == "203.0.113.7"


def test_a_preferred_address_applies_to_every_peer_live(state):
    r = ops.update_client_addresses(state, "X", {"PREFERRED": "198.51.100.9"}, "admin")
    # X aussi : son écouteur pour INTERNE quitte 10.0.0.5 (198.51.100.9 n'est pas à X : IP_ADDRESS, plus bas)
    assert r["reconnected_clients"] == [] and set(r["reconfigured_clients"]) == {"INTERNE", "DISTANT", "X"}
    by = {c["UID"]: c for c in toml.load(state["config_file_path"])["SERVER_CLIENT"]}
    assert by["X"]["PREFERRED_ADDRESS"] == "198.51.100.9"
    assert "OVERRIDE_DST_NODE_IP" not in by["INTERNE"] and "OVERRIDE_DST_NODE_IP" not in by["DISTANT"]
    assert destination(state, "INTERNE", "X") == "198.51.100.9"
    assert destination(state, "DISTANT", "X") == "198.51.100.9"
    a = ops.client_addresses(state, "X")
    assert a["preferred"] == "198.51.100.9"
    assert {p["peer"]: (p["address"], p["reason"]) for p in a["peers"]} == {
        "INTERNE": ("198.51.100.9", "preferred"), "DISTANT": ("198.51.100.9", "preferred")}

    ops.update_client_addresses(state, "X", {"PREFERRED": ""}, "admin")
    by = {c["UID"]: c for c in toml.load(state["config_file_path"])["SERVER_CLIENT"]}
    assert "PREFERRED_ADDRESS" not in by["X"] and ops.client_addresses(state, "X")["preferred"] == ""
    assert destination(state, "INTERNE", "X") == "10.0.0.5"
    assert destination(state, "DISTANT", "X") == "203.0.113.7"


def test_a_request_without_preferred_keeps_it(state):
    ops.update_client_addresses(state, "X", {"PREFERRED": "198.51.100.9"}, "admin")
    ops.update_client_addresses(state, "X", {"EXTRA_ADDRESSES": ["10.9.0.5/24"]}, "admin")
    by = {c["UID"]: c for c in toml.load(state["config_file_path"])["SERVER_CLIENT"]}
    assert by["X"]["PREFERRED_ADDRESS"] == "198.51.100.9"


def test_an_invalid_preferred_address_is_a_field_error(state):
    with pytest.raises(ops.OpError) as e:
        ops.update_client_addresses(state, "X", {"PREFERRED": "10.0.0.5/24"}, "admin")
    assert e.value.status == 400 and set(e.value.fields) == {"PREFERRED"}


def bind(state, me, peer):
    listeners = state["_dict_by_node_generated_config"][me].get("LISTENERS") or {}
    found = [e["BIND_ADDRESS"] for k, e in listeners.items() if k.endswith(f"_SERVING_{peer}")]
    assert len(found) == 1, (me, peer, list(listeners))
    return found[0]


def test_listeners_follow_the_address_of_each_peer(state):
    """W34650 : un écouteur sur 0.0.0.0 répondait par l'autre interface. L'écouteur est lié à l'adresse par
    laquelle ce pair joint la sonde, quand la sonde l'a ; sinon (adresse publique d'un NAT, nom d'hôte) à IP_ADDRESS,
    comme avant (la sonde ne lie iperf3 qu'à une adresse qu'elle a, lib/st_iperf.py)."""
    assert bind(state, "X", "INTERNE") == "10.0.0.5"       # même réseau interne
    assert bind(state, "X", "DISTANT") == "203.0.113.7"    # adresse déclarée, une interface de X
    r = ops.update_client_addresses(state, "X", {"PREFERRED": "10.0.0.5"}, "admin")
    assert bind(state, "X", "DISTANT") == "10.0.0.5"
    assert "X" in r["reconfigured_clients"]                 # ses écouteurs changent : elle reçoit sa configuration
    ops.update_client_addresses(state, "X", {"PREFERRED": "198.51.100.9"}, "admin")  # pas une adresse de X
    assert bind(state, "X", "DISTANT") == "203.0.113.7" and bind(state, "X", "INTERNE") == "203.0.113.7"


def test_without_learned_addresses_a_listener_keeps_the_declared_address(state, monkeypatch):
    from lib.st_conf_validation import generate_client_config_mesh
    monkeypatch.setattr(st_addresses, "LEARNED", st_addresses.Learned())
    generated = {}
    generate_client_config_mesh(state["config"], generated)
    state["_dict_by_node_generated_config"] = generated
    assert bind(state, "X", "INTERNE") == "203.0.113.7" and bind(state, "X", "DISTANT") == "203.0.113.7"


def test_a_preview_changes_nothing(state):
    before = Path(state["config_file_path"]).read_text()
    r = ops.update_client_addresses(state, "X", {"EXTRA_ADDRESSES": ["10.9.0.5/24"], "FORCED": {}}, "admin",
                                    dry_run=True)
    assert r["dry_run"] is True and Path(state["config_file_path"]).read_text() == before


def test_invalid_addresses_are_field_errors(state):
    with pytest.raises(ops.OpError) as e:
        ops.update_client_addresses(state, "X", {"EXTRA_ADDRESSES": ["pas une adresse !"],
                                                 "FORCED": {"DISTANT": "x y"}}, "admin")
    assert e.value.status == 400 and set(e.value.fields) == {"EXTRA_ADDRESSES", "FORCED.DISTANT"}
    with pytest.raises(ops.OpError) as e:
        ops.update_client_addresses(state, "X", {"FORCED": {"INCONNU": "10.0.0.1"}}, "admin")
    assert e.value.status == 400


def test_new_addresses_announced_by_a_probe_reach_only_the_peers_concerned(state):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    st_addresses.LEARNED.record("X", [iface("10.0.0.99", 24, "ens192")], "203.0.113.7", now=2.0)
    pushed = st_mesh.server_push_address_change(state["config"], state["_dict_by_node_generated_config"],
                                                state["dict_of_clients"],
                                                state["dict_of_commands_for_network_clients"], "X")
    assert pushed == ["INTERNE"]
    assert state["dict_of_commands_for_network_clients"]["INTERNE"] == [{"ACTION": "NEWCONFIG"}]
    assert destination(state, "INTERNE", "X") == "10.0.0.99"


def test_the_authentication_passes_the_clients_to_the_address_propagation():
    """Régression : server_auth appelait server_push_address_change avec un dict_of_clients qu'il ne recevait pas
    (NameError rattrapé : les adresses changées n'étaient jamais propagées)."""
    import inspect
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    assert "dict_of_clients" in inspect.signature(st_mesh.server_auth).parameters
    source = inspect.getsource(st_mesh)
    call = source[source.index("if not server_auth("):]
    assert "dict_of_clients=dict_of_clients" in call[:call.index("):")]


# ------------------------------------------------------------- adresse vue en dernier et historique (Clients, fiche)

@pytest.fixture
def history(tmp_path, monkeypatch):
    from lib import st_address_history as ah
    h = ah.AddressHistory(tmp_path / "client_addresses.json")
    monkeypatch.setattr(ah, "store", lambda: h)
    return h


def test_the_client_list_shows_the_last_seen_address(state, history):
    history.seen("X", "203.0.113.7", now=1000.0)
    history.seen("DISTANT", "198.51.100.40", now=1000.0)
    history.left("DISTANT", now=1600.0)
    state["dict_of_clients"]["DISTANT"].status = "DISCONNECTED"
    rows = {c["UID"]: c for c in ops.list_clients(state)}
    assert rows["X"]["LAST_SEEN"] == {"address": "203.0.113.7", "at": 1000.0, "connected": True}
    assert rows["DISTANT"]["LAST_SEEN"] == {"address": "198.51.100.40", "at": 1600.0, "connected": False}
    assert rows["INTERNE"]["LAST_SEEN"] is None


def test_the_client_list_survives_a_broken_history(state, monkeypatch):
    from lib import st_address_history as ah

    def boom():
        raise RuntimeError("x")
    monkeypatch.setattr(ah, "store", boom)
    assert all(c["LAST_SEEN"] is None for c in ops.list_clients(state))


def test_the_addresses_of_a_probe_include_its_history(state, history):
    history.seen("X", "198.51.100.1", now=1000.0)
    history.seen("X", "203.0.113.7", now=2000.0)
    a = ops.client_addresses(state, "X")
    assert [h["address"] for h in a["history"]] == ["203.0.113.7", "198.51.100.1"]
    assert a["connected"] is True


def test_a_renamed_probe_keeps_its_history_and_a_deleted_one_loses_it(state, history):
    history.seen("DISTANT", "198.51.100.40", now=1000.0)
    ops.rename_client(state, "DISTANT", {"NEW_UID": "LOIN"}, "test")
    assert history.last("LOIN")["address"] == "198.51.100.40" and history.last("DISTANT") is None
    history.seen("INTERNE", "10.0.0.21", now=1000.0)
    ops.delete_client(state, "INTERNE", "test")
    assert history.last("INTERNE") is None


def test_a_preview_keeps_the_history(state, history):
    history.seen("DISTANT", "198.51.100.40", now=1000.0)
    ops.rename_client(state, "DISTANT", {"NEW_UID": "LOIN"}, "test", dry_run=True)
    ops.delete_client(state, "DISTANT", "test", dry_run=True)
    assert history.last("DISTANT")["address"] == "198.51.100.40"


# ------------------------------------------------------------- icône Wi-Fi (liste des clients, état)

WIFI_LINK = {"server": "Wi-Fi", "peers": {}, "interfaces": {"Wi-Fi": {"type": "wifi", "speed_mbps": 866,
             "wifi": {"ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -75}}}}


def _hosts(monkeypatch, by_uid):
    from lib import st_host_stats
    monkeypatch.setattr(st_host_stats, "latest", lambda obj, *a, **k: by_uid.get(id(obj)))


def test_the_client_list_and_the_status_say_which_probe_measures_over_wifi(state, history, monkeypatch):
    x = state["dict_of_clients"]["X"]
    _hosts(monkeypatch, {id(x): {"cpu_pct": 1.0, "link": WIFI_LINK}})
    rows = {c["UID"]: c for c in ops.list_clients(state)}
    assert rows["X"]["WIFI"] == {"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc",
                                 "signal_dbm": -75, "weak": True}
    assert rows["INTERNE"]["WIFI"] is None
    try:
        from lib.webui import st_status
    except ImportError:
        pytest.skip("interface web absente (paquets du serveur)")
    status = {r["uid"]: r for r in st_status.clients(state)}
    assert status["X"]["wifi"]["ssid"] == "CORP" and status["INTERNE"]["wifi"] is None


def test_a_probe_whose_host_is_unknown_has_no_wifi_icon(state, history, monkeypatch):
    _hosts(monkeypatch, {})
    assert all(c["WIFI"] is None for c in ops.list_clients(state))


def test_the_live_map_shows_the_wifi_of_a_connected_probe(state, history, monkeypatch):
    x = state["dict_of_clients"]["X"]
    _hosts(monkeypatch, {id(x): {"cpu_pct": 1.0, "link": WIFI_LINK}})
    nodes = {n["id"]: n for n in ops.live_topology(state)["nodes"]}
    assert nodes["X"]["wifi"]["weak"] is True and nodes["INTERNE"]["wifi"] is None
