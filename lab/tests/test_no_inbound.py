"""Sonde « sortant seulement » annoncée par la sonde elle-même (CLIENT.NO_INBOUND, installation Windows sans droits
admin) : le serveur la traite comme BEHIND_NAT sans réglage manuel. L'annonce vit en mémoire (lib.st_nat.NO_INBOUND),
pas dans la config sur disque qu'un réglage de l'interface recharge."""
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from lib import st_nat  # noqa: E402
from lib import st_flow_catalog  # noqa: E402
from test_nat import config, generate, needs_syntraf, ops  # noqa: E402



def mesh():
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (comme test_address_ops)
    from lib import st_mesh
    return st_mesh


@pytest.fixture(autouse=True)
def clean():
    st_nat.NO_INBOUND.clear()
    yield
    st_nat.NO_INBOUND.clear()


def flows(cfg, gen):
    return {(f["CLIENT"], f["SERVER"]) for f in st_flow_catalog.expected_flows(cfg, gen)}


@needs_syntraf
def test_a_probe_announcing_no_inbound_gets_no_listener():
    declared = generate(config(nat=("NODE_A",)))
    st_nat.NO_INBOUND.add("NODE_A")
    cfg = config()
    gen = generate(cfg)
    a = gen["NODE_A"]
    assert not a.get("LISTENERS")
    assert sorted(c["UID_SERVER"] for c in a["CONNECTORS"].values()) == ["NODE_B", "NODE_C"]
    assert all(c["UID_SERVER"] != "NODE_A" for c in (gen["NODE_B"].get("CONNECTORS") or {}).values())
    assert flows(cfg, gen) == flows(config(nat=("NODE_A",)), declared) and len(flows(cfg, gen)) == 6


@needs_syntraf
def test_two_announced_probes_measure_nothing_between_them():
    st_nat.NO_INBOUND.update({"NODE_A", "NODE_B"})
    cfg = config()
    f = flows(cfg, generate(cfg))
    assert ("NODE_A", "NODE_B") not in f and ("NODE_B", "NODE_A") not in f and len(f) == 4


class Peer:
    status, capabilities = "CONNECTED", {"LIVE_CONFIG"}


@needs_syntraf
def test_note_no_inbound_pushes_only_on_change():
    cfg = config()
    gen = generate(cfg)
    clients, commands = {"NODE_B": Peer(), "NODE_C": Peer()}, {}
    assert mesh().note_no_inbound(cfg, gen, clients, commands, "NODE_A", True) == ["NODE_B", "NODE_C"]
    assert "NODE_A" in st_nat.NO_INBOUND and not gen["NODE_A"].get("LISTENERS")
    assert mesh().note_no_inbound(cfg, gen, clients, commands, "NODE_A", True) == []
    assert mesh().note_no_inbound(cfg, gen, clients, commands, "NODE_A", False) == ["NODE_B", "NODE_C"]
    assert "NODE_A" not in st_nat.NO_INBOUND and gen["NODE_A"].get("LISTENERS")
    mesh().note_no_inbound(cfg, gen, clients, commands, "NODE_A", True)
    mesh().note_no_inbound(cfg, gen, clients, commands, "NODE_A", "true")  # pas exactement True : non annoncé
    assert "NODE_A" not in st_nat.NO_INBOUND


@needs_syntraf
def test_a_disconnected_announced_probe_does_not_break_generation_after_a_server_restart():
    cfg = config()
    gen = generate(cfg)  # NO_INBOUND vide (serveur redémarré) : flux vers A générés, sans erreur
    assert gen["NODE_A"].get("LISTENERS")
    assert mesh().note_no_inbound(cfg, gen, {}, {}, "NODE_A", True) == []  # aucun pair connecté : rien à pousser
    assert not gen["NODE_A"].get("LISTENERS")


@pytest.mark.parametrize("value, expected", [(True, True), ("yes", True), ("TRUE", True), ("1", True),
                                             (False, False), ("false", False), (0, False), (None, False)])
def test_probe_config_no_inbound(value, expected):
    assert st_nat.config_no_inbound({"NO_INBOUND": value} if value is not None else {}) is expected


@needs_syntraf
def test_probe_greeting_announces_no_inbound():
    assert mesh().client_no_inbound_greeting({"CLIENT": {"NO_INBOUND": True}}) == {"NO_INBOUND": True}
    assert mesh().client_no_inbound_greeting({"CLIENT": {}}) == {}
    src = (ROOT / "lib" / "st_mesh.py").read_text(encoding="utf-8")
    assert "payload_greetings.update(client_no_inbound_greeting(_config))" in src


def test_behind_nat_is_read_only_through_outbound_only():
    allowed = {("st_nat.py", None), ("st_mesh_group_ops.py", "_apply_client_form"),
               ("st_mesh_group_ops.py", "list_clients")}
    pattern = re.compile(r"""(get\(\s*["']BEHIND_NAT["']|\[\s*["']BEHIND_NAT["']\s*\]|["']BEHIND_NAT["']\s+in\s)""")
    found = []
    for path in sorted((ROOT / "lib").glob("*.py")):
        func = None
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = re.match(r"def (\w+)", line)
            if m:
                func = m.group(1)
            if pattern.search(line) and (path.name, None) not in allowed and (path.name, func) not in allowed:
                found.append(f"{path.name}:{n} ({func})")
    assert not found, "BEHIND_NAT lu sans st_nat.outbound_only : " + ", ".join(found)


@needs_syntraf
def test_clients_list_shows_announced_no_inbound(tmp_path):
    import toml
    cfg = config()
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(cfg))
    state = {"config": toml.loads(path.read_text()), "config_file_path": str(path),
             "_dict_by_node_generated_config": generate(cfg), "_dict_by_group_of_generated_tuple_for_map": {},
             "dict_of_clients": {}, "dict_of_commands_for_network_clients": {}, "dynamic_uids": set()}
    st_nat.NO_INBOUND.add("NODE_B")
    rows = {r["UID"]: r for r in ops.list_clients(state)}
    assert rows["NODE_B"]["NO_INBOUND"] is True and rows["NODE_B"]["BEHIND_NAT"] is False
    assert rows["NODE_A"]["NO_INBOUND"] is False


@needs_syntraf
def test_the_server_log_says_outbound_only_for_announced_probes(caplog):
    """Mineur reporté : « ARE BOTH BEHIND A NAT » aussi pour deux sondes qui annoncent NO_INBOUND (installées sans
    droits admin) : le libellé dit maintenant ce qui vaut dans les deux cas."""
    import logging
    st_nat.NO_INBOUND.update({"NODE_A", "NODE_B"})
    with caplog.at_level(logging.WARNING):
        generate(config())
    lines = [r.getMessage() for r in caplog.records if "NODE_A" in r.getMessage() and "NODE_B" in r.getMessage()]
    assert lines and all("BOTH OUTBOUND ONLY" in m and "NO INBOUND" in m for m in lines), lines


def test_the_nat_hint_is_hidden_for_a_probe_announcing_no_inbound():
    """Mineur reporté : la fiche client affichait « probably behind a NAT » (NAT détecté) pour une sonde qui annonce
    déjà NO_INBOUND, donc déjà traitée comme sortant seulement."""
    page = (ROOT / "lib" / "webui" / "templates" / "client_config.html").read_text(encoding="utf-8")
    assert 'el("c_nat_hint").hidden = !(row && row.NAT_DETECTED && !row.BEHIND_NAT && !row.NO_INBOUND);' in page
