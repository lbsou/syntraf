"""Configuration du lab : groupe LAB_WIN (VM Windows du TrueNAS, sonde c6) et canal de contrôle publié."""
import tomllib
from pathlib import Path

from lablib import topology

LAB = Path(__file__).resolve().parents[1]
CONFIG = tomllib.loads((LAB / "config" / "server.toml").read_text(encoding="utf-8"))
COMPOSE = (LAB / "docker-compose.yml").read_text(encoding="utf-8")
ENV = (LAB / "config" / "lab.env").read_text(encoding="utf-8")


def test_lab_win_group_members():
    clients = {c["UID"]: c for c in CONFIG["SERVER_CLIENT"]}
    assert {g["UID"] for g in CONFIG["MESH_GROUP"]} == {"LAB_MESH", "LAB_WIN"}
    assert clients["W11_LAB"]["IP_ADDRESS"] == topology.WIN_VM_IP and not clients["W11_LAB"].get("BEHIND_NAT")
    assert clients["W11_LAB"]["MESH_GROUP_UID_LIST"] == ["LAB_WIN"]
    assert clients["LAB_C6"] == {"UID": "LAB_C6", "IP_ADDRESS": "0.0.0.0", "BEHIND_NAT": True,
                                 "MESH_GROUP_UID_LIST": ["LAB_WIN"]}
    for uid in ("STARLINK", "LTE_5G"):
        assert clients[uid]["MESH_GROUP_UID_LIST"] == ["LAB_MESH", "LAB_WIN"]
    for uid in ("LAB_C1", "LAB_C2", "LAB_C3"):
        assert clients[uid]["MESH_GROUP_UID_LIST"] == ["LAB_MESH"]


def test_control_channel_published_on_loopback_by_default():
    assert '"${CONTROL_BIND:-127.0.0.1}:${CONTROL_HOST_PORT:-16531}:6531"' in COMPOSE
    assert "CONTROL_BIND=127.0.0.1" in ENV and "CONTROL_HOST_PORT=16531" in ENV
    assert "container_name: syntraf-lab-c6" in COMPOSE and "ipv4_address: 172.30.0.37" in COMPOSE
