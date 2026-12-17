"""Interface utilisée par les mesures, et Wi-Fi (lib/st_link.py).

Une perte qui ne touche qu'une sonde s'explique souvent par son lien : un portable passé du câble au Wi-Fi, un signal
faible, un changement de borne (BSSID), un VPN. La sonde dit par quelle interface elle joint chaque pair, et ce
qu'est cette interface ; le serveur garde la dernière valeur et la publie sur /metrics (historisée)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_link as sl  # noqa: E402

IW_CONNECTED = """Connected to 3c:37:86:aa:bb:cc (on wlan0)
	SSID: CORP-WIFI
	freq: 5180.0
	RX: 1234567 bytes (8910 packets)
	TX: 234567 bytes (1234 packets)
	signal: -58 dBm
	rx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
	tx bitrate: 585.1 MBit/s VHT-MCS 7 80MHz short GI VHT-NSS 2

	bss flags:	short-slot-time
	dtim period:	1
	beacon int:	100
"""


def test_iw_link_output_gives_ssid_bssid_signal_rates_and_channel():
    w = sl.parse_iw_link(IW_CONNECTED)
    assert w == {"ssid": "CORP-WIFI", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58, "rx_rate_mbps": 866.7,
                 "tx_rate_mbps": 585.1, "channel": 36, "band": "5 GHz"}


def test_iw_not_connected_or_garbage_gives_nothing():
    assert sl.parse_iw_link("Not connected.\n") is None
    assert sl.parse_iw_link("") is None
    assert sl.parse_iw_link("command failed: No such device (-19)") is None


def test_frequency_to_channel_and_band():
    assert sl.channel_of(2412) == (1, "2.4 GHz")
    assert sl.channel_of(2484) == (14, "2.4 GHz")
    assert sl.channel_of(5500) == (100, "5 GHz")
    assert sl.channel_of(5955) == (1, "6 GHz")
    assert sl.channel_of(None) == (None, None)


def test_windows_interface_types():
    assert sl.windows_type(71, "Intel(R) Wi-Fi 6 AX201 160MHz") == "wifi"
    assert sl.windows_type(6, "Intel(R) Ethernet Connection I219-LM") == "ethernet"
    assert sl.windows_type(6, "PANGP Virtual Ethernet Adapter Secure") == "vpn"
    assert sl.windows_type(53, "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter") == "vpn"
    assert sl.windows_type(131, "WireGuard Tunnel") == "vpn"
    assert sl.windows_type(243, "Generic Mobile Broadband Adapter") == "cellular"
    assert sl.windows_type(24, "Software Loopback Interface 1") == "other"


def test_linux_interface_types():
    assert sl.linux_type("wlan0", wireless=True, arp_type=1, physical=True) == "wifi"
    assert sl.linux_type("eth0", wireless=False, arp_type=1, physical=True) == "ethernet"
    assert sl.linux_type("wg0", wireless=False, arp_type=65534, physical=False) == "vpn"
    assert sl.linux_type("tun0", wireless=False, arp_type=65534, physical=False) == "vpn"
    assert sl.linux_type("ppp0", wireless=False, arp_type=512, physical=False) == "vpn"
    assert sl.linux_type("tailscale0", wireless=False, arp_type=65534, physical=False) == "vpn"
    assert sl.linux_type("wwan0", wireless=False, arp_type=1, physical=True) == "cellular"
    assert sl.linux_type("eth0", wireless=False, arp_type=1, physical=False) == "other"  # interface d'un conteneur


def test_windows_wlan_quality_becomes_an_approximate_dbm_and_phy_a_standard():
    w = sl.windows_wifi(ssid=b"CORP", bssid=bytes.fromhex("3c3786aabbcc"), quality=70, rx_kbps=866700,
                        tx_kbps=585100, phy=8, channel=36, rssi=None)
    assert w == {"ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc", "signal_pct": 70, "signal_dbm": -65,
                 "rx_rate_mbps": 866.7, "tx_rate_mbps": 585.1, "standard": "802.11ac", "channel": 36, "band": "5 GHz"}
    assert sl.windows_wifi(ssid=b"", bssid=b"\0" * 6, quality=70, rx_kbps=0, tx_kbps=0, phy=0, channel=None,
                           rssi=-61)["signal_dbm"] == -61
    # SSID masqué par Windows 11 (localisation refusée au service) : le reste est gardé
    assert sl.windows_wifi(ssid=b"", bssid=b"\0" * 6, quality=50, rx_kbps=0, tx_kbps=0, phy=0, channel=None,
                           rssi=None)["ssid"] is None


def test_the_probe_maps_each_peer_to_the_interface_its_packets_leave_by():
    config = {"CLIENT": {"SERVER": "10.0.0.1"},
              "CONNECTORS": {"k1": {"UID_SERVER": "B", "DESTINATION_ADDRESS": "10.1.1.2"},
                             "k2": {"UID_SERVER": "C", "DESTINATION_ADDRESS": "192.168.5.7"},
                             "k3": {"UID_SERVER": "D", "DESTINATION_ADDRESS": "0.0.0.0"}}}
    route = {"10.0.0.1": "10.2.82.154", "10.1.1.2": "10.2.82.154", "192.168.5.7": "10.2.96.8"}
    names = {"10.2.82.154": "Ethernet 5", "10.2.96.8": "Wi-Fi"}
    kinds = {"Ethernet 5": {"type": "ethernet", "speed_mbps": 1000},
             "Wi-Fi": {"type": "wifi", "speed_mbps": 866, "wifi": {"ssid": "CORP"}}}
    link = sl.collect(config, route=route.get, interface_of=names.get, describe=kinds.get)
    assert link == {"server": "Ethernet 5", "peers": {"B": "Ethernet 5", "C": "Wi-Fi"},
                    "interfaces": {"Ethernet 5": {"type": "ethernet", "speed_mbps": 1000},
                                   "Wi-Fi": {"type": "wifi", "speed_mbps": 866, "wifi": {"ssid": "CORP"}}}}


def test_the_server_keeps_only_clean_values():
    raw = {"server": "Wi-Fi", "peers": {"B": "Wi-Fi", "C": 3, "D" * 300: "x"},
           "interfaces": {"Wi-Fi": {"type": "wifi", "speed_mbps": "fast", "wifi": {
               "ssid": "CORP\n<script>", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58, "signal_pct": 140,
               "rx_rate_mbps": 866.7, "tx_rate_mbps": float("nan"), "channel": 36, "band": "5 GHz",
               "standard": "802.11ac", "extra": 1}},
               "eth0": {"type": "teleport"}, "x" * 100: {"type": "ethernet"}}}
    clean = sl.clean(raw)
    assert clean["server"] == "Wi-Fi"
    assert clean["peers"] == {"B": "Wi-Fi"}
    wifi = clean["interfaces"]["Wi-Fi"]
    assert wifi["type"] == "wifi" and wifi["speed_mbps"] is None
    assert wifi["wifi"] == {"ssid": "CORP <script>", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58,
                            "signal_pct": 100, "rx_rate_mbps": 866.7, "tx_rate_mbps": None, "channel": 36,
                            "band": "5 GHz", "standard": "802.11ac"}
    assert clean["interfaces"]["eth0"]["type"] == "other"
    assert len(clean["interfaces"]) == 2
    assert sl.clean("nope") is None and sl.clean(None) is None


def test_collecting_on_this_host_never_raises():
    link = sl.collect({"CLIENT": {"SERVER": "127.0.0.1"}, "CONNECTORS": {}})
    assert isinstance(link, dict) and set(link) == {"server", "peers", "interfaces"}


LINK = {"server": "Wi-Fi", "peers": {"B": "Wi-Fi", "C": "Ethernet 5"},
        "interfaces": {"Wi-Fi": {"type": "wifi", "speed_mbps": 866, "wifi": {
            "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58, "signal_pct": 84, "rx_rate_mbps": 866.7,
            "tx_rate_mbps": 585.1, "channel": 36, "band": "5 GHz", "standard": "802.11ac"}},
            "Ethernet 5": {"type": "ethernet", "speed_mbps": 1000}}}


def test_the_probe_sends_its_link_with_the_load_of_its_host_every_30_s(monkeypatch):
    import pytest
    pytest.importorskip("psutil")
    from types import SimpleNamespace
    import psutil
    from lib import st_system_stats as ss
    monkeypatch.setattr(psutil, "cpu_times_percent", lambda **k: [SimpleNamespace(_asdict=lambda: {"idle": 80.0})])
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(_asdict=lambda: {"available": 25, "total": 100}))
    monkeypatch.setattr(ss, "choose_interface", lambda client: None)
    calls = []
    monkeypatch.setattr(sl, "collect", lambda config: calls.append(config) or LINK)
    config = {"CLIENT": {"SERVER": "192.0.2.1"}, "CONNECTORS": {}}
    stats = ss.system_stats(config)
    stats._update_link(now=1000.0)
    stats._update_link(now=1000.0 + sl.COLLECT_EVERY_S - 1)
    assert len(calls) == 1 and calls[0] is config  # la configuration en service : ses connecteurs à jour
    stats._update_link(now=1000.0 + sl.COLLECT_EVERY_S + 1)
    assert len(calls) == 2
    assert stats.as_dict()["link"] == LINK


def test_the_server_keeps_the_link_with_the_load_and_publishes_it():
    import pytest
    from types import SimpleNamespace
    from lib import st_host_stats as hs
    from lib.st_global import missing_server_parts
    if missing_server_parts():  # paquets du serveur : image du lab ; une vraie erreur d'import de lib.webui échoue
        pytest.skip("paquets du serveur absents : " + ", ".join(missing_server_parts()))
    from lib.webui import st_status
    obj = SimpleNamespace(status="CONNECTED")
    hs.record(obj, {"timestamp": "x", "mem_pct_free": 50, "cpu_pct_usage": 10, "if_pct_usage_rx": 0,
                    "if_pct_usage_tx": 0, "link": LINK})
    host = hs.latest(obj)
    assert host["link"]["peers"] == {"B": "Wi-Fi", "C": "Ethernet 5"}
    snap = {"version": "x", "clients": [{"uid": "W1", "status": "CONNECTED", "host": host, "listeners": 0,
                                         "connectors": 0, "metrics_buffer": None}],
            "mesh_groups_summary": {"enabled": 0, "disabled": 0}, "databases": [], "threads": [], "queue_length": 0}
    import unittest.mock as um
    with um.patch.object(st_status, "snapshot", lambda state: snap):
        text = st_status.metrics({})
    assert 'syntraf_client_interface_info{client="W1",interface="Wi-Fi",type="wifi"} 1' in text
    assert 'syntraf_client_peer_interface_info{client="W1",peer="B",interface="Wi-Fi",type="wifi"} 1' in text
    assert 'syntraf_client_peer_interface_info{client="W1",peer="server",interface="Wi-Fi",type="wifi"} 1' in text
    wifi = 'client="W1",interface="Wi-Fi",ssid="CORP",bssid="3c:37:86:aa:bb:cc",channel="36",band="5 GHz"'
    assert f"syntraf_client_wifi_signal_dbm{{{wifi}}} -58" in text
    assert f"syntraf_client_wifi_signal_percent{{{wifi}}} 84" in text
    assert f"syntraf_client_wifi_rx_rate_mbps{{{wifi}}} 866.7" in text
    assert f"syntraf_client_wifi_tx_rate_mbps{{{wifi}}} 585.1" in text


# ------------------------------------------------------------------ icône Wi-Fi (résumé pour l'interface web)

def _link(**interfaces):
    return {"server": None, "peers": {}, "interfaces": interfaces}


WIFI = {"ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58}


def test_wifi_summary_is_none_without_a_link_or_without_wifi():
    assert sl.wifi_summary(None) is None
    assert sl.wifi_summary({}) is None
    assert sl.wifi_summary(_link(**{"Ethernet": {"type": "ethernet", "speed_mbps": 1000}})) is None


def test_wifi_summary_names_the_wifi_interface_its_network_and_signal():
    link = _link(**{"Ethernet": {"type": "ethernet", "speed_mbps": 1000},
                    "Wi-Fi": {"type": "wifi", "speed_mbps": 866, "wifi": WIFI}})
    assert sl.wifi_summary(link) == {"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc",
                                     "signal_dbm": -58, "weak": False}


def test_wifi_summary_flags_a_weak_signal_below_minus_70_dbm():
    link = _link(**{"Wi-Fi": {"type": "wifi", "wifi": dict(WIFI, signal_dbm=-75)}})
    assert sl.wifi_summary(link)["weak"] is True
    link = _link(**{"Wi-Fi": {"type": "wifi", "wifi": dict(WIFI, signal_dbm=-70)}})
    assert sl.wifi_summary(link)["weak"] is False


def test_wifi_summary_without_association_details_still_says_wifi():
    """Windows 11 masque le SSID à un service sans accès à la localisation ; le bloc peut manquer."""
    assert sl.wifi_summary(_link(**{"WLAN": {"type": "wifi"}})) == {
        "interfaces": ["WLAN"], "ssid": None, "bssid": None, "signal_dbm": None, "weak": False}


def test_wifi_summary_with_two_wifi_cards_reports_the_worst_signal():
    link = _link(**{"W1": {"type": "wifi", "wifi": dict(WIFI, ssid="A", signal_dbm=-60)},
                    "W2": {"type": "wifi", "wifi": dict(WIFI, ssid="B", signal_dbm=-80)}})
    s = sl.wifi_summary(link)
    assert s["interfaces"] == ["W1", "W2"] and s["ssid"] == "B" and s["signal_dbm"] == -80 and s["weak"] is True


def test_wifi_summary_never_raises_on_garbage():
    for junk in ("x", 3, {"interfaces": "x"}, {"interfaces": {"W": None}}, {"interfaces": {"W": {"type": "wifi", "wifi": "x"}}}):
        sl.wifi_summary(junk)
