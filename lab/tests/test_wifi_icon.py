"""Icône Wi-Fi à côté du nom d'une sonde (accueil, Configuration › Clients, carte en direct) : résumé du serveur
(lib/st_link.wifi_summary) dessiné par st.wifiIcon (st_app.js) ; sur la carte, « 📶 » dans l'étiquette du nœud.
Les fonctions sont exécutées par node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[2] / "lib" / "webui"
APP = WEB / "static" / "js" / "st_app.js"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node absent")


def _function(path, name, indent=""):
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(rf"^{indent}function {name}\(.*?^{indent}}}\n", text, re.S | re.M)
    assert m, f"{name} absent de {path.name}"
    return m.group(0)


def node(code):
    out = subprocess.run(["node", "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def icon(wifi):
    code = _function(APP, "esc", "    ") + _function(APP, "wifiIcon", "    ")
    return node(code + f"process.stdout.write(JSON.stringify(wifiIcon({json.dumps(wifi)})));")


WIFI = {"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc", "signal_dbm": -58, "weak": False}


@needs_node
def test_no_icon_without_wifi():
    assert icon(None) == ""


@needs_node
def test_the_icon_names_the_interface_the_network_the_signal_and_the_access_point():
    html = icon(WIFI)
    assert "fa-wifi" in html and "text-info" in html and "text-warning" not in html
    assert 'title="Wi-Fi on Wi-Fi, SSID CORP, signal -58 dBm, access point 3c:37:86:aa:bb:cc"' in html


@needs_node
def test_a_weak_signal_turns_the_icon_orange_and_says_so():
    html = icon(dict(WIFI, signal_dbm=-75, weak=True))
    assert "text-warning" in html and 'title="Weak Wi-Fi signal on Wi-Fi, SSID CORP, signal -75 dBm' in html


@needs_node
def test_hidden_details_read_unknown_not_null():
    html = icon({"interfaces": ["WLAN"], "ssid": None, "bssid": None, "signal_dbm": None, "weak": False})
    assert 'title="Wi-Fi on WLAN, SSID unknown, signal unknown, access point unknown"' in html
    assert "null" not in html and "undefined" not in html


@needs_node
def test_a_hostile_network_name_is_escaped():
    html = icon(dict(WIFI, ssid='"><script>x</script>', interfaces=["<b>"]))
    assert "<script>" not in html and "<b>" not in html and "&quot;&gt;&lt;script&gt;" in html


@needs_node
def test_the_map_label_carries_the_wifi_sign():
    code = ('const el = () => ({checked: false}); const hostLines = () => [];\n'
            + _function(WEB / "templates" / "live_map.html", "nodeLabel"))
    labels = node(code + """process.stdout.write(JSON.stringify([
        nodeLabel({id: "A", wifi: null}), nodeLabel({id: "B", wifi: {weak: false}}),
        nodeLabel({id: "C", wifi: {weak: true}, behind_nat: true})]));""")
    assert labels == ["A", "B 📶", "C (NAT) 📶⚠"]


def test_each_page_draws_the_icon_next_to_the_probe_name():
    home = (WEB / "templates" / "home.html").read_text(encoding="utf-8")
    clients = (WEB / "templates" / "client_config.html").read_text(encoding="utf-8")
    live = (WEB / "templates" / "live_map.html").read_text(encoding="utf-8")
    assert "st.wifiIcon(c.wifi)" in home
    assert "st.wifiIcon(row.WIFI)" in clients
    assert "📶 Wi-Fi" in live  # légende de la carte
    assert re.search(r"window\.st = \{[^}]*\bwifiIcon\b", APP.read_text(encoding="utf-8"))
