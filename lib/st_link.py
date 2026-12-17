"""Interface utilisée par les mesures d'une sonde, et son Wi-Fi.

Une perte qui ne touche qu'une sonde s'explique souvent par son lien : un portable passé du câble au Wi-Fi, un signal
faible, un changement de borne (BSSID), un VPN. La sonde dit, toutes les COLLECT_EVERY_S, par quelle interface
partent ses paquets vers chaque pair (route du système : connect() UDP, aucun paquet envoyé) et vers le serveur, et
ce qu'est chaque interface : type (ethernet, wifi, vpn, cellular, other), débit, et pour le Wi-Fi SSID, BSSID,
signal, débits, norme, canal et bande.

- Windows : GetAdaptersAddresses (type de carte, nom) et l'API WLAN (wlanapi.dll), par ctypes : rien ne dépend de la
  langue du système (netsh wlan, lui, traduit ses libellés). Windows 11 peut masquer le SSID et le BSSID à un service
  sans accès à la localisation : le signal et les débits restent.
- Linux : /sys/class/net/<if> (type, sans fil, carte physique) et « iw dev <if> link » s'il est installé.

Transport : champ « link » du message SAVE_STATS_METRIC (un serveur plus ancien l'ignore). Le serveur nettoie (clean)
et garde la dernière valeur avec la charge du poste (lib/st_host_stats.py) ; /metrics la publie (historisée par
VictoriaMetrics). Bibliothèque standard (psutil pour les adresses et le débit des cartes, s'il est là).
"""
import ipaddress
import math
import os
import re
import socket
import subprocess
import sys

COLLECT_EVERY_S = 30
TYPES = ("ethernet", "wifi", "vpn", "cellular", "other")
VPN_WORDS = ("vpn", "pangp", "globalprotect", "anyconnect", "fortinet", "forticlient", "openvpn", "wireguard", "tap-",
             "tap ", "tunnel", "zerotier", "tailscale", "juniper", "pulse secure", "checkpoint", "sonicwall", "zscaler",
             "netskope", "wintun")
VPN_NAMES = ("tun", "tap", "wg", "ppp", "ipsec", "vti", "tailscale", "zt", "nordlynx", "utun", "gpd", "cscotun")
MAX_INTERFACES, MAX_PEERS, MAX_NAME = 16, 1024, 64
WEAK_SIGNAL_DBM = -70  # signal faible : diagnostic, icône Wi-Fi
# Norme Wi-Fi d'après DOT11_PHY_TYPE (Windows)
PHY = {4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "802.11n", 8: "802.11ac", 9: "802.11ad", 10: "802.11ax",
       11: "802.11be"}


# ------------------------------------------------------------------------------------------ fonctions pures

def channel_of(freq_mhz):
    """(canal, bande) d'une fréquence en MHz ; (None, None) si inconnue."""
    try:
        f = int(round(float(freq_mhz)))
    except (TypeError, ValueError):
        return None, None
    if f == 2484:
        return 14, "2.4 GHz"
    if 2400 <= f < 2500:
        return (f - 2407) // 5, "2.4 GHz"
    if 5925 < f <= 7125:
        return (f - 5950) // 5, "6 GHz"
    if 4900 <= f <= 5925:
        return (f - 5000) // 5, "5 GHz"
    return None, None


def _band_of_channel(channel):
    if channel is None:
        return None
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    return None  # les canaux 6 GHz reprennent les numéros 1 à 233 : indiscernables par le numéro seul


def parse_iw_link(text):
    """Sortie de « iw dev <if> link » : {ssid, bssid, signal_dbm, rx_rate_mbps, tx_rate_mbps, channel, band} ; None
    si l'interface n'est pas associée."""
    m = re.search(r"Connected to ([0-9a-fA-F:]{17})", text or "")
    if not m:
        return None

    def field(pattern, cast=float):
        f = re.search(pattern, text, re.MULTILINE)
        try:
            return cast(f.group(1)) if f else None
        except ValueError:
            return None
    ssid = re.search(r"^\s*SSID: (.*)$", text, re.MULTILINE)
    channel, band = channel_of(field(r"^\s*freq: ([\d.]+)"))
    return {"ssid": ssid.group(1).strip() if ssid else None, "bssid": m.group(1).lower(),
            "signal_dbm": field(r"^\s*signal: (-?\d+)", int),
            "rx_rate_mbps": field(r"^\s*rx bitrate: ([\d.]+) MBit/s"),
            "tx_rate_mbps": field(r"^\s*tx bitrate: ([\d.]+) MBit/s"), "channel": channel, "band": band}


def windows_type(if_type, description):
    """Type d'une carte Windows d'après IfType (IANA) et sa description (un VPN se présente souvent en Ethernet)."""
    d = str(description or "").lower()
    if if_type == 71:
        return "wifi"
    if if_type in (243, 244):
        return "cellular"
    if if_type in (23, 53, 131) or (if_type == 6 and any(w in d for w in VPN_WORDS)):
        return "vpn"
    if if_type == 6:
        return "ethernet"
    return "other"


def linux_type(name, wireless, arp_type, physical):
    """Type d'une interface Linux : sans fil, nom de tunnel connu, type ARP (65534 aucun, 512 PPP, 768/776 tunnels),
    carte physique (un « eth0 » de conteneur n'en est pas une)."""
    n = str(name or "").lower()
    if wireless:
        return "wifi"
    if n.startswith(("wwan", "rmnet")):
        return "cellular"
    if n.startswith(VPN_NAMES) or arp_type in (65534, 512, 768, 776, 778):
        return "vpn"
    if arp_type == 1 and physical:
        return "ethernet"
    return "other"


def windows_wifi(ssid, bssid, quality, rx_kbps, tx_kbps, phy, channel, rssi):
    """Association Wi-Fi lue par l'API WLAN. Signal : RSSI s'il est donné, sinon estimé de la qualité (0 à 100 %,
    échelle linéaire de -100 à -50 dBm, celle de Windows)."""
    name = bytes(ssid or b"").decode("utf-8", "replace") or None
    mac = bytes(bssid or b"")
    return {"ssid": name, "bssid": ":".join(f"{b:02x}" for b in mac) if any(mac) else None,
            "signal_pct": quality, "signal_dbm": rssi if rssi is not None else int(quality / 2 - 100),
            "rx_rate_mbps": round(rx_kbps / 1000, 1) if rx_kbps else None,
            "tx_rate_mbps": round(tx_kbps / 1000, 1) if tx_kbps else None,
            "standard": PHY.get(phy), "channel": channel, "band": _band_of_channel(channel)}


def collect(config, route=None, interface_of=None, describe=None):
    """{server, peers: {uid: interface}, interfaces: {nom: {type, speed_mbps, wifi?}}} : par où partent les paquets
    vers le serveur et vers chaque pair (connecteurs), et ce que sont ces interfaces. Ne lève jamais."""
    route = route or local_address_towards
    interface_of = interface_of or _interface_of
    describe = describe or describe_interface
    out = {"server": None, "peers": {}, "interfaces": {}}
    names = {}

    def via(address):
        if not address or address == "0.0.0.0":
            return None
        if address not in names:
            try:
                local = route(address)
                names[address] = interface_of(local) if local else None
            except Exception:  # noqa: BLE001 - une indication, jamais une panne de la sonde
                names[address] = None
        return names[address]
    try:
        out["server"] = via((config.get("CLIENT") or {}).get("SERVER"))
        for c in list((config.get("CONNECTORS") or {}).values()):
            peer, name = c.get("UID_SERVER"), via(c.get("DESTINATION_ADDRESS"))
            if peer and name:
                out["peers"][peer] = name
        for name in sorted({out["server"], *out["peers"].values()} - {None}):
            try:
                out["interfaces"][name] = describe(name) or {"type": "other", "speed_mbps": None}
            except Exception:  # noqa: BLE001
                out["interfaces"][name] = {"type": "other", "speed_mbps": None}
    except Exception:  # noqa: BLE001
        pass
    return out


# ----------------------------------------------------------------------------------------- côté serveur

def _text(value, limit=MAX_NAME):
    if not isinstance(value, str) or not value:
        return None
    return re.sub(r"[\x00-\x1f\x7f]+", " ", value)[:limit]


def _number(value, low=None, high=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    if low is not None:
        value = max(low, value)
    if high is not None:
        value = min(high, value)
    return value


def _clean_wifi(w):
    if not isinstance(w, dict):
        return None
    bssid = w.get("bssid")
    channel = w.get("channel")
    return {"ssid": _text(w.get("ssid"), 32),
            "bssid": bssid.lower() if isinstance(bssid, str) and re.fullmatch(r"[0-9a-fA-F:]{17}", bssid) else None,
            "signal_dbm": _number(w.get("signal_dbm"), -120, 0), "signal_pct": _number(w.get("signal_pct"), 0, 100),
            "rx_rate_mbps": _number(w.get("rx_rate_mbps"), 0, 100000),
            "tx_rate_mbps": _number(w.get("tx_rate_mbps"), 0, 100000),
            "channel": channel if isinstance(channel, int) and not isinstance(channel, bool) and 0 < channel < 256
            else None,
            "band": w.get("band") if w.get("band") in ("2.4 GHz", "5 GHz", "6 GHz") else None,
            "standard": w.get("standard") if w.get("standard") in PHY.values() else None}


def clean(link):
    """Ce que le serveur garde d'un champ « link » reçu d'une sonde (bornes, types, textes nettoyés) ; None si
    absent ou illisible."""
    if not isinstance(link, dict):
        return None
    interfaces = {}
    for name, info in list((link.get("interfaces") or {}).items())[:MAX_INTERFACES]:
        name = _text(name, MAX_NAME + 1)
        if not name or len(name) > MAX_NAME or not isinstance(info, dict):
            continue
        entry = {"type": info.get("type") if info.get("type") in TYPES else "other",
                 "speed_mbps": _number(info.get("speed_mbps"), 0, 1e7)}
        wifi = _clean_wifi(info.get("wifi"))
        if wifi:
            entry["wifi"] = wifi
        interfaces[name] = entry
    peers = {}
    for peer, name in list((link.get("peers") or {}).items())[:MAX_PEERS]:
        if isinstance(peer, str) and 0 < len(peer) <= MAX_NAME and isinstance(name, str) and name in interfaces:
            peers[peer] = name
    server = link.get("server")
    return {"server": server if isinstance(server, str) and server in interfaces else None, "peers": peers,
            "interfaces": interfaces}


def wifi_summary(link):
    """Résumé pour l'icône Wi-Fi des pages web : None si aucune interface utilisée (vers le serveur ou un pair)
    n'est en Wi-Fi ; sinon {interfaces, ssid, bssid, signal_dbm, weak}. Plusieurs cartes Wi-Fi : celle au pire
    signal (ce qui explique le mieux une perte). Ne lève jamais."""
    try:
        interfaces = link.get("interfaces") if isinstance(link, dict) else None
        wifi = sorted(name for name, i in (interfaces or {}).items() if isinstance(i, dict) and i.get("type") == "wifi")
    except (AttributeError, TypeError):
        return None
    if not wifi:
        return None

    def details(name):
        w = interfaces[name].get("wifi")
        return w if isinstance(w, dict) else {}

    def signal(name):
        value = _number(details(name).get("signal_dbm"))
        return float("inf") if value is None else value
    worst = details(min(wifi, key=signal))
    dbm = _number(worst.get("signal_dbm"))
    return {"interfaces": wifi, "ssid": _text(worst.get("ssid"), 32), "bssid": _text(worst.get("bssid"), 17),
            "signal_dbm": dbm, "weak": dbm is not None and dbm < WEAK_SIGNAL_DBM}


# --------------------------------------------------------------------------------------- côté sonde (système)

def local_address_towards(host):
    """Adresse locale par laquelle partent les paquets vers host (aucun paquet envoyé), ou None."""
    try:
        ipaddress.ip_address(host)
        address = host
    except ValueError:
        address = socket.gethostbyname(host)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((address, 9))
        return s.getsockname()[0]


def _interface_of(address):
    import psutil
    for name, entries in psutil.net_if_addrs().items():
        if any(getattr(e, "address", None) == address for e in entries):
            return name
    return None


def _speed(name):
    try:
        import psutil
        return psutil.net_if_stats()[name].speed or None
    except Exception:  # noqa: BLE001
        return None


def describe_interface(name):
    if sys.platform == "win32":
        return _describe_windows(name)
    return _describe_linux(name)


def _read(path):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def _describe_linux(name):
    base = f"/sys/class/net/{name}"
    wireless = os.path.isdir(f"{base}/wireless") or os.path.exists(f"{base}/phy80211")
    try:
        arp_type = int(_read(f"{base}/type") or -1)
    except ValueError:
        arp_type = -1
    kind = linux_type(name, wireless, arp_type, os.path.exists(f"{base}/device"))
    out = {"type": kind, "speed_mbps": _speed(name)}
    if kind == "wifi":
        try:
            r = subprocess.run(["iw", "dev", name, "link"], capture_output=True, timeout=5,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            wifi = parse_iw_link(r.stdout.decode("utf-8", "replace"))
            if wifi:
                out["wifi"] = wifi
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def _describe_windows(name):
    adapter = _windows_adapters().get(name)
    if adapter is None:
        return {"type": "other", "speed_mbps": _speed(name)}
    kind = windows_type(adapter["if_type"], adapter["description"])
    out = {"type": kind, "speed_mbps": _speed(name)}
    if kind == "wifi":
        wifi = _windows_wlan().get(adapter["guid"])
        if wifi:
            out["wifi"] = wifi
    return out


def _windows_adapters():
    """{nom (FriendlyName, celui de psutil): {if_type, description, guid}} par GetAdaptersAddresses."""
    import ctypes
    from ctypes import POINTER, Structure, byref, c_char_p, c_int, c_ubyte, c_ulong, c_ulonglong, c_void_p, c_wchar_p

    class ADAPTER(Structure):
        pass
    ADAPTER._fields_ = [("Length", c_ulong), ("IfIndex", c_ulong), ("Next", POINTER(ADAPTER)),
                        ("AdapterName", c_char_p), ("FirstUnicastAddress", c_void_p),
                        ("FirstAnycastAddress", c_void_p), ("FirstMulticastAddress", c_void_p),
                        ("FirstDnsServerAddress", c_void_p), ("DnsSuffix", c_wchar_p), ("Description", c_wchar_p),
                        ("FriendlyName", c_wchar_p), ("PhysicalAddress", c_ubyte * 8),
                        ("PhysicalAddressLength", c_ulong), ("Flags", c_ulong), ("Mtu", c_ulong),
                        ("IfType", c_ulong), ("OperStatus", c_int), ("Ipv6IfIndex", c_ulong),
                        ("ZoneIndices", c_ulong * 16), ("FirstPrefix", c_void_p),
                        ("TransmitLinkSpeed", c_ulonglong), ("ReceiveLinkSpeed", c_ulonglong)]
    get = ctypes.windll.iphlpapi.GetAdaptersAddresses
    size = c_ulong(16384)
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value)
        rc = get(2, 0x2 | 0x4 | 0x8, None, buf, byref(size))  # AF_INET ; sans anycast, multicast, DNS
        if rc != 111:  # ERROR_BUFFER_OVERFLOW : size donne la taille utile
            break
    if rc != 0:
        return {}
    out = {}
    p = ctypes.cast(buf, POINTER(ADAPTER))
    while p:
        a = p.contents
        if a.FriendlyName:
            out[a.FriendlyName] = {"if_type": a.IfType, "description": a.Description or "",
                                   "guid": (a.AdapterName or b"").decode("ascii", "replace").upper()}
        p = a.Next
    return out


def _windows_wlan():
    """{GUID de la carte (« {…} »): association Wi-Fi} des cartes associées, par l'API WLAN."""
    import ctypes
    from ctypes import POINTER, Structure, byref, c_int, c_long, c_ubyte, c_ulong, c_ushort, c_void_p, c_wchar

    class GUID(Structure):
        _fields_ = [("Data1", c_ulong), ("Data2", c_ushort), ("Data3", c_ushort), ("Data4", c_ubyte * 8)]

    class INFO(Structure):
        _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", c_wchar * 256), ("isState", c_int)]

    class INFO_LIST(Structure):
        _fields_ = [("dwNumberOfItems", c_ulong), ("dwIndex", c_ulong), ("InterfaceInfo", INFO * 1)]

    class SSID(Structure):
        _fields_ = [("uSSIDLength", c_ulong), ("ucSSID", c_ubyte * 32)]

    class ASSOCIATION(Structure):
        _fields_ = [("dot11Ssid", SSID), ("dot11BssType", c_int), ("dot11Bssid", c_ubyte * 6),
                    ("dot11PhyType", c_int), ("uDot11PhyIndex", c_ulong), ("wlanSignalQuality", c_ulong),
                    ("ulRxRate", c_ulong), ("ulTxRate", c_ulong)]

    class SECURITY(Structure):
        _fields_ = [("bSecurityEnabled", c_int), ("bOneXEnabled", c_int), ("dot11AuthAlgorithm", c_int),
                    ("dot11CipherAlgorithm", c_int)]

    class CONNECTION(Structure):
        _fields_ = [("isState", c_int), ("wlanConnectionMode", c_int), ("strProfileName", c_wchar * 256),
                    ("wlanAssociationAttributes", ASSOCIATION), ("wlanSecurityAttributes", SECURITY)]
    try:
        api = ctypes.windll.wlanapi
    except OSError:
        return {}  # service WLAN absent (serveur sans Wi-Fi)
    handle, version = c_void_p(), c_ulong()
    if api.WlanOpenHandle(2, None, byref(version), byref(handle)) != 0:
        return {}
    out = {}
    try:
        lst = POINTER(INFO_LIST)()
        if api.WlanEnumInterfaces(handle, None, byref(lst)) != 0:
            return {}
        try:
            items = ctypes.cast(ctypes.addressof(lst.contents.InterfaceInfo), POINTER(INFO))
            for i in range(lst.contents.dwNumberOfItems):
                info = items[i]
                if info.isState != 1:  # wlan_interface_state_connected
                    continue
                g = info.InterfaceGuid
                guid = (f"{{{g.Data1:08X}-{g.Data2:04X}-{g.Data3:04X}-{g.Data4[0]:02X}{g.Data4[1]:02X}-"
                        + "".join(f"{b:02X}" for b in g.Data4[2:]) + "}")

                def query(opcode, kind):
                    size, data = c_ulong(), c_void_p()
                    if api.WlanQueryInterface(handle, byref(g), opcode, None, byref(size), byref(data), None) != 0:
                        return None, None
                    return ctypes.cast(data, POINTER(kind)).contents, data
                conn, mem = query(7, CONNECTION)  # wlan_intf_opcode_current_connection
                if conn is None:
                    continue
                a = conn.wlanAssociationAttributes
                ssid = bytes(a.dot11Ssid.ucSSID[:min(a.dot11Ssid.uSSIDLength, 32)])
                values = dict(ssid=ssid, bssid=bytes(a.dot11Bssid), quality=int(a.wlanSignalQuality),
                              rx_kbps=int(a.ulRxRate), tx_kbps=int(a.ulTxRate), phy=int(a.dot11PhyType))
                api.WlanFreeMemory(mem)
                ch, mem = query(8, c_ulong)  # wlan_intf_opcode_channel_number
                values["channel"] = int(ch.value) if ch is not None else None
                if mem:
                    api.WlanFreeMemory(mem)
                rssi, mem = query(0x10000102, c_long)  # wlan_intf_opcode_rssi
                values["rssi"] = int(rssi.value) if rssi is not None and -120 <= rssi.value < 0 else None
                if mem:
                    api.WlanFreeMemory(mem)
                out[guid] = windows_wifi(**values)
        finally:
            api.WlanFreeMemory(lst)
    finally:
        api.WlanCloseHandle(handle, None)
    return out
