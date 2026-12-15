"""Pertes dans la pile locale du poste (lib/st_local_loss.py).

Une perte mesurée entre deux sondes peut avoir lieu dans le poste qui reçoit (carte, file du noyau, tampon de la
socket UDP d'iperf3) ou qui émet. La sonde relève ces compteurs, le serveur en garde 15 min et dit, au diagnostic, ce
que le poste a jeté lui-même sur les 10 dernières minutes."""
import collections
import sys
from types import SimpleNamespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_local_loss as ll  # noqa: E402

SNMP = """Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 1000
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: 12345 10 7 5000 5 1 0 0 0
UdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
UdpLite: 0 0 99 0 99 99 0 0 0
"""

SOFTNET = """0000a2b1 00000002 00000005 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
0000f000 0000000a 00000001 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000001
"""

PROC_UDP = """   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  123: 00000000:1451 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12345 2 0000000000000000 7
  124: 0A01A8C0:1452 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12346 2 0000000000000000 0
  125: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12347 2 0000000000000000 40
  126: 0100007F:1451 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12348 2 0000000000000000 3
"""


# ------------------------------------------------------------------------------------------- lecture (sonde)

def test_snmp_udp_counters_are_read_from_the_udp_line_only():
    assert ll.parse_snmp_udp(SNMP) == {"udp_in_errors": 7, "udp_rcvbuf_errors": 5, "udp_sndbuf_errors": 1,
                                       "udp_in_datagrams": 12345}


def test_snmp_without_the_udp_lines_gives_nothing():
    assert ll.parse_snmp_udp("Ip: a b\nIp: 1 2\n") == {}
    assert ll.parse_snmp_udp("Udp: InErrors\nUdp: x\n") == {}


def test_softnet_sums_dropped_and_squeezed_over_all_cpus():
    assert ll.parse_softnet(SOFTNET) == {"softnet_dropped": 12, "softnet_squeezed": 6}


def test_softnet_ignores_malformed_lines():
    assert ll.parse_softnet("zz\n00000001 00000002 00000003\n") == {"softnet_dropped": 2, "softnet_squeezed": 3}


def test_socket_drops_are_summed_per_local_port():
    # deux sockets sur le port 5201 (0x1451) : une liée à toutes les adresses, une à la boucle locale
    assert ll.parse_proc_net_udp(PROC_UDP) == {5201: 10, 5202: 0, 53: 40}


def test_socket_drops_of_a_truncated_table_are_skipped():
    assert ll.parse_proc_net_udp("header\n  1: 00000000:1451 00000000:0000 07\n") == {}


# ------------------------------------------------------------------------------------------ cumul (sonde)

def test_the_first_reading_is_only_a_baseline():
    m = ll.Meter()
    m.update({"udp_rcvbuf_errors": 100}, {5201: 40})
    assert m.totals == {"udp_rcvbuf_errors": 0}
    assert m.ports == {5201: 0}


def test_increases_accumulate_and_a_counter_that_goes_back_restarts_from_its_value():
    m = ll.Meter()
    m.update({"udp_rcvbuf_errors": 100}, {5201: 40})
    m.update({"udp_rcvbuf_errors": 103}, {5201: 45})
    m.update({"udp_rcvbuf_errors": 104}, {5201: 2})  # socket rouverte (iperf3 relancé) : 2 pertes depuis
    assert m.totals == {"udp_rcvbuf_errors": 4}
    assert m.ports == {5201: 7}


def test_a_port_that_is_no_longer_listened_is_forgotten():
    m = ll.Meter()
    m.update({}, {5201: 1, 5202: 1})
    m.update({}, {5201: 3})
    assert m.ports == {5201: 2}


def test_a_counter_missing_once_keeps_its_total():
    m = ll.Meter()
    m.update({"softnet_dropped": 1}, {})
    m.update({"softnet_dropped": 4}, {})
    m.update({}, {})
    assert m.totals == {"softnet_dropped": 3}


def test_listener_ports_come_from_the_probe_configuration():
    config = {"LISTENERS": {"a": {"PORT": "5201"}, "b": {"PORT": 5202}, "c": {"PORT": "x"}, "d": {}},
              "CONNECTORS": {"e": {"PORT": "6000"}}}
    assert ll.listener_ports(config) == {5201, 5202}
    assert ll.listener_ports({}) == set()


def test_app_counter_adds_what_iperf3_read_and_lost():
    a = ll.AppCounter()
    a.add(100, 3)
    a.add("50", "0")  # sortie texte d'iperf3 : des chaînes
    a.add(None, 1)
    a.add(5, 9)  # incohérent : ignoré
    assert a.snapshot() == {"app_received": 147, "app_lost": 3}


def test_save_to_server_feeds_the_app_counter(monkeypatch):
    from lib import st_influxdb
    seen = []
    monkeypatch.setattr(ll.APP, "add", lambda total, lost, peer=None: seen.append((total, lost, peer)))
    monkeypatch.setattr(st_influxdb, "generate_json", lambda *a, **k: {"measurement": "SYNTRAF"})
    st_influxdb.save_to_server(["A", "B", None, 0, 1, 0, 0], {}, "LISTENERS", "k", 2, 10, {})
    assert seen == [(10, 2, "A")]  # A : CLIENT, le pair qui émet


def test_collect_never_raises_and_says_its_os(monkeypatch):
    monkeypatch.setattr(ll, "read_counters", lambda nic, ports: (_ for _ in ()).throw(OSError("boom")))
    c = ll.Collector()
    out = c.collect({"LISTENERS": {}}, nic="eth0")
    assert out["os"] in ("linux", "windows", "other")
    assert out["totals"] == {} and out["ports"] == {}


def test_collect_reports_cumulated_values(monkeypatch):
    readings = iter([({"udp_rcvbuf_errors": 10}, {5201: 0}, {"rcvbuf_max": 212992, "rcvbuf_default": 212992}),
                     ({"udp_rcvbuf_errors": 12}, {5201: 3}, {"rcvbuf_max": 212992, "rcvbuf_default": 212992})])
    monkeypatch.setattr(ll, "read_counters", lambda nic, ports: next(readings))
    c = ll.Collector()
    c.collect({"LISTENERS": {"a": {"PORT": 5201}}}, nic=None)
    out = c.collect({"LISTENERS": {"a": {"PORT": 5201}}}, nic=None)
    assert out["totals"] == {"udp_rcvbuf_errors": 2}
    assert out["ports"] == {"5201": 3}
    assert out["rcvbuf_max"] == 212992


# ------------------------------------------------------------------------------------------- serveur

def test_clean_keeps_known_counters_and_valid_ports_only():
    raw = {"os": "linux", "totals": {"udp_rcvbuf_errors": 3, "bogus": 1, "nic_rx_dropped": -1, "softnet_dropped": True,
                                     "nic_rx_errors": 2.0},
           "ports": {"5201": 4, "70000": 1, "x": 2, "5202": "3"}, "rcvbuf_max": 212992, "rcvbuf_default": "no"}
    assert ll.clean(raw) == {"os": "linux", "totals": {"udp_rcvbuf_errors": 3, "nic_rx_errors": 2},
                             "ports": {"5201": 4}, "rcvbuf_max": 212992, "rcvbuf_default": None,
                             "sndbuf_max": None, "peer_lost": None}


def test_clean_refuses_anything_but_an_object():
    assert ll.clean(None) is None
    assert ll.clean([1]) is None
    assert ll.clean({"os": "beos", "totals": "x", "ports": []}) == {"os": "other", "totals": {}, "ports": {},
                                                                     "rcvbuf_max": None, "rcvbuf_default": None,
                                                                     "sndbuf_max": None, "peer_lost": None}


def test_clean_caps_the_number_of_ports():
    raw = {"os": "linux", "totals": {}, "ports": {str(p): 1 for p in range(1, 3000)}}
    assert len(ll.clean(raw)["ports"]) == ll.MAX_PORTS


class Probe:
    pass


def sample(rcvbuf=0, port=0, nic=0, os_="linux"):
    return {"os": os_, "totals": {"udp_rcvbuf_errors": rcvbuf, "nic_rx_dropped": nic}, "ports": {"5201": port},
            "rcvbuf_max": 212992, "rcvbuf_default": 212992}


def test_recent_sums_increases_over_the_window():
    p = Probe()
    for t, v in ((0, 0), (300, 2), (600, 5), (900, 9)):
        ll.record(p, sample(rcvbuf=v, port=v), now=1000 + t)
    r = ll.recent(p, now=1900, window_s=600)
    assert r["span_s"] == 600
    assert r["totals"]["udp_rcvbuf_errors"] == 7  # de t=300 (2) à t=900 (9)
    assert r["ports"] == {"5201": 7}
    assert r["os"] == "linux" and r["rcvbuf_max"] == 212992


def test_recent_counts_a_restarted_probe_from_its_new_value():
    p = Probe()
    for t, v in ((0, 50), (100, 60), (200, 3)):
        ll.record(p, sample(rcvbuf=v), now=1000 + t)
    assert ll.recent(p, now=1200, window_s=600)["totals"]["udp_rcvbuf_errors"] == 13


def test_history_is_trimmed_to_fifteen_minutes():
    p = Probe()
    for t in range(0, 2000, 100):
        ll.record(p, sample(), now=t)
    assert min(t for t, _ in p.local_loss_history) >= 1900 - ll.HISTORY_S


def test_recent_without_history_is_none():
    assert ll.recent(Probe(), now=1) is None
    p = Probe()
    ll.record(p, None, now=1)
    assert ll.recent(p, now=1) is None


def test_recent_with_a_single_sample_has_no_span():
    p = Probe()
    ll.record(p, sample(rcvbuf=4), now=10)
    r = ll.recent(p, now=10)
    assert r["span_s"] == 0 and r["totals"]["udp_rcvbuf_errors"] == 0


def test_history_is_a_bounded_deque():
    p = Probe()
    ll.record(p, sample(), now=1)
    assert isinstance(p.local_loss_history, collections.deque)
    assert p.local_loss_history.maxlen == ll.HISTORY_MAX


# ------------------------------------------------------------------------------------------- verdict

def win(lost=0, received=1000, delivered=1000, nic_err=0, tx=0, span=600):
    return {"os": "windows", "span_s": span, "ports": {}, "rcvbuf_max": None,
            "totals": {"app_lost": lost, "app_received": received, "udp_in_datagrams": delivered,
                       "nic_rx_errors": nic_err, "nic_tx_dropped": tx, "nic_tx_errors": 0, "nic_rx_dropped": 0,
                       "udp_in_errors": 0}}


def lin(sock=None, rcvbuf=0, softnet=0, nic_err=0, nic_drop=0, tx=0, lost=0, span=600):
    return {"os": "linux", "span_s": span, "ports": sock or {}, "rcvbuf_max": 212992,
            "totals": {"udp_rcvbuf_errors": rcvbuf, "softnet_dropped": softnet, "nic_rx_errors": nic_err,
                       "nic_rx_dropped": nic_drop, "nic_tx_dropped": tx, "udp_sndbuf_errors": 0, "app_lost": lost}}


def test_no_counters_is_information():
    status, detail, action = ll.assess(None, {})
    assert status == "info" and "no recent statistics" in detail and action is None


def test_too_short_a_history_is_information():
    status, detail, _ = ll.assess(lin(span=20), {})
    assert status == "info" and "20 s" in detail


def test_a_clean_linux_host_is_ok():
    status, detail, action = ll.assess(lin(), {})
    assert status == "ok" and action is None
    assert detail.startswith("Last 10 min: 0 datagrams dropped in the measurement sockets")


def test_socket_drops_name_the_peers_and_blame_the_buffer():
    status, detail, action = ll.assess(lin(sock={"5201": 7, "5202": 0}, rcvbuf=7, lost=9),
                                       {"5201": "W1", "5202": "W2"})
    assert status == "warn"
    assert "7 datagrams dropped in the measurement sockets (by peer: W1: 7)" in detail
    assert "iperf3 lost 9" in detail
    assert "UDP buffer" in action and "212992" in action


def test_rcvbuf_errors_of_other_programs_still_warn():
    status, _, action = ll.assess(lin(rcvbuf=3, lost=2), {})
    assert status == "warn" and "UDP buffer" in action
    assert ll.assess(lin(rcvbuf=3), {})[0] == "info"  # iperf3 n'a rien perdu : rien d'alarmant pour la mesure


def test_kernel_queue_drops_warn_with_their_action():
    status, _, action = ll.assess(lin(softnet=4), {})
    assert status == "warn" and "netdev_max_backlog" in action


def test_card_errors_warn_but_card_discards_only_inform():
    assert ll.assess(lin(nic_err=2), {})[0] == "warn"
    status, detail, action = ll.assess(lin(nic_drop=50), {})
    assert status == "info" and "50 card discards" in detail and action is None


def test_send_drops_warn():
    status, _, action = ll.assess(lin(tx=5), {})
    assert status == "warn" and "bandwidth" in action


def test_windows_bound_clears_the_host_when_losses_exceed_what_it_could_drop():
    # iperf3 a perdu 100 datagrammes ; UDP n'en a livré que 10 de plus que ce qu'iperf3 a lu : 90 au moins
    # ont été perdus avant le poste
    status, detail, action = ll.assess(win(lost=100, received=1000, delivered=1010), {})
    assert status == "ok" and action is None
    assert "iperf3 lost 100 datagrams, the host dropped at most 10 of them" in detail


def test_windows_cannot_exclude_the_host_when_the_bound_is_loose():
    status, _, action = ll.assess(win(lost=5, received=1000, delivered=1400), {})
    assert status == "info" and "self-test" in action


def test_windows_without_losses_is_ok():
    assert ll.assess(win(), {})[0] == "ok"


def test_windows_never_says_the_host_dropped_more_than_iperf3_lost():
    # sonde Windows réelle (2026-12-09) : « iperf3 lost 0 datagrams, the host dropped at most 246425 of them » ; le
    # compteur UDP couvre tout le poste (autres programmes) : la borne utile est au plus ce qu'iperf3 a perdu
    status, detail, _ = ll.assess(win(lost=0, received=1000, delivered=247425), {})
    assert status == "ok" and "iperf3 lost 0 datagrams, the host dropped at most 0 of them" in detail
    status, detail, action = ll.assess(win(lost=1612, received=1000, delivered=421961), {})
    assert status == "info" and "self-test" in action
    assert "iperf3 lost 1612 datagrams, the host dropped at most 1612 of them" in detail


def test_windows_bound_never_goes_below_zero():
    _, detail, _ = ll.assess(win(lost=3, received=1000, delivered=990), {})
    assert "at most 0 of them" in detail


# ------------------------------------------------------------------------------------- de bout en bout

def test_a_new_card_is_a_new_baseline(monkeypatch):
    reads = iter([{"nic_rx_errors": 500}, {"nic_rx_errors": 501}, {"nic_rx_errors": 3}, {"nic_rx_errors": 4}])
    monkeypatch.setattr(ll, "read_counters", lambda nic, ports: (next(reads), {}, {}))
    c = ll.Collector()
    c.collect({}, nic="eth0")
    c.collect({}, nic="eth0")
    c.collect({}, nic="wlan0")  # le portable passe au Wi-Fi : les 3 erreurs de wlan0 ne sont pas neuves
    out = c.collect({}, nic="wlan0")
    assert out["totals"]["nic_rx_errors"] == 2


def test_the_probe_sends_its_local_loss_with_its_load(monkeypatch):
    import psutil
    from types import SimpleNamespace
    from lib import st_system_stats as ss
    monkeypatch.setattr(ss.time, "sleep", lambda s: None)
    monkeypatch.setattr(psutil, "cpu_times_percent", lambda **k: [SimpleNamespace(_asdict=lambda: {"idle": 80.0})])
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(_asdict=lambda: {"available": 25, "total": 100}))
    monkeypatch.setattr(psutil, "net_io_counters", lambda **k: {"eth0": SimpleNamespace(bytes_recv=0, bytes_sent=0)})
    monkeypatch.setattr(psutil, "net_if_stats", lambda: {"eth0": SimpleNamespace(speed=1000)})
    monkeypatch.setattr(ss, "choose_interface", lambda client: "eth0")
    monkeypatch.setattr(ll, "read_counters", lambda nic, ports: ({"udp_rcvbuf_errors": 1}, {p: 0 for p in ports}, {}))
    stats = ss.system_stats({"CLIENT": {"SERVER": "192.0.2.1"}, "LISTENERS": {"a": {"PORT": 5201}}})
    stats.update_stats()
    sent = stats.as_dict()
    assert sent["local_loss"]["totals"] == {"udp_rcvbuf_errors": 0}
    assert sent["local_loss"]["ports"] == {"5201": 0}


def test_the_server_keeps_and_summarises_the_local_loss_of_a_probe():
    from types import SimpleNamespace
    from lib import st_host_stats as hs
    p = SimpleNamespace(status="CONNECTED")
    base = {"timestamp": "x", "mem_pct_free": 50, "cpu_pct_usage": 10, "if_pct_usage_rx": 0, "if_pct_usage_tx": 0}
    hs.record(p, dict(base, local_loss=sample(rcvbuf=1, port=1)), now=1000.0)
    hs.record(p, dict(base, local_loss=sample(rcvbuf=4, port=3)), now=1300.0)
    v = hs.latest(p, now=1301.0)
    assert v["local_loss"]["totals"]["udp_rcvbuf_errors"] == 3
    assert v["local_loss"]["ports"] == {"5201": 2}
    assert v["local_loss"]["cumulated"]["totals"]["udp_rcvbuf_errors"] == 4


def test_an_older_probe_has_no_local_loss():
    from types import SimpleNamespace
    from lib import st_host_stats as hs
    p = SimpleNamespace(status="CONNECTED")
    hs.record(p, {"timestamp": "x", "mem_pct_free": 50, "cpu_pct_usage": 10, "if_pct_usage_rx": 0,
                  "if_pct_usage_tx": 0}, now=1000.0)
    assert hs.latest(p, now=1001.0)["local_loss"] is None


def test_the_metrics_endpoint_publishes_the_local_counters_with_the_peer_of_each_port():
    import pytest
    import unittest.mock as um
    from types import SimpleNamespace
    from lib import st_host_stats as hs
    from lib.st_global import missing_server_parts
    if missing_server_parts():  # paquets du serveur : image du lab ; une vraie erreur d'import de lib.webui échoue
        pytest.skip("paquets du serveur absents : " + ", ".join(missing_server_parts()))
    from lib.webui import st_status
    p = SimpleNamespace(status="CONNECTED")
    base = {"timestamp": "x", "mem_pct_free": 50, "cpu_pct_usage": 10, "if_pct_usage_rx": 0, "if_pct_usage_tx": 0}
    hs.record(p, dict(base, local_loss=sample(rcvbuf=4, port=3)))
    rows = [{"uid": "W1", "status": "CONNECTED", "host": hs.latest(p), "listener_peers": {"5201": "A"}}]
    snap = {"version": "x", "clients": [dict(r, listeners=0, connectors=0, metrics_buffer=None) for r in rows],
            "mesh_groups_summary": {"enabled": 0, "disabled": 0}, "databases": [], "threads": [], "queue_length": 0}
    with um.patch.object(st_status, "snapshot", lambda state: snap):
        text = st_status.metrics({})
    assert "# TYPE syntraf_client_local_counter_total counter" in text
    assert 'syntraf_client_local_counter_total{client="W1",counter="udp_rcvbuf_errors"} 4' in text
    assert 'syntraf_client_socket_drops_total{client="W1",port="5201",peer="A"} 3' in text


def test_peers_by_port_reads_the_generated_listeners():
    assert ll.peers_by_port({"LISTENERS": {"k": {"PORT": 5201, "UID_CLIENT": "A"}, "j": {"PORT": "", "UID_CLIENT": "B"}}}) \
        == {"5201": "A"}
    assert ll.peers_by_port(None) == {}


# ------------------------------------------------------------------- relecture opus (2026-12-08)

def test_ipv6_dual_stack_sockets_are_read_too(monkeypatch):
    # écouteur sans -B : socket AF_INET6 double pile, visible seulement dans /proc/net/udp6
    v6 = "  sl  local_address remote_address st tx rx tr tm retr uid timeout inode ref pointer drops\n" \
         "  1: 00000000000000000000000000000000:1451 00000000000000000000000000000000:0000 07 0:0 00:0 0 0 0 1 2 0 9\n"
    files = {"/proc/net/udp": PROC_UDP, "/proc/net/udp6": v6}
    monkeypatch.setattr(ll, "_read_text", lambda path: files.get(path, ""))
    monkeypatch.setattr(ll, "os_name", lambda platform=None: "linux")
    _, drops, _ = ll.read_counters(None, {5201})
    assert drops == {5201: 19}


def test_the_granted_buffer_takes_wmem_max_into_account(monkeypatch):
    files = {"/proc/sys/net/core/rmem_max": "8388608\n", "/proc/sys/net/core/wmem_max": "212992\n",
             "/proc/sys/net/core/rmem_default": "212992\n"}
    monkeypatch.setattr(ll, "_read_text", lambda path: files.get(path, ""))
    monkeypatch.setattr(ll, "os_name", lambda platform=None: "linux")
    _, _, limits = ll.read_counters(None, set())
    assert limits["sndbuf_max"] == 212992
    r = dict(lin(), rcvbuf_max=8388608, sndbuf_max=212992)
    status, detail, _ = ll.assess(r, {}, wanted_buffer=4 * 1024 * 1024)
    assert status == "fail" and "425984" in detail
    assert ll.clean({"os": "linux", "sndbuf_max": 5})["sndbuf_max"] == 5


def test_drops_without_any_iperf3_loss_only_inform():
    status, detail, action = ll.assess(lin(sock={"5201": 40}, rcvbuf=40, lost=0), {"5201": "A"})
    assert status == "info" and "40 datagrams dropped" in detail and action is None
    assert ll.assess(lin(sock={"5201": 40}, rcvbuf=40, lost=3), {"5201": "A"})[0] == "warn"


def test_keepalive_drops_stay_information_when_another_peer_loses():
    # audit 2 : une perte réseau d'un autre pair ne doit pas réveiller l'alarme des keepalives BIDIR de A
    r = dict(lin(sock={"5201": 4000}, rcvbuf=4000, lost=1), peer_lost={"B": 1})
    status, _, action = ll.assess(r, {"5201": "A", "5202": "B"})
    assert status == "info" and action is None
    r = dict(lin(sock={"5201": 30}, rcvbuf=30, lost=30), peer_lost={"A": 30})
    assert ll.assess(r, {"5201": "A"})[0] == "warn"


def test_keepalives_of_a_bidirectional_listener_only_inform_even_when_that_peer_loses():
    # audit 3 : les keepalives NAT (un toutes les 15 s) débordent la socket émettrice du serveur iperf3, jamais lue ;
    # une perte réseau du même pair ne doit pas en faire une alerte. 10 min : au plus 40 keepalives (+ 5 de marge).
    r = dict(lin(sock={"5201": 45}, rcvbuf=45, lost=12), peer_lost={"A": 12})
    status, detail, action = ll.assess(r, {"5201": "A"}, bidir={"5201"})
    assert status == "info" and action is None and "by peer: A: 45" in detail
    # un écouteur ordinaire du même poste alerte toujours
    r = dict(lin(sock={"5201": 45, "5202": 9}, rcvbuf=54, lost=21), peer_lost={"A": 12, "B": 9})
    assert ll.assess(r, {"5201": "A", "5202": "B"}, bidir={"5201"})[0] == "warn"


def test_a_real_overflow_of_a_bidirectional_listener_warns():
    # audit de c55a242 (P2) : au-delà des keepalives possibles, la socket a jeté des datagrammes de mesure ; la sonde
    # centrale qui reçoit des sites derrière un NAT ne doit pas devenir aveugle (lab : 221 jetés, iperf3 en a perdu 221)
    r = dict(lin(sock={"5201": 221}, rcvbuf=221, lost=221), peer_lost={"A": 221})
    status, detail, action = ll.assess(r, {"5201": "A"}, bidir={"5201"})
    assert status == "warn" and "UDP buffer" in action and "by peer: A: 221" in detail
    # la marge suit la durée couverte : 5 min = 20 keepalives au plus (+ 5)
    r = dict(lin(sock={"5201": 26}, rcvbuf=26, lost=26, span=300), peer_lost={"A": 26})
    assert ll.assess(r, {"5201": "A"}, bidir={"5201"})[0] == "warn"
    r = dict(lin(sock={"5201": 25}, rcvbuf=25, lost=25, span=300), peer_lost={"A": 25})
    assert ll.assess(r, {"5201": "A"}, bidir={"5201"})[0] == "info"


def test_the_keepalive_budget_follows_the_nat_keepalive_interval():
    from lib import st_nat
    assert ll.KEEPALIVE_INTERVAL_S == st_nat.KEEPALIVE_INTERVAL_S


def test_keepalive_budget_without_a_count_by_peer():
    # sonde sans compte par pair : le total d'iperf3 décide, après la marge des keepalives
    assert ll.assess(lin(sock={"5201": 45}, rcvbuf=45, lost=45), {"5201": "A"}, bidir={"5201"})[0] == "info"
    assert ll.assess(lin(sock={"5201": 60}, rcvbuf=60, lost=60), {"5201": "A"}, bidir={"5201"})[0] == "warn"


def test_bidir_ports_come_from_the_peers_bidirectional_connectors():
    # seuls les flux dont l'émetteur entretient la correspondance NAT (NAT_KEEPALIVE, éteint par défaut, 2026-12-14)
    # envoient des maintiens : la tolérance ne vaut que pour eux, sinon de vraies pertes s'y cachaient (45 / 10 min)
    generated = {"W1": {"CONNECTORS": {"c": {"UID_SERVER": "A", "PORT": "5300", "BIDIR": True, "NAT_KEEPALIVE": True}}},
                 "A": {"CONNECTORS": {"x": {"UID_SERVER": "W1", "PORT": 5201, "BIDIR": True, "NAT_KEEPALIVE": True},
                                      "y": {"UID_SERVER": "B", "PORT": 5202, "BIDIR": True, "NAT_KEEPALIVE": True}}},
                 "B": {"CONNECTORS": {"z": {"UID_SERVER": "W1", "PORT": 5203, "BIDIR": False}}},
                 "C": {"CONNECTORS": {"w": {"UID_SERVER": "W1", "PORT": 5204, "BIDIR": True}}}}  # sans maintien
    assert ll.bidir_ports(generated, "W1") == {"5201"}
    assert ll.probe_index(generated)["W1"]["bidir"] == {"5201"}
    assert ll.bidir_ports(None, "W1") == set()


def test_other_checks_still_warn_when_iperf3_lost_nothing():
    status, _, action = ll.assess(lin(rcvbuf=3, tx=5000), {})
    assert status == "warn" and "Relieve" in action
    assert ll.assess(lin(sock={"5201": 40}, rcvbuf=40, softnet=9), {"5201": "A"})[0] == "warn"
    assert ll.assess(lin(sock={"5201": 40}, rcvbuf=40, nic_err=2), {"5201": "A"})[0] == "warn"


def test_a_self_test_in_the_window_sets_the_udp_counters_aside():
    # audit 3 : deux auto-tests dans la fenêtre, ou un vrai débordement pendant le tir : rien n'est soustrait,
    # les compteurs globaux sont mis de côté et le texte le dit
    for load in ({"running": True}, {"running": False, "ago_s": 0}, {"running": False, "ago_s": 600}):
        status, detail, action = ll.assess(lin(rcvbuf=9000, softnet=3, lost=2), {}, selftest=load)
        assert status == "info" and action is None and "set aside until it is 10 minutes old" in detail
        assert "UDP buffer overflows" not in detail
        # la carte, l'envoi et les sockets de mesure restent jugés
        assert ll.assess(lin(rcvbuf=9000, nic_err=3, lost=2), {}, selftest=load)[0] == "warn"
        assert ll.assess(lin(tx=4), {}, selftest=load)[0] == "warn"
        r = dict(lin(sock={"5201": 9}, lost=9), peer_lost={"A": 9})
        status, detail, _ = ll.assess(r, {"5201": "A"}, selftest=load)
        assert status == "warn" and "by peer: A: 9" in detail
    # sorti de la fenêtre : les compteurs comptent de nouveau
    assert ll.assess(lin(rcvbuf=5000, lost=2), {}, selftest={"running": False, "ago_s": 601})[0] == "warn"
    assert ll.assess(lin(rcvbuf=5000, lost=2), {}, selftest=None)[0] == "warn"


def test_windows_sets_its_bound_aside_after_a_self_test():
    r = win(lost=600, received=100000, delivered=100500)
    for load in ({"running": True}, {"running": False, "ago_s": 60}):
        status, detail, action = ll.assess(r, {}, selftest=load)
        assert status == "info" and action is None and "set aside" in detail
        # audit 3 : Windows n'a pas de compteur par socket, le texte n'en parle pas
        assert "measurement sockets" not in detail and "at most" not in detail
    assert "at most 500 " in ll.assess(r, {}, selftest={"running": False, "ago_s": 700})[1]


def test_the_server_counts_new_ports_and_losses_by_peer():
    o = SimpleNamespace()
    base = {"os": "linux", "totals": {}, "ports": {"5201": 0}, "peer_lost": {}}
    ll.record(o, ll.clean(base), 0)
    ll.record(o, ll.clean(dict(base, ports={"5201": 0, "5202": 700}, peer_lost={"A": 5})), 60)
    ll.record(o, ll.clean(dict(base, ports={"5201": 0, "5202": 700}, peer_lost={"A": 8})), 120)
    r = ll.recent(o, 120)
    assert r["ports"] == {"5201": 0, "5202": 700} and r["peer_lost"] == {"A": 8}
    assert ll.clean({"os": "linux", "peer_lost": {"A" * 65: 1, "B": -1, "C": 3}})["peer_lost"] == {"C": 3}


def test_the_app_counter_keeps_losses_by_peer():
    c = ll.AppCounter()
    c.add(100, 4, "A")
    c.add(50, 1, "B")
    c.add(10, 2)
    assert c.lost_by_peer() == {"A": 4, "B": 1} and c.snapshot()["app_lost"] == 7


def test_a_port_born_after_the_first_reading_counts_its_drops():
    m = ll.Meter()
    m.update({}, {5201: 0})
    m.update({}, {5201: 0, 5202: 6})  # iperf3 relancé sur un nouveau port : ses 6 pertes sont neuves
    assert m.ports == {5201: 0, 5202: 6}


def test_no_counters_says_why_it_may_be():
    assert "no recent statistics" in ll.assess(None, {})[1]
