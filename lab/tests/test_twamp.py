"""Latence aller-retour (lib/st_twamp.py) : paquets TWAMP-Light (RFC 5357, mode non authentifié), réflecteur,
mesure depuis la sonde qui initie (celle derrière un NAT), points pour la base, et prise en compte dans le MOS."""
import socket
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_twamp as tw  # noqa: E402


def test_ntp_timestamps_roundtrip():
    t = 1795400000.123456
    assert abs(tw.from_ntp(tw.to_ntp(t)) - t) < 1e-6


def test_sender_and_reflector_packets():
    pkt = tw.sender_packet(7, 1795400000.5)
    assert len(pkt) == tw.PACKET_SIZE and tw.parse_sender(pkt)["seq"] == 7
    reply = tw.reflect(pkt, received=1795400000.6, sent=1795400000.61, seq=3)
    r = tw.parse_reply(reply)
    assert r["sender_seq"] == 7 and r["seq"] == 3
    assert abs(r["sender_ts"] - 1795400000.5) < 1e-6
    assert abs((r["sent"] - r["received"]) - 0.01) < 1e-6
    assert len(reply) >= 41  # format réflecteur de la RFC 5357 (§4.2.1)


def test_a_reply_never_amplifies():
    assert len(tw.reflect(tw.sender_packet(1, 0.0), 0.0, 0.0, 1)) <= tw.PACKET_SIZE


def test_rtt_excludes_the_reflector_processing_time():
    # 30 ms entre envoi et réception chez l'initiateur, dont 10 ms passés dans le réflecteur
    assert tw.rtt_ms(sent_mono=100.0, received_mono=100.030, reflector_received=50.0, reflector_sent=50.010) == \
        pytest.approx(20.0)


def test_interval_statistics():
    assert tw.stats(5, [20.0, 22.0, 30.0, 21.0]) == {"RTT_MS": 23.25, "RTT_MIN_MS": 20.0, "RTT_MAX_MS": 30.0,
                                                     "LOSS_PCT": 20.0}
    assert tw.stats(5, []) == {"LOSS_PCT": 100.0}


CONFIG = {"CLIENT": {"CLIENT_UID": "STARLINK"},
          "CONNECTORS": {
              "k1": {"UID_CLIENT": "STARLINK", "UID_SERVER": "LAB_C1", "DESTINATION_ADDRESS": "172.30.0.31",
                     "DSCP": "46", "MESH_GROUP": "VOICE", "INTERVAL": "1", "BIDIR": True},
              "k2": {"UID_CLIENT": "STARLINK", "UID_SERVER": "LAB_C3", "DESTINATION_ADDRESS": "0.0.0.0",
                     "DSCP": "0", "MESH_GROUP": "LAB", "INTERVAL": "1", "BIDIR": True}}}


def test_targets_are_the_peers_of_the_connectors():
    targets = tw.targets(CONFIG)
    assert targets == [{"peer": "LAB_C1", "me": "STARLINK", "address": "172.30.0.31", "dscp": 46,
                        "mesh_group": "VOICE", "interval": 1.0, "bidir": True}]  # adresse inconnue (0.0.0.0) : rien à mesurer


def test_points_are_tagged_like_a_flow_measured_here():
    p = tw.point(tw.targets(CONFIG)[0], {"RTT_MS": 20.0, "LOSS_PCT": 0.0}, 1795400000)
    assert p["measurement"] == "SYNTRAF_LATENCY"
    assert p["tags"] == {"MESH_GROUP": "VOICE", "CLIENT": "LAB_C1", "SERVER": "STARLINK",
                         "UID": "LAB_C1__TO__STARLINK__ON__DSCP46"}


def test_the_server_accepts_latency_points_from_the_probe_that_measured_them():
    from lib import st_channel_guard as guard
    p = tw.point(tw.targets(CONFIG)[0], {"RTT_MS": 20.0, "LOSS_PCT": 0.0}, 1795400000)
    assert guard.authorized_points([p], "STARLINK") == ([p], 0)
    assert guard.authorized_points([p], "LAB_C1") == ([], 1)


def test_a_real_echo_on_the_loopback():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 46, "mesh_group": "G", "interval": 0.5}
        fields = tw.measure_once(target, reflector.port, count=5)
        assert fields["LOSS_PCT"] == 0 and 0 <= fields["RTT_MIN_MS"] <= fields["RTT_MS"] < 50
    finally:
        reflector.stop()


def _echo(address, port):
    target = {"peer": "B", "me": "A", "address": address, "dscp": 0, "mesh_group": "G", "interval": 0.5}
    return tw.measure_once(target, port, count=3, timeout=0.5)["LOSS_PCT"]


def test_a_reply_leaves_by_the_address_that_received_the_request():
    """W34650 (production, 2026-12-06) : sonde à deux interfaces ; écoutant sur 0.0.0.0, le réflecteur répondait avec
    l'adresse de la route préférée et l'émetteur (socket connectée) jetait la réponse : 100 % de pertes. Reproduit
    sur la boucle locale : requête vers 127.0.0.2, réponse partie de 127.0.0.1."""
    reflector = tw.Reflector(0, host="0.0.0.0", allowed=None).start()
    try:
        assert _echo("127.0.0.2", reflector.port) == 100.0      # le défaut, sans adresse locale déclarée
        reflector.set_local_addresses(["127.0.0.2"])
        assert _echo("127.0.0.2", reflector.port) == 0.0
        assert _echo("127.0.0.1", reflector.port) == 0.0        # les autres adresses passent toujours par 0.0.0.0
        reflector.set_local_addresses([])                       # adresse disparue (portable qui change de réseau)
        assert reflector.local_addresses() == set()
    finally:
        reflector.stop()


def test_an_address_that_cannot_be_bound_is_skipped():
    reflector = tw.Reflector(0, host="0.0.0.0", allowed=None).start()
    try:
        reflector.set_local_addresses(["192.0.2.123", "127.0.0.2"])  # 192.0.2.123 : n'appartient pas à ce poste
        assert reflector.local_addresses() == {"127.0.0.2"}
        assert _echo("127.0.0.2", reflector.port) == 0.0
    finally:
        reflector.stop()


def test_the_reply_is_never_larger_than_the_request():
    """Aucune amplification, même avec une requête minimale et le champ DSCP rapporté."""
    assert not tw.acceptable(b"\x00" * 14)  # l'en-tête seul : la réponse ferait 41 octets ou plus
    for size in range(0, 1600, 1):
        pkt = tw.sender_packet(1, time.time(), dscp=46).ljust(size, b"\x00")[:max(size, 14)]
        if tw.acceptable(pkt):
            assert len(tw.reflect(pkt, time.time(), time.time(), 1, received_tos=0xB8)) <= len(pkt), size


def _probe(port, payload=None):
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.5)
        s.sendto(payload or tw.sender_packet(1, time.time()), ("127.0.0.1", port))
        try:
            return s.recv(2048)
        except OSError:
            return None


def test_the_reflector_answers_nobody_until_its_peers_are_known():
    closed = tw.Reflector(0, host="127.0.0.1").start()
    peers = tw.Reflector(0, host="127.0.0.1", allowed={"127.0.0.1"}).start()
    try:
        assert _probe(closed.port) is None
        assert _probe(peers.port) is not None
        closed.set_allowed({"127.0.0.1"})
        assert _probe(closed.port) is not None
    finally:
        closed.stop()
        peers.stop()


def test_replies_from_another_address_are_ignored():
    """L'émetteur n'accepte que les réponses du réflecteur visé : une réponse forgée depuis un autre port ne compte pas."""
    import socket
    import threading
    listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listen.bind(("127.0.0.1", 0))
    listen.settimeout(0.2)
    forger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stop = threading.Event()

    def answer_from_elsewhere():
        while not stop.is_set():
            try:
                data, addr = listen.recvfrom(2048)
            except OSError:
                continue
            forger.sendto(tw.reflect(data, time.time(), time.time(), 1), addr)
    t = threading.Thread(target=answer_from_elsewhere, daemon=True)
    t.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 0, "mesh_group": "G", "interval": 0.3}
        assert tw.measure_once(target, listen.getsockname()[1], count=3, timeout=0.3) == {"LOSS_PCT": 100.0}
    finally:
        stop.set()
        t.join(1)
        listen.close()
        forger.close()


def test_a_silent_peer_is_100_percent_echo_loss():
    target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 0, "mesh_group": "G", "interval": 0.3}
    t0 = time.monotonic()
    assert tw.measure_once(target, 9, count=3, timeout=0.3) == {"LOSS_PCT": 100.0}  # port 9 (discard) : muet
    assert time.monotonic() - t0 < 2


# ----------------------------------------------------------------------------------------- MOS et latence

def test_the_mos_uses_the_latest_round_trip_time_of_the_pair():
    from lib import st_quality as q
    q.LATENCY.clear()
    flow = lambda: [{"measurement": "SYNTRAF", "tags": {"MESH_GROUP": "G", "CLIENT": "LAB_C1", "SERVER": "STARLINK"},  # noqa: E731
                     "fields": {"RX_PCT_LOSS": 0.0, "RX_JITTER": 2.0}}]
    without = q.enrich(flow(), {})[0]["fields"]["RX_MOS"]
    latency = {"measurement": "SYNTRAF_LATENCY", "tags": {"CLIENT": "STARLINK", "SERVER": "LAB_C1"},
               "fields": {"RTT_MS": 600.0, "LOSS_PCT": 0.0}}
    q.enrich([latency], {})
    pts = q.enrich(flow(), {})
    assert pts[0]["fields"]["RX_MOS"] < without and pts[0]["fields"]["RX_LATENCY_MS"] == 300.0
    q.LATENCY.clear()


# ------------------------------------------------------------------------------------- sécurité du réflecteur

def test_the_reflector_limits_each_source_and_the_total():
    lim = tw.RateLimiter(per_source=20, total=50)
    now = 1000.0
    assert sum(lim.allow("10.0.0.1", now) for _ in range(100)) == 20  # rafale bornée par source
    assert sum(lim.allow(f"10.0.1.{i}", now) for i in range(100)) == 30  # puis par le total (50)
    assert lim.allow("10.0.0.1", now + 1.0)  # la seconde suivante, à nouveau permis


def test_the_reflector_ignores_malformed_or_oversized_packets():
    assert not tw.acceptable(b"short")
    assert not tw.acceptable(b"\0" * 2000)
    assert tw.acceptable(tw.sender_packet(1, 0.0))


def test_a_flood_from_one_source_gets_few_answers():
    import socket as so
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.start()
    s = so.socket(so.AF_INET, so.SOCK_DGRAM)
    s.settimeout(0.3)
    try:
        for i in range(300):
            s.sendto(tw.sender_packet(i, 0.0), ("127.0.0.1", reflector.port))
        answers = 0
        try:
            while True:
                s.recvfrom(2048)
                answers += 1
        except so.timeout:
            pass
        assert answers <= tw.RateLimiter().per_source + 5
    finally:
        s.close()
        reflector.stop()


def test_the_reflector_only_answers_known_peers():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 0, "mesh_group": "G", "interval": 0.3}
        reflector.set_allowed({"10.9.9.9"})
        assert tw.measure_once(target, reflector.port, count=3, timeout=0.3) == {"LOSS_PCT": 100.0}
        reflector.set_allowed({"127.0.0.1"})
        assert tw.measure_once(target, reflector.port, count=3, timeout=0.5)["LOSS_PCT"] == 0
    finally:
        reflector.stop()


def test_peers_are_the_connectors_and_the_sources_of_accepted_iperf3_sessions():
    tw.LEARNED.clear()
    tw.learn_from_iperf3("'2026-11-23 00:31:28 'Accepted connection from 172.30.0.35, port 56858")
    tw.learn_from_iperf3("'2026-11-23 00:31:28 '[  5] local 172.30.0.32 port 15910 connected to 172.30.0.35 port 38733")
    assert tw.allowed_peers(CONFIG) == {"172.30.0.31", "172.30.0.35"}
    tw.LEARNED.clear()


# ------------------------------------------------------------------------- réordonnancement et doublons

def reply(sender_seq, reflector_seq):
    return {"sender_seq": sender_seq, "seq": reflector_seq}


def test_in_order_echoes_have_no_reordering():
    r = [reply(i, 100 + i) for i in range(10)]
    assert tw.order_stats(r, sent=10) == {"REORDER_FWD_PCT": 0.0, "REORDER_REV_PCT": 0.0, "DUP_FWD": 0, "DUP_REV": 0}


def test_forward_reordering_is_seen_in_the_reflector_arrival_order():
    # le réflecteur a reçu 0 1 3 2 4 (numérotés 100..104 dans cet ordre), réponses revenues dans l'ordre
    r = [reply(0, 100), reply(1, 101), reply(3, 102), reply(2, 103), reply(4, 104)]
    m = tw.order_stats(r, sent=5)
    assert m["REORDER_FWD_PCT"] == 20.0 and m["REORDER_REV_PCT"] == 0.0


def test_reverse_reordering_is_seen_in_our_arrival_order():
    r = [reply(0, 100), reply(2, 102), reply(1, 101), reply(3, 103)]
    m = tw.order_stats(r, sent=4)
    assert m["REORDER_REV_PCT"] == 25.0 and m["REORDER_FWD_PCT"] == 0.0


def test_duplicates_in_each_direction():
    fwd_dup = [reply(0, 100), reply(1, 101), reply(1, 102), reply(2, 103)]  # le réflecteur a reçu 1 deux fois
    rev_dup = [reply(0, 100), reply(1, 101), reply(1, 101), reply(2, 102)]  # nous avons reçu sa réponse 101 deux fois
    assert tw.order_stats(fwd_dup, sent=3)["DUP_FWD"] == 1 and tw.order_stats(fwd_dup, sent=3)["DUP_REV"] == 0
    assert tw.order_stats(rev_dup, sent=3)["DUP_REV"] == 1 and tw.order_stats(rev_dup, sent=3)["DUP_FWD"] == 0


def test_a_measurement_reports_order_and_duplicates():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 46, "mesh_group": "G", "interval": 1}
        f = tw.measure_once(target, reflector.port)
        assert f["LOSS_PCT"] == 0 and f["REORDER_FWD_PCT"] == 0 and f["DUP_REV"] == 0
    finally:
        reflector.stop()


def test_the_echo_train_is_voice_like():
    assert tw.COUNT == 10 and tw.TRAIN_SPACING_S == 0.02 and tw.RateLimiter().per_source >= 2 * tw.COUNT


# -------------------------------------------------------------- marquage DSCP (à la manière de la RFC 7750)

def test_the_sender_says_which_dscp_it_wants_and_the_reflector_reports_the_one_it_received():
    pkt = tw.sender_packet(7, 1795400000.5, dscp=46)
    assert tw.parse_sender(pkt)["dscp"] == 46
    assert tw.parse_sender(tw.sender_packet(7, 0.0))["dscp"] is None  # ancienne sonde : rien d'annoncé
    reply = tw.reflect(pkt, 1.0, 1.0, 3, received_tos=(0 << 2) | 1)  # réécrit en 0, ECN conservé
    assert tw.parse_reply(reply)["received_dscp"] == 0
    assert tw.parse_reply(tw.reflect(pkt, 1.0, 1.0, 3))["received_dscp"] is None  # réflecteur sans IP_RECVTOS
    assert len(reply) <= tw.PACKET_SIZE


def test_the_reply_carries_the_wanted_dscp_so_the_return_trip_is_checked_on_its_own():
    """Le réflecteur répond avec le DSCP voulu par l'émetteur, pas celui reçu : une réécriture à l'aller ne doit pas
    se répercuter (et se cacher) sur le retour."""
    assert tw.reply_tos(tw.parse_sender(tw.sender_packet(1, 0.0, dscp=46)), received_tos=0) == 46 << 2
    assert tw.reply_tos(tw.parse_sender(tw.sender_packet(1, 0.0)), received_tos=34 << 2) == 34 << 2  # ancien émetteur


def test_dscp_statistics_per_direction():
    f = tw.dscp_stats(46, forward=[46, 46, 0, 0], reverse=[46, 46, 46, 46])
    assert f == {"DSCP_SENT": 46, "DSCP_OK_PCT_FWD": 50.0, "DSCP_RECV_FWD": 0, "DSCP_OK_PCT_REV": 100.0,
                 "DSCP_RECV_REV": 46}
    assert tw.dscp_stats(46, forward=[], reverse=[]) == {"DSCP_SENT": 46}  # rien de mesurable (Windows, ancienne sonde)


@pytest.mark.skipif(not hasattr(__import__("socket").socket, "recvmsg"), reason="recvmsg absent (Windows)")
def test_a_real_echo_reports_the_dscp_of_both_directions():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 46, "mesh_group": "G", "interval": 1}
        f = tw.measure_once(target, reflector.port)
        assert f["DSCP_OK_PCT_FWD"] == 100.0 and f["DSCP_RECV_FWD"] == 46
        assert f["DSCP_OK_PCT_REV"] == 100.0 and f["DSCP_RECV_REV"] == 46
    finally:
        reflector.stop()


# ------------------------------------------------------------------------------------------ MTU du chemin (st_pmtu)

from lib import st_pmtu  # noqa: E402

PMTU_TARGET = {"peer": "NODE_B", "me": "NODE_A", "address": "127.0.0.1", "dscp": 0, "mesh_group": "G", "interval": 1}


def test_a_marked_request_gets_a_reply_of_its_own_size_never_more():
    for size in (st_pmtu.MIN_IP, 1400, st_pmtu.MAX_IP):
        pkt = st_pmtu.probe_packet(5, size, 46, full_reply=True)
        reply = tw.reflect(pkt, received=1.0, sent=1.1, seq=1, received_tos=46 << 2)
        assert len(reply) == len(pkt) and st_pmtu.full_reply_mark(reply)
        assert tw.parse_reply(reply)["sender_seq"] == 5


def test_an_unmarked_request_still_gets_a_small_reply():
    pkt = st_pmtu.probe_packet(5, 1400, 46, full_reply=False)
    reply = tw.reflect(pkt, received=1.0, sent=1.1, seq=1)
    assert len(reply) == tw.PACKET_SIZE and not st_pmtu.full_reply_mark(reply)


def test_a_marked_request_above_max_packet_is_ignored():
    big = st_pmtu.probe_packet(5, 1500, 0, full_reply=True).ljust(tw.MAX_PACKET + 1, b"\0")
    assert not tw.acceptable(big)


def test_targets_know_the_nat_pairs():
    cfg = {"CLIENT": {"CLIENT_UID": "NODE_A"}, "CONNECTORS": {
        "c1": {"UID_SERVER": "NODE_B", "UID_CLIENT": "NODE_A", "DESTINATION_ADDRESS": "10.0.0.2", "DSCP": 0,
               "MESH_GROUP": "G", "INTERVAL": 1, "BIDIR": True},
        "c2": {"UID_SERVER": "NODE_C", "UID_CLIENT": "NODE_A", "DESTINATION_ADDRESS": "10.0.0.3", "DSCP": 0,
               "MESH_GROUP": "G", "INTERVAL": 1}}}
    assert {t["peer"]: t["bidir"] for t in tw.targets(cfg)} == {"NODE_B": True, "NODE_C": False}


def test_measure_pmtu_on_the_loopback():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    try:
        assert tw.measure_pmtu(dict(PMTU_TARGET, bidir=False), reflector.port) == (1500, None, False)
        assert tw.measure_pmtu(dict(PMTU_TARGET, bidir=True), reflector.port) == (1500, 1500, True)
    finally:
        reflector.stop()


def test_an_old_reflector_gives_the_forward_direction_only(monkeypatch):
    real = tw.reflect

    def old_reflect(pkt, received, sent, seq, ttl=255, received_tos=None):  # réflecteur 0.45.x : toujours petit
        body = real(pkt, received, sent, seq, ttl, received_tos)
        return body[:tw.PACKET_SIZE]
    monkeypatch.setattr(tw, "reflect", old_reflect)
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    try:
        assert tw.measure_pmtu(dict(PMTU_TARGET, bidir=True), reflector.port) == (1500, None, False)
    finally:
        reflector.stop()


def test_the_path_mtu_follows_a_reflector_that_drops_big_packets(monkeypatch):
    # un chemin à 1400 : les paquets plus gros n'arrivent pas (DF, jetés en route)
    real = tw.acceptable
    monkeypatch.setattr(tw, "acceptable", lambda data: real(data) and len(data) + st_pmtu.HEADERS <= 1400)
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    monkeypatch.setattr(st_pmtu, "REPLY_TIMEOUT_S", 0.05)
    try:
        assert tw.measure_pmtu(dict(PMTU_TARGET, bidir=False), reflector.port)[0] == 1400
    finally:
        reflector.stop()


def test_pmtu_probes_do_not_touch_the_echo_measure():
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    try:
        fields = tw.measure_once(dict(PMTU_TARGET), reflector.port, count=5)
        assert fields["LOSS_PCT"] == 0.0 and "BYTES" not in fields
    finally:
        reflector.stop()


def test_the_manager_starts_and_stops_a_pmtu_loop_per_target(monkeypatch):
    import threading
    started = []
    monkeypatch.setattr(tw.Manager, "_pmtu_loop", staticmethod(lambda t, port, stop, q, enq: started.append(t["peer"])))
    monkeypatch.setattr(tw.Manager, "_loop", staticmethod(lambda t, port, stop, q, enq: None))
    monkeypatch.setattr(tw, "Reflector", lambda port, allowed=None: type("R", (), {
        "port": port, "start": lambda self: self, "stop": lambda self: None, "set_allowed": lambda self, a: None,
        "set_local_addresses": lambda self, a: None})())
    cfg = {"GLOBAL": {"LATENCY_PORT": 18620}, "CLIENT": {"CLIENT_UID": "NODE_A"}, "CONNECTORS": {
        "c1": {"UID_SERVER": "NODE_B", "UID_CLIENT": "NODE_A", "DESTINATION_ADDRESS": "127.0.0.1", "DSCP": 0,
               "MESH_GROUP": "G", "INTERVAL": 1}}}
    m = tw.Manager()
    m.sync(cfg, {}, lambda q, p: None)
    deadline = time.time() + 2
    while not started and time.time() < deadline:
        time.sleep(0.01)
    assert started == ["NODE_B"]
    m.sync(dict(cfg, CONNECTORS={}), {}, lambda q, p: None)
    assert not m.loops


def test_the_manager_gives_the_reflector_the_addresses_of_the_host(monkeypatch):
    from lib import st_addresses
    monkeypatch.setattr(st_addresses, "local_interfaces",
                        lambda: [{"address": "127.0.0.2", "prefix": 8, "interface": "lo"}])
    cfg = {"GLOBAL": {"LATENCY_PORT": 0}, "CLIENT": {"CLIENT_UID": "NODE_A"}, "CONNECTORS": {}}
    m = tw.Manager()
    try:
        m.sync(cfg, {}, lambda q, p: None)
        assert m.reflector.local_addresses() == {"127.0.0.2"}
        monkeypatch.setattr(st_addresses, "local_interfaces", lambda: [])
        m.sync(cfg, {}, lambda q, p: None)                 # relu au plus toutes les 30 s
        assert m.reflector.local_addresses() == {"127.0.0.2"}
        m._addresses_read_at -= tw.Manager.LOCAL_ADDRESSES_EVERY_S
        m.sync(cfg, {}, lambda q, p: None)
        assert m.reflector.local_addresses() == set()
    finally:
        m._stop_all()


def test_probe_packets_have_their_own_rate_bucket(monkeypatch):
    """Un sondage soutenu (paquets plus longs que l'écho) ne fait jamais refuser un écho, mais reste borné."""
    class Bucket:  # seau sans horloge : 5 paquets par source, définitivement
        def __init__(self, *a, **k):
            self.seen = {}

        def allow(self, source, now=None):
            self.seen[source] = self.seen.get(source, 0) + 1
            return self.seen[source] <= 5
    monkeypatch.setattr(tw, "RateLimiter", Bucket)
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)

        def ask(size):
            s.sendto(st_pmtu.probe_packet(1, size, 0, False), ("127.0.0.1", reflector.port))
            try:
                s.recvfrom(2048)
                return True
            except socket.timeout:
                return False
        answered = [ask(1000) for _ in range(12)]
        assert answered.count(True) == 5  # le sondage reste borné
        s.sendto(tw.sender_packet(2, time.time(), 0), ("127.0.0.1", reflector.port))
        assert s.recvfrom(2048)  # l'écho passe
        s.close()
    finally:
        reflector.stop()


# ------------------------------------------------------------------------------------------ audit n° 2 (MTU)

@pytest.mark.parametrize("first, second, expected", [
    ((1400, 1400, True), (1500, None, False), (1500, None, False)),  # W4 : retour en baisse, second balayage non fiable
    ((1400, 1400, True), (1500, 1300, False), (1500, 1400, True)),
    ((1500, 1300, False), (1400, 1400, True), (1500, 1400, True)),
    ((1400, 1300, False), (1500, 1500, True), (1500, 1500, True)),
    ((1400, 1400, True), (1500, 1400, False), (1500, 1400, False)),  # égalité : la vraie mesure l'emporte (audit n° 3)
])
def test_the_merged_sweeps_keep_the_capped_flag_of_the_one_that_gave_the_reverse(monkeypatch, first, second, expected):
    # audit n° 2 (P3) : « plafonné » recalculé sur les valeurs fusionnées publiait une borne basse comme une mesure
    results = iter([first, second])
    monkeypatch.setattr(tw, "measure_pmtu", lambda target, port, stop=None: next(results))
    assert tw.confirmed_pmtu(dict(PMTU_TARGET, bidir=True), 1, (1500, 1500)) == expected


class FakeSocket:
    def __init__(self, route_mtu):
        self.route_mtu = route_mtu

    def getsockopt(self, level, option):
        if isinstance(self.route_mtu, Exception):
            raise self.route_mtu
        assert (level, option) == (0, 14)  # IPPROTO_IP, IP_MTU
        return self.route_mtu


def test_a_late_too_big_is_not_taken_for_a_smaller_probe():
    # audit n° 2 (P4) : un ICMP « trop gros » arrivé pendant l'essai suivant (plus petit) ne le condamne pas
    assert not tw.too_big_applies(FakeSocket(1400), 1300, linux=True)
    assert tw.too_big_applies(FakeSocket(1400), 1450, linux=True)
    assert tw.too_big_applies(FakeSocket(OSError("no IP_MTU")), 1300, linux=True)  # sans l'information : comme avant
    # ailleurs, l'option 14 n'est pas IP_MTU (Windows : IP_DONTFRAGMENT, qui vaut 1) : jamais lue (audit n° 3)
    assert tw.too_big_applies(FakeSocket(1), 1300, linux=False)


def test_the_first_sweep_after_a_start_is_confirmed_when_low(monkeypatch):
    # audit n° 2 (P4) : le premier balayage (redémarrage, boucle recréée) n'était jamais confirmé
    import threading
    from lib import st_pmtu
    seen, stop = [], threading.Event()

    def confirmed(target, port, previous, stop_event=None):
        seen.append(previous)
        stop.set()
        return None, None, False
    monkeypatch.setattr(tw, "confirmed_pmtu", confirmed)
    monkeypatch.setattr(st_pmtu, "PROBE_INTERVAL_S", 0.01)
    monkeypatch.setattr(tw.PMTU_SERVER_ACCEPTS, "is_set", lambda: True)
    tw.Manager._pmtu_loop(dict(PMTU_TARGET, bidir=True), 1, stop, {}, lambda q, p: None)
    assert seen == [(st_pmtu.MAX_IP, st_pmtu.MAX_IP)]


# --------------------------------------------------- latence aller simple : écho à l'horloge SYNTRAF (tâche 3)

def synced_clock(offset_s=0.0):
    """Horloge SYNTRAF synchronisée à l'instant : écart offset_s, trajet nul (borne 0,05 ms)."""
    from lib import st_clock
    c = st_clock.SyntrafClock()
    m = time.monotonic()
    c.add(m, m + offset_s, m + offset_s, m, "e0")
    return c


def test_the_clock_field_roundtrips_in_the_request_and_the_reply():
    pkt = tw.sender_packet(7, time.time(), 46, clock_bound_ms=0.321, clock_epoch=1)
    assert tw.parse_sender(pkt)["clock_bound_ms"] == pytest.approx(0.321)
    assert tw.parse_sender(tw.sender_packet(7, time.time(), 46))["clock_bound_ms"] is None
    rep = tw.reflect(pkt, 10.0, 10.001, 3, clock_bound_ms=0.2, clock_epoch=1)
    assert tw.parse_reply(rep)["clock_bound_ms"] == pytest.approx(0.2) and len(rep) <= len(pkt)
    assert tw.parse_reply(tw.reflect(pkt, 10.0, 10.001, 3))["clock_bound_ms"] is None


def test_the_reply_carries_the_clock_only_when_it_fits():
    pkt = tw.sender_packet(7, time.time(), 46, clock_bound_ms=0.3, clock_epoch=1)[:41]   # requête minimale
    rep = tw.reflect(pkt, 10.0, 10.001, 3, clock_bound_ms=0.2, clock_epoch=1)
    assert len(rep) <= 41 and tw.parse_reply(rep)["clock_bound_ms"] is None


def test_the_clock_field_does_not_collide_with_the_other_marks():
    from lib import st_pmtu
    fields = sorted([(14, 16), (tw.NONCE_OFFSET, tw.NONCE_OFFSET + tw.NONCE_LEN),
                     (st_pmtu.REQUEST_MARK_AT, st_pmtu.REQUEST_MARK_AT + 2),
                     (tw.CLOCK_REQUEST_AT, tw.CLOCK_REQUEST_AT + tw._CLOCK_FIELD.size)])
    assert all(a[1] <= b[0] for a, b in zip(fields, fields[1:])) and fields[-1][1] <= tw.PACKET_SIZE
    reply = sorted([(41, 43), (st_pmtu.REPLY_MARK_AT, st_pmtu.REPLY_MARK_AT + 2),
                    (tw.CLOCK_REPLY_AT, tw.CLOCK_REPLY_AT + tw._CLOCK_FIELD.size)])
    assert all(a[1] <= b[0] for a, b in zip(reply, reply[1:])) and reply[-1][1] <= tw.PACKET_SIZE


def _owd_echo(sender_clock, reflector_clock, count=5):
    reflector = tw.Reflector(0, host="127.0.0.1", allowed=None)
    reflector.clock = reflector_clock
    reflector.start()
    try:
        target = {"peer": "B", "me": "A", "address": "127.0.0.1", "dscp": 0, "mesh_group": "G", "interval": 0.5}
        return tw.measure_once(target, reflector.port, count=count, clock=sender_clock)
    finally:
        reflector.stop()


def test_one_way_delays_from_two_shifted_syntraf_clocks():
    f = _owd_echo(synced_clock(0.0), synced_clock(0.004))   # horloge du réflecteur en avance de 4 ms
    assert f["OWD_FWD_MS"] == pytest.approx(4.0, abs=1.0) and f["OWD_REV_MS"] == pytest.approx(-4.0, abs=1.0)
    assert f["OWD_FWD_MS"] + f["OWD_REV_MS"] == pytest.approx(f["RTT_MS"], abs=0.5)   # la somme redonne le RTT
    assert f["OWD_FWD_MIN_MS"] <= f["OWD_FWD_MS"] <= f["OWD_FWD_MAX_MS"]
    # les deux horloges se disent justes à 0,05 ms mais diffèrent de 4 ms : un retour de -4 ms est impossible,
    # donc non fiable (relecture opus n° 1)
    assert f["OWD_ERR_MS"] == pytest.approx(0.1, abs=0.06) and f["OWD_RELIABLE"] == 0


def test_no_one_way_when_the_reflector_clock_is_not_synced():
    from lib import st_clock
    f = _owd_echo(synced_clock(0.0), st_clock.SyntrafClock())
    assert f["LOSS_PCT"] == 0 and "RTT_MS" in f and not any(k.startswith("OWD_") for k in f)


def test_no_one_way_when_the_sender_clock_is_not_synced():
    from lib import st_clock
    f = _owd_echo(st_clock.SyntrafClock(), synced_clock(0.0))
    assert f["LOSS_PCT"] == 0 and "RTT_MS" in f and not any(k.startswith("OWD_") for k in f)


def test_the_reliable_flag_threshold():
    assert tw.owd_stats([(3.0, 4.0, 0.9)])["OWD_RELIABLE"] == 1      # ≤ 1 ms
    assert tw.owd_stats([(5.0, 6.0, 2.0)])["OWD_RELIABLE"] == 0      # > max(1, 0,5)
    assert tw.owd_stats([(30.0, 40.0, 2.0)])["OWD_RELIABLE"] == 1    # ≤ 10 % de 30
    assert tw.owd_stats([]) == {}


def test_a_negative_one_way_delay_is_published_as_is():
    f = tw.owd_stats([(-0.5, 1.5, 0.2), (-0.3, 1.3, 0.4)])
    assert f["OWD_FWD_MS"] == pytest.approx(-0.4) and f["OWD_FWD_MIN_MS"] == -0.5 and f["OWD_ERR_MS"] == 0.4


# --------------------------------------------------- relecture opus : époques différentes (n° 1)

def synced_clock_epoch(offset_s, epoch):
    from lib import st_clock
    c = st_clock.SyntrafClock()
    m = time.monotonic()
    c.add(m, m + offset_s, m + offset_s, m, epoch)
    return c


def test_no_one_way_between_clocks_of_two_server_epochs():
    # le serveur a redémarré : l'émetteur a la nouvelle référence, le réflecteur encore l'ancienne (50 ms plus loin)
    f = _owd_echo(synced_clock_epoch(0.0, "new"), synced_clock_epoch(0.050, "old"))
    assert f["LOSS_PCT"] == 0 and "RTT_MS" in f and not any(k.startswith("OWD_") for k in f)


def test_the_marks_carry_the_epoch():
    pkt = tw.sender_packet(7, time.time(), 46, clock_bound_ms=0.3, clock_epoch=0xABCDEF01)
    assert tw.parse_sender(pkt)["clock_epoch"] == 0xABCDEF01
    rep = tw.reflect(pkt, 10.0, 10.001, 3, clock_bound_ms=0.2, clock_epoch=0x12345678)
    assert tw.parse_reply(rep)["clock_epoch"] == 0x12345678


def test_a_direction_more_negative_than_the_margin_is_never_reliable():
    assert tw.owd_stats([(50.3, -49.8, 0.106)])["OWD_RELIABLE"] == 0
    assert tw.owd_stats([(0.4, -0.05, 0.106)])["OWD_RELIABLE"] == 1   # négatif, mais dans la marge


def test_two_consistent_clocks_give_a_reliable_one_way_delay():
    f = _owd_echo(synced_clock(0.0), synced_clock(0.0))
    assert f["OWD_RELIABLE"] == 1 and f["OWD_FWD_MS"] > -f["OWD_ERR_MS"] and f["OWD_REV_MS"] > -f["OWD_ERR_MS"]


class _JumpingClock:
    """Horloge SYNTRAF de réflecteur dont chaque lecture avance de 10 s (changement d'époque entre deux lectures)."""

    def __init__(self, tag):
        self.tag, self.calls = tag, 0

    def synced(self, mono=None):
        return True

    def epoch_tag(self):
        return self.tag

    def bound_ms(self, mono=None):
        return 0.05

    def now(self, mono=None):
        self.calls += 1
        return time.time() + 10.0 * self.calls

    def read(self, mono=None):
        return self.now(mono), self.bound_ms(mono), self.tag


def test_the_reflector_time_inside_the_reflector_never_depends_on_two_clock_reads():
    sender = synced_clock(0.0)
    f = _owd_echo(sender, _JumpingClock(sender.epoch_tag()))
    assert f["RTT_MIN_MS"] > 0   # sans la correction : renvoi - réception = 10 s, RTT ramené à 0


class _RestartedBetweenReads:
    """Horloge de réflecteur dont le serveur change d'époque juste après la vérification « synchronisée » : les
    lectures séparées qui suivent n'ont plus d'heure (maintien) ; une lecture d'un seul tenant le voit."""

    def __init__(self, tag):
        self.tag = tag

    def synced(self, mono=None):
        return True

    def epoch_tag(self):
        return self.tag

    def now(self, mono=None):
        return None

    def bound_ms(self, mono=None):
        return None

    def read(self, mono=None):
        return None


def test_an_epoch_change_between_two_clock_reads_never_stops_the_reflector():
    """P4-3 : l'heure lue après le changement d'époque (None) faisait tomber le fil du réflecteur (TypeError)."""
    sender = synced_clock(0.0)
    f = _owd_echo(sender, _RestartedBetweenReads(sender.epoch_tag()))
    assert f["LOSS_PCT"] == 0 and not any(k.startswith("OWD_") for k in f)
