"""Alerte de santé « pertes locales » (lib/st_local_loss.alert, lib/st_baseline.health_checks).

Le diagnostic dit, à la demande, ce que le poste a jeté lui-même ; l'alerte le surveille en continu : elle s'ouvre
quand des pertes de MESURE viennent du poste (sockets d'iperf3, file du noyau, carte, envoi), jamais pour un compteur
qui monte sans qu'iperf3 ait rien perdu. Linux : preuve par socket ; Windows : seulement la carte et l'envoi (le
débordement d'une socket y est invisible)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl  # noqa: E402
from lib import st_local_loss as ll  # noqa: E402


def lin(sock=None, rcvbuf=0, softnet=0, nic_err=0, tx=0, lost=0, span=600, peer_lost=None, rmax=212992):
    return {"os": "linux", "span_s": span, "ports": sock or {}, "rcvbuf_max": rmax, "sndbuf_max": rmax,
            "peer_lost": peer_lost,
            "totals": {"udp_rcvbuf_errors": rcvbuf, "softnet_dropped": softnet, "nic_rx_errors": nic_err,
                       "nic_rx_dropped": 0, "nic_tx_dropped": tx, "udp_sndbuf_errors": 0, "app_lost": lost}}


def win(lost=0, nic_err=0, tx=0, received=1000, delivered=1000):
    return {"os": "windows", "span_s": 600, "ports": {}, "rcvbuf_max": None,
            "totals": {"app_lost": lost, "app_received": received, "udp_in_datagrams": delivered,
                       "nic_rx_errors": nic_err, "nic_tx_dropped": tx, "nic_tx_errors": 0, "nic_rx_dropped": 0}}


PEERS = {"5201": "W1", "5202": "W2"}


def alert(*a, metric="probe_local_loss", **k):
    return ll.alerts(*a, **k)[metric]


def server_parts():
    """Interface web : image du lab (sh /tmp/dtest.sh). Ignoré seulement s'il manque un paquet du serveur ; une vraie
    erreur d'import de lib.webui échoue."""
    import pytest
    from lib.st_global import missing_server_parts
    if missing_server_parts():
        pytest.skip("paquets du serveur absents : " + ", ".join(missing_server_parts()))


def test_nothing_to_judge_without_recent_statistics():
    assert alert("P", None, {}) is None
    assert alert("P", lin(span=30), {}) is None  # historique trop court


def test_a_clean_host_is_not_anomalous():
    a = ll.alerts("P", lin(), PEERS)
    assert a["probe_local_loss"] == {"anomalous": False, "explanation": "Probe P dropped no measurement datagram itself in the last 10 min"}
    assert a["probe_card_errors"] == {"anomalous": False, "explanation": "Network card of probe P caused no measurement loss in the last 10 min"}
    assert a["probe_send_drops"] == {"anomalous": False, "explanation": "Probe P dropped no datagram while sending in the last 10 min"}


def test_measurement_datagrams_dropped_in_the_sockets_open_the_alert():
    a = alert("P", lin(sock={"5201": 40}, rcvbuf=40, lost=55, peer_lost={"W1": 50}), PEERS)
    assert a["anomalous"] is True
    assert a["explanation"] == ("Probe P itself dropped 40 of the 55 datagrams iperf3 lost in the last 10 min "
                                "(UDP buffer of iperf3 full): these losses come from the host, not the network")


def test_socket_drops_iperf3_did_not_lose_do_not_alert():
    # socket jamais lue (écouteur sans flux) : iperf3 n'a rien perdu sur ce pair
    assert alert("P", lin(sock={"5201": 400}, rcvbuf=400, lost=0, peer_lost={"W1": 0}), PEERS)["anomalous"] is False


def test_a_few_drops_stay_below_the_threshold():
    n = ll.ALERT_MIN_DROPS - 1
    assert alert("P", lin(sock={"5201": n}, rcvbuf=n, lost=n, peer_lost={"W1": n}), PEERS) is None  # tenue


def test_bidir_keepalives_alone_do_not_alert():
    # 600 s : 40 keepalives + 5 de marge tombent sur la socket émettrice du serveur iperf3, jamais lue
    r = lin(sock={"5201": 45}, rcvbuf=45, lost=30, peer_lost={"W1": 30})
    assert alert("P", r, PEERS, bidir={"5201"})["anomalous"] is False
    r = lin(sock={"5201": 45 + 25}, rcvbuf=70, lost=30, peer_lost={"W1": 30})
    assert alert("P", r, PEERS, bidir={"5201"})["anomalous"] is True


def test_host_wide_counters_never_open_the_alert():
    """Choix de conception, après quatre audits : la file du noyau et les débordements hors des écouteurs comptent tout
    le trafic du poste, pas les datagrammes de mesure jetés. Aucun seuil sur leur part des pertes d'iperf3 ne séparait le
    poste du réseau quand les deux perdent par rafales : l'alerte battait (jusqu'à 24 ouvertures par jour) ou restait
    ouverte des jours. Ils restent dans le diagnostic de la sonde ; l'alerte ne s'ouvre que sur une preuve."""
    for r in (lin(softnet=300, lost=500), lin(rcvbuf=300, lost=500), lin(rcvbuf=20, softnet=15, lost=25),
              lin(softnet=1000, lost=1000)):
        assert alert("P", r, PEERS)["anomalous"] is False


def test_drops_of_two_listeners_of_one_peer_are_bounded_by_that_peer_loss():
    # audit : un pair dans deux mesh groups a deux écouteurs ; « dropped 40 of the 20 » était possible
    a = alert("P", lin(sock={"5201": 20, "5202": 20}, rcvbuf=40, lost=20, peer_lost={"B": 20}),
                 {"5201": "B", "5202": "B"})
    assert a["explanation"].startswith("Probe P itself dropped 20 of the 20 datagrams")


def test_the_host_never_dropped_more_than_iperf3_lost():
    # audit : sans compte par pair (sonde ancienne) ou écouteur inconnu, « dropped 50 of the 1 » ouvrait l'alerte
    assert alert("P", lin(sock={"5201": 50}, rcvbuf=50, lost=1, peer_lost=None), PEERS) is None  # 1 : n'ouvre rien
    a = alert("P", lin(sock={"9999": 50}, rcvbuf=50, lost=30, peer_lost={"W1": 30}), PEERS)
    assert a["explanation"].startswith("Probe P itself dropped 30 of the 30")


def _poisson(rnd, lam):
    k, p, x = 0, 1.0, 2.718281828 ** -lam
    while True:
        p *= rnd.random()
        if p < x:
            return k
        k += 1


def _openings(make_r, lams, metric="probe_local_loss"):
    """Ouvertures sur 24 h, pire graine : chaque minute, un tirage de Poisson (λ par minute) cumulé sur une fenêtre
    glissante de 10 min, make_r(somme) → statistiques ; verdicts passés à l'AlertBook comme le fil HEALTH."""
    import collections
    import random
    worst = 0
    for lam, seed in [(lam, seed) for lam in lams for seed in range(3)]:
        rnd, book, win, opens = random.Random(seed), bl.AlertBook(), collections.deque(maxlen=10), 0
        for minute in range(24 * 60):
            win.append(_poisson(rnd, lam))
            a = alert("P", make_r(sum(win)), PEERS, metric=metric)
            if a is None:  # entre les deux seuils : l'alerte reste dans son état (lib/st_baseline.health_unknown)
                continue
            v = bl.Verdict(a["anomalous"], 2.0 if a["anomalous"] else 0.0, a["explanation"])
            opens += book.update(("SYNTRAF", "P", "", "probe_local_loss"), v, minute * 60.0).count("open")
        worst = max(worst, opens)
    return worst


def test_the_alert_does_not_flap_around_the_threshold():
    """Audit : même seuil pour ouvrir et fermer sur une fenêtre glissante : autour de 10 pertes / 10 min, l'alerte
    s'ouvrait et se refermait des dizaines de fois par jour (un courriel chaque fois)."""
    def sockets(drops):
        return lin(sock={"5201": drops}, rcvbuf=drops, lost=drops + 5, peer_lost={"W1": drops + 5})
    assert _openings(sockets, (0.5, 0.8, 1.0, 1.2)) <= 3  # 39 avant l'hystérésis


def _bursts(make_r, every_min, size, minutes=24 * 60, metric="probe_local_loss"):
    """Rafales de `size` pertes toutes les `every_min` minutes, puis plus rien la dernière heure : (ouvertures, ouverte à
    la fin). Fenêtre de 10 min pour ouvrir, d'une heure pour tenir (HOLD_WINDOW_S), comme le fait l'état des sondes."""
    book, drops, opens = bl.AlertBook(), [], 0
    for minute in range(minutes + 90):
        drops.append(size if minute % every_min == 0 and minute < minutes else 0)
        a = ll.alerts("P", make_r(sum(drops[-10:]), 600), PEERS,
                      held=make_r(sum(drops[-(ll.HOLD_WINDOW_S // 60):]), ll.HOLD_WINDOW_S))[metric]
        if a is None:
            continue
        v = bl.Verdict(a["anomalous"], 2.0 if a["anomalous"] else 0.0, a["explanation"])
        opens += book.update(("SYNTRAF", "P", "", metric), v, minute * 60.0).count("open")
    return opens, bool(book.open_keys())


def test_bursts_of_drops_send_one_email_not_one_per_burst():
    # audit de 61a2f98 : 12 datagrammes jetés toutes les 15 min refermaient l'alerte entre deux rafales (fenêtre de
    # 10 min) puis la rouvraient : 40 courriels par jour ; tenue sur l'heure : un seul, refermé une heure après la fin
    def sockets(n, span):
        return lin(sock={"5201": n}, rcvbuf=n, lost=n, peer_lost={"W1": n}, span=span)
    for every, size in ((15, 12), (30, 30), (45, 10)):
        assert _bursts(sockets, every, size) == (1, False), (every, size)
    assert _bursts(lambda n, span: lin(tx=n, span=span), 15, 12, metric="probe_send_drops") == (1, False)
    assert _bursts(lambda n, span: lin(nic_err=n, lost=n, span=span), 15, 12, metric="probe_card_errors") == (1, False)


def test_without_the_hour_the_ten_minutes_decide():
    # sonde qui vient de se connecter, serveur redémarré : seule la fenêtre de 10 min existe
    r = lin(sock={"5201": 3}, rcvbuf=3, lost=3, peer_lost={"W1": 3})
    assert ll.alerts("P", r, PEERS, held=None)["probe_local_loss"] is None
    assert ll.alerts("P", lin(), PEERS, held=None)["probe_local_loss"]["anomalous"] is False


def test_send_and_card_drops_do_not_flap_around_the_threshold():
    assert _openings(lambda tx: lin(tx=tx), (0.5, 0.8, 1.0, 1.2), metric="probe_send_drops") <= 3
    assert _openings(lambda err: lin(nic_err=err, lost=200), (0.5, 0.8, 1.0, 1.2), metric="probe_card_errors") <= 3


def test_a_stray_send_or_card_error_does_not_hold_an_alert_open():
    # audit de 1e9965f : 1 rejet à l'envoi (compteur de tout le poste) toutes les 10 min gardait ouverte pendant des
    # jours une alerte ouverte par les sockets d'iperf3, avec son texte d'origine : une alerte par cause
    book, events = bl.AlertBook(), []
    sockets = lin(sock={"5201": 40}, rcvbuf=40, lost=55, peer_lost={"W1": 55})
    for minute, r in enumerate([sockets] * 10 + [lin(tx=1, nic_err=1, lost=1)] * 60):
        before = set(book.open_keys())
        bl.evaluate_health(snap(ll.alerts("P", r, PEERS)), now=minute * 60.0, book=book)
        after = set(book.open_keys())
        events += [("open", k[3], minute) for k in after - before] + [("close", k[3], minute) for k in before - after]
    assert [(e, m) for e, m, _ in events] == [("open", "probe_local_loss"), ("close", "probe_local_loss")]
    assert not book.open_keys()


def test_between_the_two_thresholds_the_alert_keeps_its_state():
    n = ll.ALERT_CLOSE_DROPS
    assert alert("P", lin(sock={"5201": n}, rcvbuf=n, lost=n, peer_lost={"W1": n}), PEERS) is None
    n = ll.ALERT_CLOSE_DROPS - 1
    assert alert("P", lin(sock={"5201": n}, rcvbuf=n, lost=n, peer_lost={"W1": n}), PEERS)["anomalous"] is False


def test_card_errors_alert_only_when_iperf3_lost_datagrams():
    a = alert("P", lin(nic_err=30, lost=12), PEERS, metric="probe_card_errors")
    assert a["anomalous"] is True
    assert a["explanation"] == ("Network card of probe P: 30 receive errors in the last 10 min while iperf3 lost 12: "
                                "check the cable, the duplex setting and the card driver")
    assert alert("P", lin(nic_err=30, lost=0), PEERS, metric="probe_card_errors")["anomalous"] is False


def test_send_drops_alert_because_the_peers_count_them_as_losses():
    a = alert("P", lin(tx=25), PEERS, metric="probe_send_drops")
    assert a["anomalous"] is True
    assert a["explanation"] == ("Probe P dropped 25 datagrams while sending in the last 10 min: "
                                "its peers count them as losses")


def test_a_refused_buffer_alerts():
    a = alert("P", lin(rmax=100000), PEERS, wanted_buffer=4194304)
    assert a["anomalous"] is True
    assert a["explanation"] == ("Flows of probe P ask for a 4194304-byte UDP buffer, the host grants at most 200000: "
                                "iperf3 refuses to measure")


def test_windows_alerts_on_its_card_and_send_drops_only():
    # le tampon d'une socket qui déborde est invisible sous Windows : l'alerte ne s'y ouvre jamais, mais une alerte
    # ouverte avant (ancienne version, sonde réinstallée sous un autre système) se referme (audit de 134a3b5)
    a = ll.alerts("P", win(lost=500, delivered=400000), {})
    assert a["probe_local_loss"] == {"anomalous": False, "explanation": "Drops in the UDP buffers of probe P cannot be counted on its system"}
    assert ll.alerts("P", dict(win(), os="other"), {})["probe_local_loss"]["anomalous"] is False
    assert a["probe_card_errors"]["anomalous"] is False and a["probe_send_drops"]["anomalous"] is False
    assert alert("P", win(lost=500, nic_err=40), {}, metric="probe_card_errors")["anomalous"] is True
    assert alert("P", win(tx=40), {}, metric="probe_send_drops")["anomalous"] is True


def test_the_self_test_traffic_is_set_aside():
    # pendant l'auto-test, ses débordements sur la boucle locale ne sont pas des pertes de mesure
    r = lin(rcvbuf=5000, softnet=100, lost=40)
    assert alert("P", r, PEERS, selftest={"running": True})["anomalous"] is False


# ------------------------------------------------------------------------------------- alerte de santé

def snap(alerts, status="CONNECTED"):
    return {"clients": [{"uid": "P", "declared": True, "status": status, "metrics_buffer": 0,
                         "local_loss_alerts": alerts}]}


def one(verdict, metric="probe_local_loss"):
    return dict(dict.fromkeys(ll.LOCAL_ALERTS), **{metric: verdict})


def checks(s):
    return {c["metric"]: c for c in bl.health_checks(s) if c["subject"] == "P"}


def test_the_health_check_carries_the_verdict():
    a = {"anomalous": True, "explanation": "Probe P dropped 25 datagrams while sending in the last 10 min: its peers count them as losses"}
    c = checks(snap(one(a, "probe_send_drops")))["probe_send_drops"]
    assert c["anomalous"] is True and c["explanation"] == a["explanation"]
    assert checks(snap(one(dict(a, anomalous=False))))["probe_local_loss"]["anomalous"] is False
    assert set(checks(snap(ll.alerts("P", lin(), PEERS)))) >= set(ll.LOCAL_ALERTS)


def test_no_health_check_when_it_cannot_be_judged():
    assert not set(ll.LOCAL_ALERTS) & set(checks(snap(None)))  # serveur ou instantané sans verdicts
    assert not set(ll.LOCAL_ALERTS) & set(checks(snap(one(None))))
    assert "probe_local_loss" not in checks(snap(one({"anomalous": True, "explanation": "x"}), status="DISCONNECTED"))


def test_an_open_alert_stays_open_while_it_cannot_be_judged():
    # sonde déconnectée ou redémarrée (historique trop court) : ni refermée ni rouverte (deux courriels pour rien)
    for metric in ll.LOCAL_ALERTS:
        assert (metric, "P") in bl.health_unknown(snap(None))
        assert (metric, "P") in bl.health_unknown(snap(one({"anomalous": False, "explanation": "x"}, metric), "DISCONNECTED"))
    judged = bl.health_unknown(snap(one({"anomalous": False, "explanation": "x"})))
    assert ("probe_local_loss", "P") not in judged and ("probe_send_drops", "P") in judged  # chacune son état


def test_the_status_snapshot_judges_each_connected_probe():
    server_parts()
    from types import SimpleNamespace
    from lib.webui import st_status
    probe = SimpleNamespace(status="CONNECTED", host_stats={"at": 1e12, "cpu_pct": 5})
    for t in (0, 600):
        ll.record(probe, {"os": "linux", "totals": {"nic_tx_dropped": 0 if t == 0 else 30}, "ports": {}}, now=1e12 - 600 + t)
    state = {"config": {"SERVER_CLIENT": [{"UID": "P"}], "MESH_GROUP": []}, "dict_of_clients": {"P": probe},
             "_dict_by_node_generated_config": {}}
    import time
    real = time.time
    try:
        time.time = lambda: 1e12
        row = next(c for c in st_status.clients(state) if c["uid"] == "P")
    finally:
        time.time = real
    assert row["local_loss_alerts"]["probe_send_drops"]["anomalous"] is True
    assert "30 datagrams while sending" in row["local_loss_alerts"]["probe_send_drops"]["explanation"]
    assert row["local_loss_alerts"]["probe_local_loss"]["anomalous"] is False


# ------------------------------------------------------------------------- index des flux (une passe)

GENERATED = {
    "A": {"CONNECTORS": {"a1": {"UID_SERVER": "B", "PORT": 5201, "BIDIR": True, "SOCKET_BUFFER": "2M"},
                         "a2": {"UID_SERVER": "C", "PORT": 5202, "SOCKET_BUFFER": "512K"}}},
    "B": {"CONNECTORS": {"b1": {"UID_SERVER": "C", "PORT": 5203}}},
    "C": {"CONNECTORS": {"c1": {"UID_SERVER": "A", "PORT": 5204, "BIDIR": True}, "c2": {"UID_SERVER": "A",
                                                                                        "PORT": ""}}},
    "D": None,
}


def test_the_index_gives_what_the_per_probe_functions_give():
    idx = ll.probe_index(GENERATED)
    for uid in ("A", "B", "C", "D", "E"):
        got = idx.get(uid, ll.EMPTY_INDEX)
        assert got["wanted_buffer"] == ll.wanted_buffer(GENERATED, uid), uid
        assert got["bidir"] == ll.bidir_ports(GENERATED, uid), uid


def test_the_snapshot_reads_the_flows_once_whatever_the_number_of_probes(monkeypatch):
    # audit : wanted_buffer et bidir_ports parcouraient tous les flux pour chaque sonde (O(N³) en maillage complet,
    # 1,7 s par instantané à 200 sondes, à chaque /status, /metrics, flux SSE et minute de santé)
    import pytest
    server_parts()
    from types import SimpleNamespace
    from lib.webui import st_status
    calls = []
    real = ll.probe_index
    monkeypatch.setattr(ll, "probe_index", lambda g: calls.append(1) or real(g))
    monkeypatch.setattr(ll, "wanted_buffer", lambda *a: pytest.fail("parcours par sonde"))
    monkeypatch.setattr(ll, "bidir_ports", lambda *a: pytest.fail("parcours par sonde"))
    probes = {u: SimpleNamespace(status="CONNECTED", host_stats=None) for u in "ABC"}
    for p in probes.values():
        p.host_stats = {"at": 1e18, "cpu_pct": 1}
        ll.record(p, {"os": "linux", "totals": {}, "ports": {}}, now=1e18 - 120)
        ll.record(p, {"os": "linux", "totals": {}, "ports": {}}, now=1e18)
    state = {"config": {"SERVER_CLIENT": [{"UID": u} for u in "ABC"], "MESH_GROUP": []},
             "dict_of_clients": probes, "_dict_by_node_generated_config": GENERATED}
    monkeypatch.setattr(st_status.st_host_stats.time, "time", lambda: 1e18)
    rows = st_status.clients(state)
    assert len(calls) == 1
    assert all(r["local_loss_alerts"]["probe_local_loss"] is not None for r in rows)


def test_a_failing_verdict_is_logged_not_silent(monkeypatch, caplog):
    import pytest
    server_parts()
    from lib.webui import st_status
    monkeypatch.setattr(st_status, "_LOCAL_LOSS_LOGGED", 0.0)
    monkeypatch.setattr(ll, "alerts", lambda *a, **k: 1 / 0)
    host = {"local_loss": {"os": "linux", "span_s": 600, "totals": {}, "ports": {}}}
    with caplog.at_level("WARNING"):
        assert st_status._local_loss_alerts("P", host, {}, {}) == dict.fromkeys(ll.LOCAL_ALERTS)
        assert st_status._local_loss_alerts("P", host, {}, {}) == dict.fromkeys(ll.LOCAL_ALERTS)
    assert sum("LOCAL LOSS ALERT NOT JUDGED" in r.message for r in caplog.records) == 1  # une fois par période


def test_an_alert_opened_by_the_former_share_rule_keeps_its_french_text():
    # audit de 61a2f98 : une alerte ouverte avant que la règle de part ne soit retirée (reprise au démarrage, ou
    # gardée dans l'historique) garde son texte ; sa traduction reste tant que l'historique peut le contenir
    from lib import st_i18n
    old = ("Probe P may have dropped up to 80 of the 100 datagrams iperf3 lost in the last 10 min "
           "(UDP buffer or kernel queue of the host): see the probe diagnosis")
    assert st_i18n.translate(old, "fr").startswith("La sonde P a peut-être jeté jusqu'à 80 des 100 datagrammes")
