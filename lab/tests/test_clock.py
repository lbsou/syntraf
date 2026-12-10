"""Horloge des sondes : écart au serveur mesuré en continu (échange à 4 horodatages, comme NTP), dérive, alertes."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_baseline as bl  # noqa: E402
from lib import st_clock as ck  # noqa: E402


def test_the_four_timestamps_give_the_offset_without_the_network_delay():
    # sonde en retard de 2 s ; 40 ms de trajet dans chaque sens ; 1 ms de traitement au serveur
    t1 = 1000.0                   # envoi (horloge de la sonde)
    t2 = t1 + 2 + 0.040           # réception (horloge du serveur)
    t3 = t2 + 0.001               # réponse (serveur)
    t4 = t3 - 2 + 0.040           # réception (sonde)
    offset, delay = ck.sample(t1, t2, t3, t4)
    assert offset == pytest.approx(2.0) and delay == pytest.approx(0.080)


def exchange(client, tracker, true_offset, at, delay=0.010):
    """Un AWAITING_COMMAND : la sonde horodate, le serveur répond, la sonde note l'arrivée."""
    t1 = at - true_offset
    payload = client.request(t1)
    t2 = at + delay / 2
    t3 = t2 + 0.0005
    tracker.exchange(payload, t2, t3)
    client.replied(t1, t3 - true_offset + delay / 2)


def test_the_server_measures_each_probe_continuously_from_the_command_polls():
    client, tracker = ck.ClientClock(), ck.ClockTracker()
    first = client.request(100.0)  # premier échange : rien à rapporter encore (SYNC : horloge SYNTRAF de la sonde)
    assert first["T1"] == 100.0 and "PREV_T1" not in first and "PREV_T4" not in first
    for i in range(10):
        exchange(client, tracker, true_offset=-0.250, at=1000 + 2 * i)  # sonde en avance de 250 ms
    est = tracker.estimate(now=1020)
    assert est["offset_ms"] == pytest.approx(-250, abs=1) and est["delay_ms"] == pytest.approx(10, abs=1)
    assert est["drift_ppm"] is None  # moins d'une heure d'historique


def test_the_estimate_keeps_the_least_delayed_exchange():
    tracker = ck.ClockTracker()
    tracker.add(1000, offset=0.120, delay=0.300)   # trajet chargé : asymétrie, écart faussé
    tracker.add(1001, offset=0.002, delay=0.004)
    tracker.add(1002, offset=0.090, delay=0.200)
    assert tracker.estimate(now=1003)["offset_ms"] == pytest.approx(2)


def test_a_free_running_clock_shows_its_drift_in_ppm():
    tracker = ck.ClockTracker()
    for minute in range(90):  # la sonde gagne 20 µs par seconde (20 ppm) : l'écart serveur - sonde diminue
        t = 10000 + 60 * minute
        tracker.add(t, offset=0.5 - 20e-6 * (t - 10000), delay=0.005)
    est = tracker.estimate(now=10000 + 60 * 90)
    assert est["drift_ppm"] == pytest.approx(20, abs=0.5)


def test_an_old_server_or_probe_is_simply_not_measured():
    tracker = ck.ClockTracker()
    tracker.exchange("", 1000.0, 1000.001)         # ancienne sonde : AWAITING_COMMAND sans charge
    tracker.exchange({"T1": "x", "PREV_T1": None}, 1001.0, 1001.001)
    assert tracker.estimate(now=1002) is None


def test_the_tracker_lives_on_the_server_side_client_object():
    obj = SimpleNamespace()
    assert ck.tracker(obj) is ck.tracker(obj)


def snap(offset=None, drift=None, status="CONNECTED"):
    return {"clients": [{"uid": "P1", "declared": True, "status": status, "status_since": "x", "metrics_buffer": 0,
                         "clock_offset_ms": offset, "clock_drift_ppm": drift}],
            "databases": [], "threads": [], "queue_length": 0}


def checks(s, settings=None):
    return {c["metric"]: c for c in bl.health_checks(s, settings) if c["subject"] == "P1"}


def test_health_flags_a_probe_whose_clock_is_off_or_drifting():
    c = checks(snap(offset=-1800.0, drift=0.1))
    assert c["probe_clock_offset"]["anomalous"] and "1.8 s" in c["probe_clock_offset"]["explanation"]
    assert not c["probe_clock_drift"]["anomalous"]
    c = checks(snap(offset=600.0, drift=42.0))
    assert not c["probe_clock_offset"]["anomalous"] and c["probe_clock_drift"]["anomalous"]
    assert "3.6 s per day" in c["probe_clock_drift"]["explanation"] and "NTP" in c["probe_clock_drift"]["explanation"]


def test_a_drift_counts_only_once_the_offset_passes_half_the_limit():
    """Production, 2026-12-08 : poste Windows synchronisé (écart 128 ms), dérive mesurée +55, -15, +20, +27, +34 ppm
    au fil des recalages du service de temps ; l'alerte s'ouvrait et se fermait 8 fois par jour. Une horloge vraiment
    libre dépasse vite la moitié du seuil d'écart : la dérive ne compte qu'au-delà (décision de l'utilisateur)."""
    assert not checks(snap(offset=128.2, drift=51.08))["probe_clock_drift"]["anomalous"]
    assert not checks(snap(offset=-500.0, drift=-51.0))["probe_clock_drift"]["anomalous"]
    assert checks(snap(offset=-500.1, drift=-51.0))["probe_clock_drift"]["anomalous"]
    s = bl.Settings.from_config({"GLOBAL": {"CLOCK_OFFSET_MAX_MS": "50", "CLOCK_DRIFT_MAX_PPM": "5"}})
    assert not checks(snap(offset=20.0, drift=6.0), s)["probe_clock_drift"]["anomalous"]


def test_no_clock_check_without_a_measure_or_for_a_disconnected_probe():
    assert "probe_clock_offset" not in checks(snap())
    assert "probe_clock_offset" not in checks(snap(offset=5000.0, status="DISCONNECTED"))


def test_the_clock_limits_come_from_the_global_settings():
    s = bl.Settings.from_config({"GLOBAL": {"CLOCK_OFFSET_MAX_MS": "50", "CLOCK_DRIFT_MAX_PPM": "5"}})
    assert (s.clock_offset_max_ms, s.clock_drift_max_ppm) == (50.0, 5.0)
    c = checks(snap(offset=80.0, drift=6.0), s)
    assert c["probe_clock_offset"]["anomalous"] and c["probe_clock_drift"]["anomalous"]
    d = bl.Settings.from_config({})
    assert (d.clock_offset_max_ms, d.clock_drift_max_ppm) == (ck.OFFSET_MAX_MS, ck.DRIFT_MAX_PPM)


# --------------------------------------------------- latence aller simple : référence du serveur (tâche 1)

def _mesh():
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire sinon)
    from lib import st_mesh
    return st_mesh


class _Capture:
    def __init__(self):
        self.data = b""

    def sendall(self, data):
        self.data += data

    def message(self):
        import json
        return json.loads(self.data[4:].decode("utf-8"))


def test_server_now_is_monotonic_from_a_wall_origin():
    import time
    a = ck.server_now()
    b = ck.server_now()
    assert b >= a and abs(a - time.time()) < 1.0
    assert isinstance(ck.SERVER_EPOCH, str) and len(ck.SERVER_EPOCH) == 16
    int(ck.SERVER_EPOCH, 16)


def test_sock_send_adds_the_server_instants_when_asked():
    st_mesh = _mesh()
    s = _Capture()
    t2 = ck.server_now()
    st_mesh.sock_send(s, "", "NOP", clock_t2=t2)
    clock = s.message()["CLOCK"]
    assert clock["T2"] == t2 and clock["T3"] >= t2 and clock["EPOCH"] == ck.SERVER_EPOCH


def test_sock_send_without_clock_is_unchanged():
    st_mesh = _mesh()
    s = _Capture()
    st_mesh.sock_send(s, {"A": 1}, "X")
    assert s.message() == {"COMMAND": "X", "PAYLOAD": {"A": 1}}


def test_the_nop_and_the_commands_carry_the_server_instants(monkeypatch):
    st_mesh = _mesh()
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, c, **kw: sent.append((c, kw.get("clock_t2"))))
    st_mesh.server_awaiting_commands("NODE_A", {}, None, clock_t2=12.5)
    st_mesh.server_awaiting_commands("NODE_A", {"NODE_A": [{"ACTION": "RESTART_CLIENT"}]}, None, clock_t2=13.5)
    assert sent == [("NOP", 12.5), ("RESTART_CLIENT", 13.5)]


# --------------------------------------------------- latence aller simple : horloge SYNTRAF de la sonde (tâche 2)

class _Server:
    """Référence du serveur vue depuis la monotone de la sonde : ref(m) = m + offset(m)."""

    def __init__(self, offset=2.5, ppm=0.0):
        self.offset, self.ppm = offset, ppm

    def ref(self, m):
        return m + self.offset + self.ppm * 1e-6 * m

    def exchange(self, clock, at, out=0.0005, back=0.0005, epoch="e0"):
        t2 = self.ref(at + out)
        t3 = t2 + 0.0002
        t4 = at + out + 0.0002 + back
        clock.add(at, t2, t3, t4, epoch)
        return t4


def test_not_synced_before_the_first_exchange():
    c = ck.SyntrafClock()
    assert c.now(10.0) is None and c.bound_ms(10.0) is None and not c.synced(10.0)


def test_the_offset_comes_from_the_exchange_with_the_smallest_bound():
    c, srv = ck.SyntrafClock(), _Server(offset=2.5)
    srv.exchange(c, 0.0, 0.0025, 0.0025)   # 5 ms aller-retour
    srv.exchange(c, 1.0, 0.0005, 0.0005)   # 1 ms
    srv.exchange(c, 2.0, 0.0015, 0.0015)   # 3 ms
    assert c.synced(3.0)
    assert c.now(3.0) == pytest.approx(srv.ref(3.0), abs=0.0002)
    assert 0.5 < c.bound_ms(3.0) < 0.8   # 0,5 (trajet/2) + 100 ppm × 2 s + 0,05


def test_a_correction_glides_at_most_half_a_millisecond_per_second():
    c, srv = ck.SyntrafClock(), _Server(offset=0.0)
    for m in range(0, 100):
        srv.exchange(c, float(m))
    srv.offset = 0.010                       # la référence avance de 10 ms
    prev = c.now(100.0)
    for m in range(100, 140):
        srv.exchange(c, float(m))
        cur = c.now(m + 1.0)
        assert cur - prev - 1.0 <= 0.0005 + 1e-6   # jamais de saut
        if m == 100:
            assert c.bound_ms(m + 1.0) > 9.0        # l'écart restant à glisser est dans la borne
        prev = cur
    assert c.now(140.0) == pytest.approx(srv.ref(140.0), abs=0.0003)


def test_the_drift_is_corrected_after_five_minutes():
    c, srv = ck.SyntrafClock(), _Server(offset=2.0, ppm=10.0)
    for m in range(0, 400):
        srv.exchange(c, float(m))
    # plus d'échange pendant 60 s : 10 ppm × 60 s = 0,6 ms sans correction
    assert c.now(460.0) == pytest.approx(srv.ref(460.0), abs=0.0002)


def test_an_epoch_change_steps_at_once_and_unsyncs_for_30_s():
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    for m in range(0, 50):
        srv.exchange(c, float(m))
    srv.offset = 6.0
    srv.exchange(c, 50.0, epoch="e1")
    assert c.now(50.5) == pytest.approx(srv.ref(50.5), abs=0.0002)   # saut permis
    assert not c.synced(60.0)
    for m in range(51, 85):
        srv.exchange(c, float(m), epoch="e1")
    assert c.synced(85.0)


def test_without_the_server_the_bound_grows_then_the_clock_unsyncs():
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    for m in range(0, 30):
        srv.exchange(c, float(m))
    assert c.bound_ms(100.0) > c.bound_ms(40.0)
    assert c.synced(600.0) and not c.synced(631.0) and c.now(631.0) is not None


def test_invalid_server_instants_are_ignored():
    c = ck.SyntrafClock()
    c.add(0.0, float("nan"), 1.0, 0.001, "e0")
    c.add(0.0, 1.0, 1.0, -5.0, "e0")          # trajet négatif
    assert c.now(1.0) is None


def test_the_probe_reports_its_syntraf_clock_in_its_command_polls(monkeypatch):
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    monkeypatch.setattr(ck, "SYNC", c)
    assert ck.ClientClock().request(5.0)["SYNC"] == {"SYNCED": False, "BOUND_MS": None}
    import time
    srv.exchange(c, time.monotonic())
    sync = ck.ClientClock().request(5.0)["SYNC"]
    assert sync["SYNCED"] is True and 0 < sync["BOUND_MS"] < 1


def test_the_probe_feeds_its_clock_from_the_command_reply(monkeypatch):
    st_mesh = _mesh()
    c = ck.SyntrafClock()
    monkeypatch.setattr(ck, "SYNC", c)
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, p, cmd, **kw: None)
    now = ck.server_now()
    monkeypatch.setattr(st_mesh, "client_rcv", lambda s: {"COMMAND": "NOP", "PAYLOAD": "",
                                                           "CLOCK": {"T2": now, "T3": now, "EPOCH": "ab"}})
    st_mesh.client_awaiting_command(None)
    assert c.synced()
    monkeypatch.setattr(st_mesh, "client_rcv", lambda s: {"COMMAND": "NOP", "PAYLOAD": "",
                                                           "CLOCK": {"T2": "x", "T3": now, "EPOCH": "ab"}})
    st_mesh.client_awaiting_command(None)   # instants invalides : ignorés, sans erreur


def test_the_server_keeps_and_shows_the_probe_syntraf_clock():
    obj = SimpleNamespace()
    ck.keep_sync_state(obj, {"T1": 1.0, "SYNC": {"SYNCED": True, "BOUND_MS": 0.42}})
    assert ck.sync_state_of(obj) == {"syntraf_clock_synced": True, "syntraf_clock_bound_ms": 0.42}
    ck.keep_sync_state(obj, {"T1": 1.0, "SYNC": {"SYNCED": "oui", "BOUND_MS": "x"}})
    assert ck.sync_state_of(obj) == {"syntraf_clock_synced": None, "syntraf_clock_bound_ms": None}


def test_the_status_page_shows_the_probe_syntraf_clock():
    from lib.st_global import missing_server_parts
    if missing_server_parts():  # paquets du serveur : image du lab ; une vraie erreur d'import de lib.webui échoue
        pytest.skip("paquets du serveur absents : " + ", ".join(missing_server_parts()))
    from lib.webui import st_status
    obj = SimpleNamespace()
    ck.keep_sync_state(obj, {"SYNC": {"SYNCED": True, "BOUND_MS": 0.42}})
    assert st_status._clock(obj)["syntraf_clock_bound_ms"] == 0.42


# --------------------------------------------------- relecture opus : saut sans changement d'époque (n° 2)

def test_a_jump_without_a_new_epoch_steps_at_once_and_unsyncs_for_30_s():
    # veille de la sonde (la monotone Linux ne compte pas la suspension) : l'écart saute de 2 s
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    for m in range(0, 400):
        srv.exchange(c, float(m))
    srv.offset = 3.0
    srv.exchange(c, 400.0)
    assert c.now(400.5) == pytest.approx(srv.ref(400.5), abs=0.0005)   # recalée d'un coup, pas en 4 000 s
    assert not c.synced(420.0)
    for m in range(401, 440):
        srv.exchange(c, float(m))
    assert c.synced(440.0) and abs(c.drift) < 1e-6


def test_an_impossible_drift_is_not_used():
    c, srv = ck.SyntrafClock(), _Server(offset=1.0, ppm=300.0)   # au-delà de 100 ppm : pas une dérive de quartz
    for m in range(0, 400):
        srv.exchange(c, float(m))
    assert c.drift == 0.0 and c.uncertainty == ck.SYNC_DRIFT_UNKNOWN


# --------------------------------------------------- relecture opus : mineurs

def test_an_unknown_drift_is_assumed_up_to_100_ppm():
    assert ck.SYNC_DRIFT_UNKNOWN == 100e-6   # QPC sous Windows n'est pas discipliné : 50 à 100 ppm entre deux quartz
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    srv.exchange(c, 0.0)
    assert c.bound_ms(10.0) >= 1.0   # 100 ppm × 10 s


def test_the_glide_credit_does_not_build_up_between_reads():
    c, srv = ck.SyntrafClock(), _Server(offset=0.0)
    srv.exchange(c, 0.0)
    c.now(10.0)
    for m in range(11, 100):   # échanges sans lecture de l'horloge
        srv.exchange(c, float(m))
    srv.offset = 0.010
    srv.exchange(c, 100.0)
    assert c.now(100.5) - 100.5 <= 0.0005 * 0.5 + 0.0001   # pas les 10 ms d'un coup


# --------------------------------------------------- lab : chemin qui devient asymétrique en cours de fenêtre

def test_a_path_that_turns_asymmetric_never_gets_a_bound_smaller_than_the_error():
    # lab, c3 : 200 s de chemin propre (0,3 ms), puis un retard de 8 à 16 ms en sortie de la sonde seulement ; la dérive
    # tirée à travers ce changement était fausse (~16 ppm) avec une incertitude de 2 ppm : erreur 2,7 ms, borne 1,2 ms
    import random
    rnd = random.Random(1)
    c, srv = ck.SyntrafClock(), _Server(offset=0.0)
    for m in range(0, 200):
        srv.exchange(c, float(m), 0.00015, 0.00015)
    for m in range(200, 600):
        srv.exchange(c, float(m), rnd.uniform(0.008, 0.016), 0.0001)
        if m % 10 == 0:
            err_ms = abs(c.now(m + 0.5) - srv.ref(m + 0.5)) * 1000
            assert err_ms <= c.bound_ms(m + 0.5), (m, err_ms, c.bound_ms(m + 0.5))


@pytest.mark.parametrize("scenario", ["symmetric_jitter", "asymmetric_always", "turns_asymmetric", "turns_clean",
                                      "flapping"])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_the_bound_always_covers_the_error(scenario, seed):
    import random
    rnd = random.Random(seed)
    c, srv = ck.SyntrafClock(), _Server(offset=0.7, ppm=10.0)

    def delays(m):
        dirty = {"symmetric_jitter": False, "asymmetric_always": True, "turns_asymmetric": m >= 250,
                 "turns_clean": m < 250, "flapping": (m // 90) % 2 == 1}[scenario]
        if scenario == "symmetric_jitter":
            return rnd.uniform(0.002, 0.03), rnd.uniform(0.002, 0.03)
        return (rnd.uniform(0.008, 0.016), 0.0001) if dirty else (0.00015, 0.00015)
    for m in range(0, 900):
        out, back = delays(m)
        srv.exchange(c, float(m), out, back)
        if m % 7 == 0 and m > 0:
            err_ms = abs(c.now(m + 0.5) - srv.ref(m + 0.5)) * 1000
            assert err_ms <= c.bound_ms(m + 0.5) + 1e-6, (m, err_ms, c.bound_ms(m + 0.5))

def test_a_suspended_probe_is_not_synced_until_the_next_exchange(monkeypatch):
    """Chasse (P3-1) : sous Linux la monotone s'arrête pendant la veille ; au réveil l'horloge SYNTRAF a pris tout le
    temps de la veille de retard, mais restait « synchronisée » avec une petite borne jusqu'au prochain échange."""
    import time as _time
    c = ck.SyntrafClock()
    m = _time.monotonic()
    c.add(m, m + 0.5, m + 0.5, m + 0.001, "e0")
    assert c.synced()
    wall = _time.time
    monkeypatch.setattr(ck.time, "time", lambda: wall() + 3600.0)   # une heure de veille : la monotone n'a pas bougé
    assert not c.synced()
    m = _time.monotonic()
    c.add(m, m + 3600.5, m + 3600.5, m + 0.001, "e0")              # échange suivant : recalage (puis maintien)
    assert c.synced(m + ck.SYNC_EPOCH_HOLD_S + 1)


def test_server_instants_beyond_the_ntp_era_are_ignored():
    """Chasse (P3-3) : un instant du serveur hors de l'ère NTP (avant 1970 ou après 2036) faisait échouer la mise en
    forme de chaque écho (struct.error) : la sonde perdait aussi le RTT de ses pairs."""
    for bad in (1e12, 3e9, -5e9, 1e300):
        c = ck.SyntrafClock()
        c.add(1000.0, bad, bad, 1000.001, "e0")
        assert c.now(1000.0) is None, bad


# --------------------------------------------------- défauts mineurs de la chasse

def test_one_read_gives_the_time_its_bound_and_its_epoch_together():
    """P4-3 : l'heure, sa borne et l'époque lues d'un seul tenant (un changement d'époque entre deux lectures séparées
    donnait une heure sans borne, ou une heure de l'ancienne époque étiquetée de la nouvelle)."""
    c, srv = ck.SyntrafClock(), _Server(offset=2.5)
    for m in range(0, 5):
        srv.exchange(c, float(m))
    t, bound, tag = c.read(5.0)
    assert t == c.now(5.0) and bound == c.bound_ms(5.0) and tag == c.epoch_tag()
    assert ck.SyntrafClock().read(5.0) is None
    srv.exchange(c, 6.0, epoch="e1")   # nouvelle époque : maintien, rien à lire
    assert c.read(7.0) is None


def test_a_small_jump_never_leaves_a_bound_smaller_than_the_error():
    """P4-2 : un saut de l'écart sous la marge de recalage franc (50 ms), suivi d'échanges plus lents que le meilleur
    d'avant (lien WAN), laissait l'estimation sur l'ancien échange : erreur 20 ms pour une borne de 0,3 ms."""
    c, srv = ck.SyntrafClock(), _Server(offset=1.0)
    for m in range(0, 400):
        srv.exchange(c, float(m), 0.00015, 0.00015)
    srv.offset = 1.020
    for m in range(400, 700):
        srv.exchange(c, float(m), 0.002, 0.002)
        err_ms = abs(c.now(m + 0.5) - srv.ref(m + 0.5)) * 1000
        assert err_ms <= c.bound_ms(m + 0.5) + 1e-6, (m, err_ms, c.bound_ms(m + 0.5))
    assert c.synced(700.0)   # pas de maintien : la correction glisse, la borne la couvre
