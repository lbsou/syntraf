"""MTU du chemin (lib/st_pmtu.py) : options « ne pas fragmenter », paquets de sondage, recherche dichotomique qui ne
confond pas une perte avec un paquet trop gros, points SYNTRAF_PMTU (un par sens mesuré, jamais inventé)."""
import errno
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_pmtu as p, st_twamp  # noqa: E402

TARGET = {"peer": "NODE_B", "me": "NODE_A", "mesh_group": "VOIX", "dscp": 46, "address": "10.0.0.2", "interval": 1}


def test_df_options_per_platform():
    assert p.df_options("Linux") == [(0, 10, 3)]
    assert p.df_options("Windows") == [(0, 14, 1)]
    assert p.df_options("Darwin") == [(0, 28, 1)]
    assert p.df_options("SunOS") is None


def test_emsgsize_is_too_big_on_every_system():
    assert p.is_too_big(OSError(errno.EMSGSIZE, "Message too long"))
    win = OSError("WSAEMSGSIZE")
    win.winerror = 10040
    assert p.is_too_big(win)
    assert not p.is_too_big(OSError(errno.ECONNREFUSED, "refused"))


def test_probe_packet_has_the_requested_ip_size_and_mark():
    pkt = p.probe_packet(7, 1400, 46, full_reply=True)
    assert len(pkt) == 1400 - p.HEADERS and p.wants_full_reply(pkt)
    assert st_twamp.parse_sender(pkt)["seq"] == 7 and st_twamp.parse_sender(pkt)["dscp"] == 46
    small = p.probe_packet(8, 600, 0, full_reply=False)
    assert len(small) == 600 - p.HEADERS and not p.wants_full_reply(small)


def test_an_old_style_packet_does_not_ask_a_full_reply():
    assert not p.wants_full_reply(st_twamp.sender_packet(1, 0.0, 46))
    assert not p.wants_full_reply(b"short")


def test_the_full_reply_mark_is_read_back():
    reply = bytearray(200)
    assert not p.full_reply_mark(bytes(reply))
    p.mark_full_reply(reply)
    assert p.full_reply_mark(bytes(reply)) and not p.full_reply_mark(b"tiny")


def threshold(limit):
    return lambda n: "ok" if n <= limit else "big"


@pytest.mark.parametrize("limit", [576, 1280, 1400, 1420, 1499, 1500])
def test_search_finds_the_largest_size_that_passes(limit):
    assert p.search(threshold(limit)) == limit


def test_search_gives_nothing_when_even_the_smallest_fails():
    assert p.search(lambda n: "lost") is None and p.search(lambda n: "big") is None


def test_a_loss_is_retried_before_concluding_too_big():
    # 30 % de pertes : jamais une MTU fausse ; au pire pas de mesure (pas de point plutôt qu'une valeur inventée)
    rng = random.Random(42)
    found = []
    for _ in range(200):
        def try_size(n, limit=1400):
            if n > limit:
                return "lost"  # DF : jeté sur le chemin, pas de réponse
            return "lost" if rng.random() < 0.3 else "ok"
        found.append(p.search(try_size))
    measured = [f for f in found if f is not None]
    assert all(1400 - 8 <= f <= 1400 for f in measured) and len(measured) >= 180


def test_points_are_one_per_measured_direction():
    out_only = p.points(TARGET, 1500, None, False, 1000)
    assert [(x["tags"]["SRC"], x["tags"]["DST"], x["fields"]["BYTES"]) for x in out_only] == [("NODE_A", "NODE_B", 1500)]
    both = p.points(TARGET, 1500, 1400, False, 1000)
    rev = [x for x in both if x["tags"]["SRC"] == "NODE_B"][0]
    assert rev["tags"]["DST"] == "NODE_A" and rev["fields"]["BYTES"] == 1400 and rev["fields"]["CAPPED"] == 0
    capped = [x for x in p.points(TARGET, 1500, 1500, True, 1000) if x["tags"]["SRC"] == "NODE_B"][0]
    assert capped["fields"]["CAPPED"] == 1
    assert all("CAPPED" not in x["tags"] for x in both)  # un champ : une seule série par sens, quel que soit l'état
    for x in both:
        assert x["measurement"] == "SYNTRAF_PMTU" and x["tags"]["SERVER"] == "NODE_A" and x["tags"]["CLIENT"] == "NODE_B"
        assert x["tags"]["MESH_GROUP"] == "VOIX" and isinstance(x["fields"]["BYTES"], int)


def test_no_point_without_measure():
    assert p.points(TARGET, None, None, False, 1000) == []


def test_the_df_options_are_accepted_by_this_system():
    # constantes codées en dur : vérifiées pour de vrai sur chaque système (Windows ici, Linux dans l'image du lab)
    s = p.df_socket(46)
    assert s is not None
    try:
        s.sendto(b"\0" * (1500 - p.HEADERS), ("127.0.0.1", 9))  # une taille d'interface ordinaire passe en local
    except OSError as exc:
        assert not p.is_too_big(exc), exc
    finally:
        s.close()


# ------------------------------------------------------------------------------------------ lot d'audit « MTU 1 »

def test_the_guard_keeps_a_pmtu_point_only_for_the_pair_of_the_probe():
    from lib import st_channel_guard as guard
    tags = {"SERVER": "A", "CLIENT": "B", "SRC": "A", "DST": "B"}
    point = lambda **t: {"measurement": "SYNTRAF_PMTU", "tags": dict(tags, **t), "fields": {"BYTES": 1500}}  # noqa: E731
    good = [point(), point(SRC="B", DST="A")]
    forged = [point(SRC="X", DST="Y"), point(SRC="A", DST="A"), point(SRC="B", DST="X"), point(DST="X"),
              point(SRC=["A"], DST="B"), point(SRC="B", DST="B", CLIENT="B")]
    kept, dropped = guard.authorized_points(good + forged, "A")
    assert kept == good and dropped == len(forged)
    # les autres mesures ne changent pas : seul SERVER compte
    latency = {"measurement": "SYNTRAF_LATENCY", "tags": {"SERVER": "A", "CLIENT": "B"}, "fields": {}}
    assert guard.authorized_points([latency], "A") == ([latency], 0)


class FakePathSocket:
    """Socket DF simulée vers un chemin de MTU `mtu` : au-delà, jeté ; avec icmp=True, comme sous Linux, le « trop gros »
    ICMP remonte en EMSGSIZE à la lecture suivante de la socket connectée."""

    def __init__(self, mtu, icmp=True):
        import socket
        self.mtu, self.icmp, self.sent, self.queue = mtu, icmp, [], []
        self._a, self._b = socket.socketpair()

    def connect(self, address):
        pass

    def fileno(self):
        return self._a.fileno()

    def send(self, pkt):
        size = len(pkt) + p.HEADERS
        self.sent.append(size)
        if size > self.mtu:
            if self.icmp:
                self.queue.append(OSError(errno.EMSGSIZE, "Message too long"))
                self._b.send(b"x")
            return len(pkt)
        self.queue.append(bytes(st_twamp.reflect(pkt, 1.0, 1.0, 1)))
        self._b.send(b"x")
        return len(pkt)

    def recv(self, n):
        self._a.recv(1)
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self._a.close()
        self._b.close()


def test_an_icmp_too_big_read_on_the_socket_is_a_big_not_a_loss(monkeypatch):
    sock = FakePathSocket(1400)
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "SEND_SPACING_S", 0)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.05)
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1) == (1400, None, False)
    too_big = [s for s in sock.sent if s > 1400]
    # « trop gros » reconnu tout de suite : pas TRIES envois par taille (une perte, elle, est réessayée)
    assert too_big and len(too_big) <= 2 * len(set(too_big))


def test_without_an_icmp_a_silent_drop_is_still_retried(monkeypatch):
    sock = FakePathSocket(1400, icmp=False)
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "SEND_SPACING_S", 0)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.02)
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] == 1400
    assert sock.sent.count(1500) >= p.TRIES


def sweeps(monkeypatch, results):
    """measure_pmtu remplacée : renvoie les résultats donnés, dans l'ordre ; retourne la liste des appels."""
    calls, queue = [], list(results)

    def fake(target, port, stop=None):
        calls.append(stop)
        return queue.pop(0)
    monkeypatch.setattr(st_twamp, "measure_pmtu", fake)
    return calls


def test_a_lower_result_is_published_only_after_a_second_sweep_and_the_larger_wins(monkeypatch):
    calls = sweeps(monkeypatch, [(1268, None, False), (1400, None, False)])
    assert st_twamp.confirmed_pmtu(TARGET, 1, (1400, None)) == (1400, None, False) and len(calls) == 2
    calls = sweeps(monkeypatch, [(1268, None, False), (1300, None, False)])
    assert st_twamp.confirmed_pmtu(TARGET, 1, (1400, None)) == (1300, None, False) and len(calls) == 2


def test_no_second_sweep_when_the_result_is_not_lower(monkeypatch):
    for first in ((1400, None, False), (1500, None, False), (None, None, False)):
        calls = sweeps(monkeypatch, [first])
        assert st_twamp.confirmed_pmtu(TARGET, 1, (1400, None)) == first and len(calls) == 1
    calls = sweeps(monkeypatch, [(1268, None, False)])  # rien de publié avant : rien à confirmer
    assert st_twamp.confirmed_pmtu(TARGET, 1, (None, None)) == (1268, None, False) and len(calls) == 1


def test_the_reverse_direction_is_confirmed_too(monkeypatch):
    calls = sweeps(monkeypatch, [(1500, 1200, False), (1500, 1500, True)])
    assert st_twamp.confirmed_pmtu(TARGET, 1, (1500, 1500)) == (1500, 1500, True) and len(calls) == 2


class FakeStop:
    """Event qui s'arrête de lui-même au n-ième wait() : pas d'attente réelle."""

    def __init__(self, after):
        self.after, self.waits = after, 0

    def is_set(self):
        return self.waits >= self.after

    def wait(self, timeout=None):
        self.waits += 1
        return self.is_set()


def accepting_server(monkeypatch, accepts=True):
    import random
    monkeypatch.setattr(random, "uniform", lambda a, b: 0)
    monkeypatch.setattr(st_twamp, "PMTU_SERVER_ACCEPTS", st_twamp.threading.Event())
    if accepts:
        st_twamp.PMTU_SERVER_ACCEPTS.set()


def test_the_loop_publishes_a_drop_only_once_confirmed(monkeypatch):
    accepting_server(monkeypatch)
    # audit n° 2 : le premier balayage sous le plafond est confirmé lui aussi (1400 puis 1268 : 1400 publié) ;
    # ensuite 1300 < 1400 est confirmé par 1350 : 1350 publié
    calls = sweeps(monkeypatch, [(1400, None, False), (1268, None, False), (1300, None, False), (1350, None, False)])
    queued = []
    st_twamp.Manager._pmtu_loop(dict(TARGET, bidir=False), 1, FakeStop(after=3), {}, lambda q, pt: queued.append(pt))
    assert [x["fields"]["BYTES"] for x in queued] == [1400, 1350] and len(calls) == 4


def test_a_stop_during_a_sweep_queues_nothing(monkeypatch):
    accepting_server(monkeypatch)
    stop, queued = FakeStop(after=99), []

    def measure(target, port, stop_=None):
        stop.waits = 99  # l'arrêt est demandé pendant le sondage
        return 1500, None, False
    monkeypatch.setattr(st_twamp, "measure_pmtu", measure)
    st_twamp.Manager._pmtu_loop(dict(TARGET, bidir=False), 1, stop, {}, lambda q, pt: queued.append(pt))
    assert queued == []


def test_measure_pmtu_stops_between_two_tries(monkeypatch):
    sock = FakePathSocket(1400)
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.05)
    stop = FakeStop(after=99)
    real = p.probe_packet

    def packet(*a):
        if len(sock.sent) >= 2:
            stop.waits = 99
        return real(*a)
    monkeypatch.setattr(p, "probe_packet", packet)
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1, stop) == (None, None, False)
    assert len(sock.sent) <= 3


def test_the_probe_does_not_measure_for_a_server_that_does_not_announce_pmtu(monkeypatch):
    accepting_server(monkeypatch, accepts=False)
    calls, queued = sweeps(monkeypatch, [(1500, None, False)] * 3), []
    st_twamp.Manager._pmtu_loop(dict(TARGET, bidir=False), 1, FakeStop(after=3), {}, lambda q, pt: queued.append(pt))
    assert calls == [] and queued == []


def test_the_acceptance_capabilities_are_read_by_the_probe():
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire)
    from lib import st_mesh
    cfg = {"CLIENT": {}}
    st_mesh.client_note_acceptance(cfg, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": {"CAPABILITIES": ["PMTU", 3]}})
    assert cfg["CLIENT"]["_SERVER_CAPABILITIES"] == ["PMTU"]
    st_mesh.client_note_acceptance(cfg, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": None})  # serveur ancien
    assert cfg["CLIENT"]["_SERVER_CAPABILITIES"] == []
    st_mesh.client_note_acceptance(cfg, {"COMMAND": "AUTHENTICATION SUCCESSFUL", "PAYLOAD": {"IPERF3V": {}}})
    assert cfg["CLIENT"]["_SERVER_CAPABILITIES"] == []


def test_the_server_announces_that_it_accepts_pmtu_points(monkeypatch):
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur (import circulaire)
    from lib import st_mesh
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda s, payload, command: sent.append((command, payload)))
    st_mesh.server_send_acceptance("sock", None, None)
    assert sent[0][0] == "AUTHENTICATION SUCCESSFUL" and "PMTU" in sent[0][1]["CAPABILITIES"]


def test_the_manager_follows_the_capabilities_of_the_server_and_the_bidir_flag(monkeypatch):
    import time
    started = []
    monkeypatch.setattr(st_twamp, "PMTU_SERVER_ACCEPTS", st_twamp.threading.Event())
    monkeypatch.setattr(st_twamp.Manager, "_pmtu_loop", staticmethod(lambda t, port, stop, q, enq: started.append(t["bidir"])))
    monkeypatch.setattr(st_twamp.Manager, "_loop", staticmethod(lambda t, port, stop, q, enq: None))
    monkeypatch.setattr(st_twamp, "Reflector", lambda port, allowed=None: type("R", (), {
        "port": port, "start": lambda self: self, "stop": lambda self: None, "set_allowed": lambda self, a: None,
        "set_local_addresses": lambda self, a: None})())
    conn = {"UID_SERVER": "NODE_B", "UID_CLIENT": "NODE_A", "DESTINATION_ADDRESS": "127.0.0.1", "DSCP": 0,
            "MESH_GROUP": "G", "INTERVAL": 1}
    cfg = {"GLOBAL": {"LATENCY_PORT": 18621}, "CLIENT": {"CLIENT_UID": "NODE_A"}, "CONNECTORS": {"c1": conn}}
    m = st_twamp.Manager()
    m.sync(cfg, {}, lambda q, pt: None)
    assert not st_twamp.PMTU_SERVER_ACCEPTS.is_set()
    cfg["CLIENT"]["_SERVER_CAPABILITIES"] = ["PMTU"]
    m.sync(dict(cfg, CONNECTORS={"c1": dict(conn, BIDIR=True)}), {}, lambda q, pt: None)
    assert st_twamp.PMTU_SERVER_ACCEPTS.is_set()
    deadline = time.time() + 2
    while len(started) < 2 and time.time() < deadline:
        time.sleep(0.01)
    assert started == [False, True]  # le passage à BIDIR recrée la boucle
    m.sync(dict(cfg, CONNECTORS={}), {}, lambda q, pt: None)


# ------------------------------------------------------------------------------------------ audit n° 3 (MTU)

def test_the_late_icmp_guard_is_consulted_when_receiving(monkeypatch):
    # audit n° 3 (P4) : rien n'imposait l'appel de la garde dans try_size
    calls = []
    sock = FakePathSocket(1400)
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.05)
    monkeypatch.setattr(p, "SEND_SPACING_S", 0)
    monkeypatch.setattr(st_twamp, "too_big_applies", lambda s, n: calls.append(n) or True)
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] == 1400
    assert calls and all(n > 1400 for n in calls)


class StaleErrorSocket(FakePathSocket):
    """Sous Linux, une erreur ICMP en attente ressort aussi sur le send() suivant (le datagramme n'est pas envoyé)."""

    def __init__(self, mtu):
        super().__init__(mtu)
        self.stale = True

    def send(self, pkt):
        if self.stale:
            self.stale = False
            raise OSError(errno.EMSGSIZE, "Message too long")
        return super().send(pkt)


def test_a_stale_icmp_error_on_send_does_not_condemn_the_size(monkeypatch):
    # audit n° 3 (P4) : le chemin d'envoi rendait « big » sans consulter la garde
    sock = StaleErrorSocket(1500)
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.05)
    monkeypatch.setattr(p, "SEND_SPACING_S", 0)
    monkeypatch.setattr(st_twamp, "too_big_applies", lambda s, n: n > 1500)  # la MTU apprise est de 1500
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] == 1500


# ------------------------------------------------ pertes de la sonde : un balayage peu fiable ne publie rien

def lossy(limit, every=2, beyond="big"):
    """Chemin de MTU `limit` où la sonde perd un essai sur `every` (suite fixée, sans hasard) ; au-delà de la MTU :
    `beyond` (« big » : ICMP reçu ; « lost » : jeté sans rien dire)."""
    count = [0]

    def try_size(n):
        if n > limit:
            return beyond
        count[0] += 1
        return "lost" if count[0] % every == 1 else "ok"
    return try_size


def test_the_lost_share_threshold_is_a_named_constant():
    assert p.MAX_LOST_SHARE == 0.20


def test_a_clean_sweep_is_trusted_and_gives_the_same_size_as_search():
    for limit in (576, 1400, 1500):
        assert p.search_checked(threshold(limit)) == (limit, True)


def test_a_sweep_that_loses_too_many_of_its_own_probes_is_not_trusted():
    # la moitié des essais sur les tailles qui passent est perdue, et la taille suivante se tait (jetée, sans ICMP)
    assert p.search_checked(lossy(1400, beyond="lost"))[1] is False
    assert p.search_checked(lossy(1400, beyond="lost")) == (1400, False)


def test_the_maximum_size_reached_is_trusted_whatever_the_losses():
    # des réponses reçues à 1500 : une perte ne peut pas l'avoir abaissé (la règle vise les fausses baisses)
    assert p.search_checked(lossy(1500)) == (1500, True)


def test_an_icmp_too_big_on_the_size_above_the_result_proves_the_drop_despite_the_losses():
    assert p.search_checked(lossy(1400, beyond="big")) == (1400, True)


def test_an_icmp_on_another_size_does_not_prove_it():
    # l'ICMP vient d'une taille plus grande que celle juste au-dessus du résultat : pas une preuve pour 1401
    real = lossy(1400, beyond="lost")
    assert p.search_checked(lambda n: "big" if n > 1450 else real(n))[1] is False


def test_one_lost_probe_among_many_does_not_discredit_a_sweep():
    sent = []

    def try_size(n):
        sent.append(n)
        return "lost" if len(sent) == 2 else threshold(1400)(n)
    assert p.search_checked(try_size) == (1400, True)


def test_nothing_is_found_when_even_the_smallest_fails_and_that_is_not_a_distrust():
    assert p.search_checked(lambda n: "lost") == (None, True)


def test_seeded_losses_rarely_leave_a_false_too_big_published():
    # le constat de production : 68 % de pertes faisaient publier 576 (le plancher) ; sans ICMP, une perte n'est pas
    # une preuve. Avec la règle : graine fixée, aucune valeur fausse publiée sur 2000 balayages à 68 % de pertes.
    rng = random.Random(20261216)
    false = 0
    for _ in range(2000):
        size, reliable = p.search_checked(lambda n: "lost" if rng.random() < 0.68 else "ok")
        false += reliable and size is not None and size < p.MAX_IP
    assert false <= 20  # 1 % : mesuré 0,3 % ; sans la règle, 9 % de balayages donnent une valeur sous 1500
    rng = random.Random(20261216)
    unprotected = sum((p.search(lambda n: "lost" if rng.random() < 0.68 else "ok") or p.MAX_IP) < p.MAX_IP
                      for _ in range(2000))
    assert unprotected > 100


class LossySocket(FakePathSocket):
    """Chemin où la sonde perd un paquet sur deux (suite fixée) ; au-delà de la MTU, jeté sans ICMP."""

    def __init__(self, mtu, every=2):
        super().__init__(mtu, icmp=False)
        self.every, self.count = every, 0

    def send(self, pkt):
        self.count += 1
        if self.every and self.count % self.every == 1:
            return len(pkt)  # jeté en route, sans ICMP
        return super().send(pkt)


def lossy_measure(monkeypatch, sock):
    monkeypatch.setattr(p, "df_socket", lambda dscp: sock)
    monkeypatch.setattr(p, "REPLY_TIMEOUT_S", 0.01)
    monkeypatch.setattr(p, "SEND_SPACING_S", 0)
    st_twamp._PMTU_UNRELIABLE.clear()


def test_measure_pmtu_publishes_nothing_for_an_untrusted_sweep(monkeypatch):
    lossy_measure(monkeypatch, LossySocket(1400))
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1) == (None, None, False)


def test_the_return_direction_is_distrusted_too(monkeypatch):
    class ReturnLoss(FakePathSocket):
        """Aller sans perte (MTU 1400) ; retour (requêtes marquées « réponse pleine taille ») : MTU 1300 jetée sans
        ICMP, et un paquet sur deux perdu."""
        count = 0

        def send(self, pkt):
            if p.wants_full_reply(pkt) and len(pkt) + p.HEADERS > p.MIN_IP:
                self.count += 1
                if self.count % 2 or len(pkt) + p.HEADERS > 1300:
                    return len(pkt)
            return super().send(pkt)
    sock = ReturnLoss(1400, icmp=False)
    lossy_measure(monkeypatch, sock)
    out, inn, capped = st_twamp.measure_pmtu(dict(TARGET, bidir=True), 1)
    assert out == 1400 and inn is None and capped is False


def test_the_distrust_is_logged_once_per_episode(monkeypatch, caplog):
    import logging
    caplog.set_level(logging.INFO, logger="syntraf.lib.st_twamp")
    lossy_measure(monkeypatch, None)
    monkeypatch.setattr(p, "df_socket", lambda dscp: LossySocket(1400))
    for _ in range(3):
        assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] is None
    assert len([r for r in caplog.records if "not trusted" in r.getMessage()]) == 1
    # le retour à la normale ferme l'épisode (une ligne), le suivant en rouvre un
    monkeypatch.setattr(p, "df_socket", lambda dscp: LossySocket(1400, every=0))
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] == 1400
    assert len([r for r in caplog.records if "reliable again" in r.getMessage()]) == 1
    monkeypatch.setattr(p, "df_socket", lambda dscp: LossySocket(1400))
    assert st_twamp.measure_pmtu(dict(TARGET, bidir=False), 1)[0] is None
    assert len([r for r in caplog.records if "not trusted" in r.getMessage()]) == 2


def test_confirmed_pmtu_ignores_an_untrusted_second_sweep(monkeypatch):
    calls = sweeps(monkeypatch, [(1268, None, False), (None, None, False)])
    # W4 : une baisse que le second balayage ne confirme pas (non fiable) n'est pas publiée
    assert st_twamp.confirmed_pmtu(TARGET, 1, (1400, None)) == (None, None, False) and len(calls) == 2


def test_an_untrusted_first_sweep_publishes_nothing_and_does_not_start_a_second(monkeypatch):
    calls = sweeps(monkeypatch, [(None, None, False)])
    assert st_twamp.confirmed_pmtu(TARGET, 1, (1500, 1500)) == (None, None, False) and len(calls) == 1


def test_the_loop_publishes_nothing_after_an_untrusted_sweep_and_tries_again_at_the_next_probe(monkeypatch):
    accepting_server(monkeypatch)
    calls = sweeps(monkeypatch, [(None, None, False), (1500, None, False)])
    queued = []
    st_twamp.Manager._pmtu_loop(dict(TARGET, bidir=False), 1, FakeStop(after=3), {}, lambda q, pt: queued.append(pt))
    assert [x["fields"]["BYTES"] for x in queued] == [1500] and len(calls) == 2


def test_the_age_after_which_a_value_is_old_follows_the_probe_interval():
    assert p.STALE_AFTER_S > p.PROBE_INTERVAL_S and p.KEEP_WINDOW == "6h"


# ------------------------------------------------------------------------------------------ W4 : MTU, pertes massives

def test_a_single_lucky_answer_at_the_floor_is_not_a_reliable_sweep():
    # « 576 trouvé, un essai réussi, 0 perdu sur 1 » passait pour fiable : l'échantillon était trop petit
    answered = [False]

    def try_size(n):
        if n == p.MIN_IP and not answered[0]:
            answered[0] = True
            return "ok"
        return "lost"
    assert p.search_checked(try_size) == (576, False)


def test_a_sweep_needs_a_minimum_sample_on_the_sizes_up_to_the_result():
    sent = []

    def try_size(n):
        sent.append(n)
        return "ok" if n <= 1400 else "lost"
    size, reliable = p.search_checked(try_size)
    assert (size, reliable) == (1400, True) and sum(n <= 1400 for n in sent) >= p.MIN_SAMPLE


def _sweep(rnd, mtu, loss, icmp=False):
    def try_size(n):
        if n > mtu:
            return "big" if icmp else "lost"
        return "lost" if rnd.random() < loss else "ok"
    size, reliable = p.search_checked(try_size)
    return size if reliable else None


def _cycle(rnd, mtu, loss, published, icmp=False, stats=None):
    """Un sondage de la boucle : confirmed_pmtu, avec les mêmes règles de fusion, sur des balayages simulés."""
    results = iter(lambda: (_sweep(rnd, mtu, loss, icmp), None, False), 0)
    saved = st_twamp.measure_pmtu
    st_twamp.measure_pmtu = lambda target, port, stop=None: next(results)
    try:
        return st_twamp.confirmed_pmtu(TARGET, 1, (published, None))[0]
    finally:
        st_twamp.measure_pmtu = saved


@pytest.mark.parametrize("loss", [0.5, 0.8, 0.9])
def test_massive_losses_never_publish_a_false_lower_mtu_over_seeded_episodes(loss):
    rnd = random.Random(20261217)
    for _ in range(150):  # épisodes de 36 sondages (six heures) sur un chemin de MTU 1500
        published = 1500
        for _ in range(36):
            value = _cycle(rnd, 1500, loss, published)
            if value is not None:
                published = value
        assert published == 1500


@pytest.mark.parametrize("mtu, icmp, loss, within", [(1492, True, 0.0, 1), (1492, True, 0.2, 3), (1492, False, 0.1, 5),
                                                     (1400, False, 0.0, 1), (1400, False, 0.1, 8)])
def test_a_real_drop_is_still_published_within_a_few_probes(mtu, icmp, loss, within):
    rnd = random.Random(20261217)
    for _ in range(100):
        published, count = 1500, 0
        while published != mtu and count < within:
            count += 1
            value = _cycle(rnd, mtu, loss, published, icmp)
            if value is not None:
                published = value
        assert published == mtu


def test_a_sweep_is_never_judged_unreliable_on_fewer_than_min_sample_trials():
    """W5 : deux pertes parmi quatre essais arrêtaient l'échantillonnage (« peu fiable ») : une vraie baisse (1400, ICMP
    filtré) attendait des sondages sous 25-30 % de pertes. Le verdict ne repose que sur MIN_SAMPLE essais au moins."""
    sent = []

    def try_size(n):
        sent.append(n)
        if n > 1400:
            return "lost"
        return "lost" if sum(s <= 1400 for s in sent) <= 2 else "ok"  # les deux premiers essais sont perdus
    size, reliable = p.search_checked(try_size, low=1380, high=1420)
    assert size == 1400
    assert sum(n <= 1400 for n in sent) >= p.MIN_SAMPLE
    assert reliable  # 2 pertes sur 8 : le taux est revérifié sur un échantillon plus grand (2 sur 10 = 20 %)
