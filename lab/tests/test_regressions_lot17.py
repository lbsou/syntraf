"""Lot 17 : défauts trouvés par l'audit indépendant des correctifs des lots 14 et 15.

- NEWCONFIG (sonde) : un passage de la surveillance tenait EDGES_LOCK pendant tous les lancements (2 s par connecteur
  BIDIR) ; le fil de session, qui attend ce verrou, ne répondait plus au serveur (coupure à 15 s) ;
- canal de contrôle (sonde) : l'échéance de 60 s par message coupait un morceau de release sur un lien lent, et la session
  continuait à lire le reste du morceau comme une longueur (« message of 1094795585 bytes ») ;
- iperf3 en sortie texte : les dernières mesures lues à la mort du processus levaient AttributeError (line_read) ;
- producteurs de commandes (tests TCP, chemins, accessibilité) : écriture dans les files sans le verrou de
  lib/st_cc_commands.py.

Faux iperf3, faux serveurs ; aucune connexion au lab.
"""
import json
import socket
import struct
import sys
import threading
import time
import logging
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from lib import st_iperf, st_mesh, st_cc_commands as cc, st_tcp_tests, st_paths, st_reach
    from lib import st_process_and_thread as pt
    from lib.st_obj_process_n_thread import st_obj_process_n_thread
    from lib.st_sockutil import ProtocolViolation
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

from test_probe_watchdog import fake, workers, make_config, start_event, interval_event, wait_for  # noqa: F401,E402
from test_update_channel import server_release, keys, relay, update_command  # noqa: F401,E402
import test_reach  # noqa: E402


# ------------------------------------------------------------------------------ EDGES_LOCK et lancements (P3)

class ShortTime:
    """Le module time vu de lib/st_iperf.py : sleep raccourci (le lancement BIDIR attend 2 s), signalé par `entered`."""

    def __init__(self, entered, wait=None, scale=4):
        self.entered, self.wait, self.scale = entered, wait, scale

    def sleep(self, seconds):
        self.entered.set()
        if self.wait is not None:
            self.wait.wait(10)
        else:
            time.sleep(seconds / self.scale)

    def __getattr__(self, name):
        return getattr(time, name)


def bidir_config(binary, count, uid="b"):
    config = make_config(binary, uid=uid + "0")
    base = config["CONNECTORS"].pop(f"K{uid}0")
    config["LISTENERS"] = {}
    for i in range(count):
        config["CONNECTORS"][f"K{uid}{i}"] = dict(base, BIDIR=True, NAT_KEEPALIVE=True,  # maintien : attente de 2 s
                                                   PORT=16000 + i)
    return config


def lock_waits_until(done):
    """Durée d'attente d'EDGES_LOCK par le fil de session (NEWCONFIG), mesurée tant que la surveillance travaille."""
    waits = []
    while not done.is_set():
        started = time.monotonic()
        with pt.EDGES_LOCK:
            waits.append(time.monotonic() - started)
        time.sleep(0.02)
    return waits


def run_watchdog(target, *args):
    done = threading.Event()

    def work():
        try:
            target(*args)
        finally:
            done.set()
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    return thread, done


def test_newconfig_never_waits_for_the_launch_of_many_bidir_connectors(fake, workers, monkeypatch):
    fake.lines(start_event(time.time()))
    config = bidir_config(fake.path, 8)
    entered = threading.Event()
    monkeypatch.setattr(st_iperf, "time", ShortTime(entered))
    thread, done = run_watchdog(pt.manage_connectors_process, config, workers, {}, None)
    assert entered.wait(15)
    waits = lock_waits_until(done)
    thread.join(30)
    assert max(waits) < 1.5, f"le fil de session a attendu {max(waits):.1f} s (le serveur coupe à 15 s)"
    for i in range(8):  # le verrou plus court ne change rien aux lancements
        flow = pt.get_obj_process_n_thread(workers, "CONNECTOR", f"Kb{i}")
        assert flow is not None and flow.subproc is not None and flow.getstatus()
    assert wait_for(lambda: len(fake.argv()) == 8)  # chaque faux iperf3 a bien reçu ses arguments


def test_a_connector_removed_while_it_starts_is_never_launched(fake, workers, monkeypatch):
    """NEWCONFIG passe pendant l'attente BIDIR du lancement (le verrou n'est plus tenu) : plus rien ne doit partir."""
    fake.lines(start_event(time.time()))
    config = bidir_config(fake.path, 1, uid="r")
    entered, release = threading.Event(), threading.Event()
    monkeypatch.setattr(st_iperf, "time", ShortTime(entered, wait=release))
    launched, real_popen = [], st_iperf.subprocess.Popen

    def counting_popen(args, **kwargs):
        if "--help" not in args:  # la lecture des options de l'iperf3 installé n'est pas un lancement de flux
            launched.append(args)
        return real_popen(args, **kwargs)
    monkeypatch.setattr(st_iperf.subprocess, "Popen", counting_popen)
    thread, done = run_watchdog(pt.manage_connectors_process, config, workers, {}, None)
    assert entered.wait(15)
    with pt.EDGES_LOCK:  # ce que fait client_apply_configuration : configuration remplacée, flux arrêtés
        config["CONNECTORS"] = {}
        for thr in list(workers):
            if thr.syntraf_instance_type == "CONNECTOR":
                thr.close()
                pt.terminate_connector_and_childs(workers, thr.name, thr, config)
    release.set()
    thread.join(30)
    assert done.is_set()
    assert launched == [], "iperf3 lancé pour un connecteur retiré par NEWCONFIG"
    assert [t for t in workers if t.syntraf_instance_type in ("CONNECTOR", "READ_LOG")] == []


class SlowProc:
    pid = 1
    returncode = None
    stdout = stderr = None

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, timeout=None):
        return "", ""


def test_newconfig_never_waits_for_a_pass_over_many_listeners(workers, monkeypatch):
    config = make_config("iperf3", uid="x")
    base = config["LISTENERS"].pop("Lx")
    config["CONNECTORS"] = {}
    for i in range(8):
        config["LISTENERS"][f"Lq{i}"] = dict(base, PORT=17000 + i)

    def slow_server(cfg, key, value, threads):
        flow = pt.get_obj_process_n_thread(threads, "LISTENER", key)
        time.sleep(0.3)
        flow.adopt(SlowProc())

    monkeypatch.setattr(st_iperf, "iperf3_server", slow_server)
    monkeypatch.setattr(pt, "thread_read_log", lambda *a, **k: None)
    thread, done = run_watchdog(pt.manage_listeners_process, config, workers, {}, None)
    waits = lock_waits_until(done)
    thread.join(30)
    assert max(waits) < 1.0, f"le fil de session a attendu {max(waits):.1f} s pour 8 listeners"
    assert len([t for t in workers if t.syntraf_instance_type == "LISTENER"]) == 8


# ------------------------------------------------------------------------------ échéance par message (P3)

def chunk_stream(size=349_528):
    body = json.dumps({"COMMAND": "RELEASE_CHUNK", "PAYLOAD": {"OFFSET": 0, "DATA": "A" * size, "EOF": False}}).encode()
    nxt = json.dumps({"COMMAND": "ACK", "PAYLOAD": "OK"}).encode()
    return struct.pack(">I", len(body)) + body + struct.pack(">I", len(nxt)) + nxt


def trickle(sock, data, piece=5000, pause=0.01):
    def send():
        try:
            for i in range(0, len(data), piece):
                sock.sendall(data[i:i + piece])
                time.sleep(pause)
        except OSError:
            pass
    thread = threading.Thread(target=send, daemon=True)
    thread.start()
    return thread


def test_a_chunk_on_a_slow_link_arrives_within_the_deadline_of_its_size(monkeypatch):
    """~350 ko à 500 ko/s, échelle /100 de 60 s à 40 kbit/s : plus long que l'échéance de base, sans être trop lent."""
    monkeypatch.setattr(st_mesh, "CLIENT_MESSAGE_DEADLINE_S", 0.6)
    srv, probe = socket.socketpair()
    probe.settimeout(0.5)
    sender = trickle(srv, chunk_stream())
    first = st_mesh.client_rcv(probe)
    assert first["COMMAND"] == "RELEASE_CHUNK" and len(first["PAYLOAD"]["DATA"]) == 349_528
    assert st_mesh.client_rcv(probe) == {"COMMAND": "ACK", "PAYLOAD": "OK"}  # le flux est resté aligné
    sender.join(10)
    srv.close(), probe.close()


def test_a_server_sending_a_byte_now_and_then_is_still_cut_off(monkeypatch):
    """La borne finale demeure : la taille annoncée n'accorde qu'un débit minimal, pas un temps sans fin."""
    monkeypatch.setattr(st_mesh, "CLIENT_MESSAGE_DEADLINE_S", 0.3)
    monkeypatch.setattr(st_mesh, "CLIENT_MIN_RATE_BYTES_S", 10_000, raising=False)
    srv, probe = socket.socketpair()
    probe.settimeout(1.0)

    def drip():
        try:
            srv.sendall(struct.pack(">I", 5000))
            for _ in range(60):
                srv.sendall(b"x")
                time.sleep(0.1)
        except OSError:
            pass
    threading.Thread(target=drip, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(ProtocolViolation):
        st_mesh.client_rcv(probe)
    assert time.monotonic() - started < 3
    srv.close(), probe.close()


@pytest.mark.parametrize("failure", [ProtocolViolation("deadline exceeded"), socket.timeout("timed out")])
def test_a_stream_cut_in_the_middle_of_a_chunk_ends_the_session(server_release, keys, monkeypatch, failure):
    """L'exception était rattrapée par l'échec de mise à jour : la session reprenait la lecture au milieu du morceau."""
    info, client = server_release
    monkeypatch.setenv(st_mesh.st_updater.ENV_CHILD, "1")
    relay(monkeypatch)

    def broken(conn):
        raise failure
    monkeypatch.setattr(st_mesh, "client_rcv", broken)
    with pytest.raises(type(failure)):
        st_mesh.client_command_update(keys[1], "client-side", update_command(info, keys[0]))
    assert not list((client / "releases").glob("download-*"))  # l'archive partielle est toujours supprimée


def test_a_complete_but_refused_chunk_still_reports_the_failure(server_release, keys, monkeypatch):
    """Le message est entier (le flux est aligné) : le rapport d'échec habituel part, la session continue."""
    info, client = server_release
    monkeypatch.setenv(st_mesh.st_updater.ENV_CHILD, "1")
    statuses = relay(monkeypatch)
    monkeypatch.setattr(st_mesh, "client_rcv", lambda conn: {"COMMAND": "RELEASE_CHUNK", "PAYLOAD": {"ERROR": "gone"}})
    st_mesh.client_command_update(keys[1], "client-side", update_command(info, keys[0]))
    assert statuses and statuses[-1]["STATE"] == "FAILED" and "gone" in statuses[-1]["MESSAGE"]


# ------------------------------------------------------------------------------ iperf3 en sortie texte (P4)

TEXT_LINE = "'2026-11-26 10:00:01 '[  6]  1.00-2.00  sec  10.6 KBytes  87.2 Kbits/sec  0.011 ms  1/50 (2%)"


def listener_obj():
    return st_obj_process_n_thread(subproc=None, name="Ltxt", syntraf_instance_type="LISTENER",
                                   starttime=datetime.now(), opposite_side="Ctxt", group="G", port=15999)


def test_the_last_measurements_of_a_text_mode_iperf3_are_kept(caplog):
    config = make_config("iperf3", uid="txt")
    sink = {}
    caplog.set_level(logging.DEBUG)
    text = TEXT_LINE + "\n" + TEXT_LINE.replace("1.00-2.00", "2.00-3.00").replace("10:00:01", "10:00:02") + "\n"
    pt._read_unread_output(text, "Ltxt", "LISTENER", listener_obj(), config, sink)
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors == [] and len(sink) == 2


def test_the_last_measurements_of_a_json_stream_iperf3_are_kept(caplog):
    config = make_config("iperf3", uid="txt")
    sink = {}
    caplog.set_level(logging.DEBUG)
    obj = listener_obj()
    pt._read_unread_output(start_event(time.time()) + "\n" + interval_event(1) + "\n" + interval_event(2) + "\n",
                           "Ltxt", "LISTENER", obj, config, sink)
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []
    assert len(sink) == 2


# ------------------------------------------------------------------------------ files de commandes (P4)

def writes_wait_for_the_lock(call, commands):
    """`call` ne doit rien écrire dans les files tant qu'un autre fil tient le verrou de lib/st_cc_commands.py."""
    with cc.LOCK:
        thread = threading.Thread(target=call, daemon=True)
        thread.start()
        thread.join(0.4)
        during = {k: list(v) for k, v in commands.items()}
    thread.join(10)
    assert not thread.is_alive()
    return during


def test_the_tcp_test_actions_are_queued_under_the_lock():
    commands = {}
    job = {"test": {}, "responder": "A", "initiator": "B", "start_at": 100, "slot_s": 10, "run_id": "r",
           "address": "10.0.0.1", "direction": "up"}
    during = writes_wait_for_the_lock(lambda: st_tcp_tests.dispatch(job, commands), commands)
    assert during == {}, "action écrite dans une file sans le verrou"
    assert [a["ROLE"] for a in commands["A"]] == ["server"] and [a["ROLE"] for a in commands["B"]] == ["client"]


def test_the_path_trace_action_is_queued_under_the_lock(tmp_path):
    store = st_paths.PathStore(tmp_path / "paths.json")
    store.request("A", "B", "manual", now=1000)
    clients = {"A": SimpleNamespace(status="CONNECTED", ip_address="10.0.0.1"),
               "B": SimpleNamespace(status="CONNECTED", ip_address="10.0.0.2")}
    commands = {}
    during = writes_wait_for_the_lock(lambda: st_paths.tick(clients, {}, commands, store, now=1001), commands)
    assert during == {}, "action écrite dans une file sans le verrou"
    assert [a["ACTION"] for a in commands["A"]] == ["PATH_TRACE"]


def test_the_reachability_actions_are_queued_under_the_lock(tmp_path):
    store = st_reach.ReachStore(tmp_path / "reach.json")
    store.request("A", "manual", now=1000)
    commands = {}
    during = writes_wait_for_the_lock(
        lambda: st_reach.tick(test_reach.config(REACHABILITY_CHECK="false"), test_reach.probes("A", "B", "N"), {},
                              commands, store, now=1000), commands)
    assert during == {}, "action écrite dans une file sans le verrou"
    assert commands["A"][0]["ACTION"] == "REACH_LISTEN"
    assert {uid: commands[uid][0]["ACTION"] for uid in ("B", "N")} == {"B": "REACH_CHECK", "N": "REACH_CHECK"}


def test_replace_action_keeps_a_producer_that_arrives_during_the_replacement():
    """La compréhension de liste et l'affectation sont sous le même verrou : l'ajout d'un autre fil attend."""
    commands = {"A": [{"ACTION": "SET_TOKEN"}, {"ACTION": "NEWCONFIG", "OLD": True}]}
    arrived = []

    class Probe(dict):
        def get(self, key, default=None):
            if not arrived:
                arrived.append(threading.Thread(target=cc.enqueue, args=(commands, "A", {"ACTION": "TCP_TEST"})))
                arrived[0].start()
                arrived[0].join(0.3)  # bloqué par le verrou : n'écrit pas avant la fin du remplacement
            return super().get(key, default)

    commands["A"][0] = Probe(commands["A"][0])
    cc.replace_action(commands, "A", {"ACTION": "NEWCONFIG", "OLD": False})
    arrived[0].join(5)
    assert [a["ACTION"] for a in commands["A"]] == ["SET_TOKEN", "NEWCONFIG", "TCP_TEST"]
    assert not commands["A"][1]["OLD"]


def test_the_reader_of_a_flow_removed_by_newconfig_stops_without_an_error(monkeypatch, caplog):
    """NEWCONFIG retire un flux : son lecteur s'arrête (KeyError voulue dans read_interval_s), sans journal ERROR avec
    traceback à chaque reconfiguration."""
    import logging
    import types
    from lib import st_iperf3_readlog as rl

    config = {"CONNECTORS": {"K": {"INTERVAL": "1"}}}
    proc = types.SimpleNamespace(subproc=types.SimpleNamespace(stdout=iter(["[  5] 0.00-1.00 sec  12 KBytes"])),
                                 name="K")
    monkeypatch.setattr(rl, "wait_iperf3", lambda *a, **k: proc)
    monkeypatch.setattr(rl.time, "sleep", lambda s: None)
    gen = rl.tail(config, "CONNECTOR", "K", [False], [], types.SimpleNamespace(), {})
    assert next(gen)  # première ligne lue
    del config["CONNECTORS"]["K"]  # NEWCONFIG retire le flux
    with caplog.at_level(logging.DEBUG):
        assert next(gen, None) is None  # le lecteur s'arrête
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.text


# ------------------------------------------------------------------------------ Lot 18 : audit de 5c7f99e (P4)

class Drip:
    """Pair qui annonce une taille énorme puis envoie un octet toutes les 14 s (sous le délai de 15 s par recv)."""

    def __init__(self, clock, announced):
        self.clock, self.header, self.timeout = clock, struct.pack(">l", announced), 15

    def gettimeout(self):
        return self.timeout

    def settimeout(self, t):
        self.timeout = t

    def recv(self, k):
        if self.header:
            h, self.header = self.header, b""
            return h
        if self.clock[0] - 1000 > 30_000:
            raise AssertionError("toujours en lecture après 30 000 s simulées")
        self.clock[0] += 14
        return b"x"


def test_an_announced_huge_message_does_not_hold_the_probe_for_hours(monkeypatch):
    """Taille annoncée 64 Mio : l'échéance devenait 60 s + 67 108 s (18,7 h), annulant la borne contre un pair lent."""
    from lib import st_sockutil
    from lib.st_channel_guard import MAX_MESSAGE_BYTES
    clock = [1000.0]
    monkeypatch.setattr(st_sockutil.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(st_mesh.time, "monotonic", lambda: clock[0])
    with pytest.raises(ProtocolViolation):
        st_mesh.client_rcv(Drip(clock, MAX_MESSAGE_BYTES))
    assert clock[0] - 1000 < 20 * 60  # au plus ~18 min (prolongation bornée à 1 Mio), plus jamais des heures


def test_a_connector_removed_during_its_name_resolution_is_abandoned_without_error(monkeypatch, caplog):
    """NEWCONFIG retire le connecteur pendant le lancement hors verrou : KeyError journalisée en ERROR avec traceback."""
    key = "K1"
    value = {"UID_SERVER": "S", "UID_CLIENT": "C", "MESH_GROUP": "G", "PORT": 5201, "DESTINATION_ADDRESS": "peer.example",
             "BIDIR": False, "PACKET_SIZE": "1400", "BANDWIDTH": "1M", "DSCP": "0", "PACKET_PACING": 1000,
             "INTERVAL": "1"}
    config = {"CONNECTORS": {key: value}, "CLIENT": {"IPERF3_PASSWORD": "x", "IPERF3_USERNAME": "u"},
              "GLOBAL": {"IPERF3_BINARY_PATH": "iperf3_absent", "IPERF3_AUTH": False}}
    tnp = []
    with pt.EDGES_LOCK:
        launch = pt._manage_connector(config, key, value, tnp, [])
    flow = tnp[0]

    def resolve(name):  # NEWCONFIG (fil de session) pendant la résolution
        def newconfig():
            with pt.EDGES_LOCK:
                config["CONNECTORS"] = {}
                flow.close()
                pt.terminate_connector_and_childs(tnp, key, flow, config)
        t = threading.Thread(target=newconfig)
        t.start()
        t.join()
        return "127.0.0.1"
    monkeypatch.setattr(st_iperf.socket, "gethostbyname", resolve)
    with caplog.at_level(logging.DEBUG):
        launch()
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.text
    assert not [t for t in tnp if t.name == key]


def test_a_cut_download_reports_the_failure_before_closing_the_session(server_release, keys, monkeypatch):
    """Le sens d'émission est encore aligné : le serveur doit apprendre pourquoi la release n'est pas installée."""
    info, client = server_release
    monkeypatch.setenv(st_mesh.st_updater.ENV_CHILD, "1")
    statuses = relay(monkeypatch)

    def broken(conn):
        raise ProtocolViolation("deadline exceeded")
    monkeypatch.setattr(st_mesh, "client_rcv", broken)
    with pytest.raises(ProtocolViolation):
        st_mesh.client_command_update(keys[1], "client-side", update_command(info, keys[0]))
    assert statuses and statuses[-1]["STATE"] == "FAILED" and "deadline" in statuses[-1]["MESSAGE"]


def test_the_udp_hole_of_a_connector_removed_meanwhile_starts_from_its_snapshot(monkeypatch):
    """thread_udp_hole lisait config['CONNECTORS'][clé] hors verrou : KeyError si NEWCONFIG venait de retirer le flux."""
    started = []
    monkeypatch.setattr(st_iperf, "udp_hole_punch", lambda *a: started.append(a[:2]))
    value = {"DESTINATION_ADDRESS": "10.0.0.9", "PORT": 5201, "UID_CLIENT": "C", "MESH_GROUP": "G"}
    tnp = []
    pt.thread_udp_hole({"CONNECTORS": {}}, "K9", value, tnp, None)
    wait_for(lambda: started, 2)
    assert started == [("10.0.0.9", 5201)]
    assert [t.syntraf_instance_type for t in tnp] == ["UDP_HOLE"]


@pytest.mark.parametrize("section", ["CONNECTOR", "LISTENER"])
def test_the_last_json_line_of_a_flow_removed_by_newconfig_is_dropped_without_an_error(caplog, section):
    """Vu dans les journaux du lab : la dernière ligne --json-stream d'un flux retiré levait KeyError, journalisée en ERROR
    avec traceback à chaque reconfiguration."""
    from lib import st_iperf3_readlog as rl
    event = {"event": "interval", "data": {"sum": {"start": 0, "end": 1, "seconds": 1, "bits_per_second": 1000.0,
                                                    "jitter_ms": 0.1, "lost_packets": 0, "packets": 10,
                                                    "lost_percent": 0.0}}}
    with caplog.at_level(logging.DEBUG):
        assert rl._parse_json(event, {"CONNECTORS": {}, "LISTENERS": {}}, "GONE", section, {}, None) is True
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.text


def test_the_last_text_line_of_a_flow_removed_by_newconfig_is_dropped_without_an_error(caplog):
    from lib import st_iperf3_readlog as rl
    reader = SimpleNamespace(iperf3_obj_process_n_thread=listener_obj(), line_read=0, last_activity=None)
    with caplog.at_level(logging.DEBUG):
        rl.parse_line(TEXT_LINE, {"CONNECTORS": {}, "LISTENERS": {}}, "GONE", "LISTENERS", {}, reader)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.text
