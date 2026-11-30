"""Surveillance et relance des iperf3 côté sonde (lot 6) : lib/st_process_and_thread.py, lib/st_iperf.py,
lib/st_iperf3_readlog.py, sur de faux iperf3 (petit script Python qui imite la sortie --json-stream).

Chaque test décrit un défaut reproduit puis corrigé :
- une destination qui ne se résout pas ne doit pas figer la boucle de surveillance (toutes les sondes de flux) ;
- un INTERVAL décimal (valide pour validate_interval) ne doit pas tuer la lecture du flux ;
- un paquet hors ordre ne fait pas une perte négative ;
- une ligne illisible ne doit pas arrêter la lecture du flux (le listener ne serait jamais relancé) ;
- le fil de lecture mort est relancé par la surveillance ;
- les dernières paroles d'un iperf3 déjà vidé (communicate) ne font pas échouer la relance.
"""
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
import types
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_iperf, st_process_and_thread as pt, st_iperf3_readlog as rl
    from lib.st_obj_process_n_thread import st_obj_process_n_thread
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

FAKE = r'''
import json, os, sys, time
if "--help" in sys.argv:
    print("Usage: iperf3 [-s|-c host] --json-stream --cntl-ka --rsa-public-key-path --authorized-users-path")
    sys.exit(0)
log = os.environ.get("FAKE_ARGV_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps(sys.argv[1:]) + "\n")
for line in open(os.environ["FAKE_LINES"], encoding="utf-8").read().splitlines():
    print(line, flush=True)
    time.sleep(float(os.environ.get("FAKE_DELAY", "0.05")))
after = os.environ.get("FAKE_AFTER", "hang")
if after == "hang":
    time.sleep(30)
sys.exit(1 if after == "die" else 0)
'''


def event(kind, data):
    return json.dumps({"event": kind, "data": data})


def start_event(t0):
    return event("start", {"connected": [{"local_host": "10.0.0.1", "local_port": 5000}],
                           "timestamp": {"timesecs": int(t0), "timemillisecs": int(t0 * 1000)}})


def interval_event(end, lost=0, packets=50, percent=0.0, sender=False):
    s = {"start": end - 1, "end": end, "bits_per_second": 90000.0, "jitter_ms": 0.5, "lost_packets": lost,
         "packets": packets, "lost_percent": percent, "sender": sender}
    return event("interval", {"streams": [dict(s)], "sum": s})


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Faux iperf3 exécutable ; fake.lines(...) fixe sa sortie, fake.env(...) son comportement."""
    script = tmp_path / "fake_iperf3.py"
    script.write_text(FAKE, encoding="utf-8")
    if os.name == "nt":
        binary = tmp_path / "iperf3_fake.cmd"
        binary.write_text(f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n')
    else:
        binary = tmp_path / "iperf3_fake.sh"
        binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    st_iperf._FEATURES.pop(str(binary), None)

    class Fake:
        path = str(binary)
        argv_log = tmp_path / "argv.log"

        def lines(self, *lines):
            f = tmp_path / "lines.txt"
            f.write_text("\n".join(lines) + "\n", encoding="utf-8")
            monkeypatch.setenv("FAKE_LINES", str(f))
            monkeypatch.setenv("FAKE_ARGV_LOG", str(self.argv_log))

        def argv(self):
            return [json.loads(x) for x in self.argv_log.read_text().splitlines()]

    return Fake()


@pytest.fixture
def fast_reader(monkeypatch):
    """Les lectures dorment INTERVAL/2 + INTERVAL/4 par ligne : raccourci pour les tests."""
    shim = types.SimpleNamespace(sleep=lambda s: time.sleep(min(s, 0.05)), time=time.time, monotonic=time.monotonic)
    monkeypatch.setattr(rl, "time", shim)


def make_config(binary, interval="1", uid="U"):
    return {
        "GLOBAL": {"IPERF3_BINARY_PATH": binary, "IPERF3_AUTH": False, "IPERF3_CONNECT_TIMEOUT": "5"},
        "CLIENT": {"IPERF3_PASSWORD": "pw", "IPERF3_USERNAME": "u"},
        "LISTENERS": {f"L{uid}": {"UID_CLIENT": f"C{uid}", "UID_SERVER": f"S{uid}", "MESH_GROUP": "G", "DSCP": "0",
                                  "PORT": 15999, "INTERVAL": interval, "BIND_ADDRESS": "0.0.0.0",
                                  "PACKET_SIZE": "172"}},
        "CONNECTORS": {f"K{uid}": {"UID_CLIENT": f"C{uid}", "UID_SERVER": f"S{uid}", "MESH_GROUP": "G", "DSCP": "0",
                                   "PORT": 15999, "INTERVAL": interval, "DESTINATION_ADDRESS": "127.0.0.1",
                                   "BANDWIDTH": "100k", "PACKET_SIZE": "172", "PACKET_PACING": 1000,
                                   "BIDIR": False}},
    }


@pytest.fixture
def workers():
    """threads_n_processes d'un test : tout est arrêté à la fin."""
    tnp = []
    yield tnp
    for thr in list(tnp):
        if hasattr(thr, "exit_boolean"):
            thr.exit_boolean[0] = True
        proc = getattr(thr, "subproc", None)
        if proc is not None and proc.poll() is None:
            if os.name == "nt":  # le .cmd lance python : tuer toute l'arborescence, sinon le tube reste ouvert
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
            proc.kill()
        if proc is not None:
            proc.wait(timeout=5)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()


def wait_for(predicate, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def points(queue):
    return sorted(queue.values(), key=lambda p: p["time"])


# ------------------------------------------------------------------------------------ destination non résolue
def test_unresolvable_destination_does_not_freeze_the_watchdog(fake, workers, monkeypatch):
    """iperf3_client bouclait sans fin (sleep 1) sur une destination qui ne se résout pas : la boucle de surveillance
    (tous les flux, tous les fils) restait figée, sans un seul message."""
    fake.lines(start_event(time.time()))
    config = make_config(fake.path, uid="dns")

    def no_such_host(name):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "gethostbyname", no_such_host)
    obj = st_obj_process_n_thread(subproc=None, name="Kdns", syntraf_instance_type="CONNECTOR",
                                  starttime=datetime.now(), opposite_side="Sdns", group="G", port=15999,
                                  bidir_src_port=0, bidir_local_addr="")
    workers.append(obj)
    thread = threading.Thread(target=st_iperf.iperf3_client, args=(config, "Kdns", config["CONNECTORS"]["Kdns"],
                                                                   workers), daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive(), "iperf3_client ne rend pas la main : la surveillance est figée"
    assert obj.subproc is None  # rien n'a été lancé ; le prochain tour réessaiera


# ------------------------------------------------------------------------------------------ INTERVAL décimal
def test_a_decimal_interval_does_not_stop_the_reading(fake, workers):
    """validate_interval accepte 1.5 (float entre 1 et 60) ; int('1.5') faisait échouer chaque ligne."""
    config = make_config(fake.path, interval="1.5", uid="dec")
    queue = {}
    obj = st_obj_process_n_thread(subproc=None, name="Ldec", syntraf_instance_type="LISTENER",
                                  starttime=datetime.now(), opposite_side="Cdec", group="G", port=15999)
    t0 = time.time()
    line = interval_event(1.5)
    obj.test_start = t0 - 1.5
    obj.iperf3_obj_process_n_thread = obj
    assert rl.parse_line(line, config, "Ldec", "LISTENER", queue, obj) is True
    assert len(queue) == 1
    # le délai entre deux lectures accepte aussi un intervalle décimal
    assert rl.read_interval_s(config, "LISTENER", "Ldec") == pytest.approx(1.5)


# ------------------------------------------------------------------------------------------ paquets hors ordre
def test_an_out_of_order_packet_is_not_a_negative_loss():
    """iperf3 décompte une perte quand un paquet manque, puis la retire à son arrivée tardive : l'intervalle suivant
    peut annoncer lost_packets < 0 et lost_percent < 0 ; une perte négative n'a pas de sens (moyennes, verdicts)."""
    p = types.SimpleNamespace(test_start=1000.0, clock_offset=0.0, measured_at=None)
    m = rl.json_interval(json.loads(interval_event(1.0, lost=-2, packets=50, percent=-4.0)), p, now=1001.0)
    assert m["packet_loss"] == 0 and m["loss"] == 0.0


def test_a_text_line_with_a_negative_loss_is_clamped_too():
    """Même chose pour l'iperf3 sans --json-stream (sortie texte)."""
    config = make_config("iperf3", uid="txt")
    queue = {}
    obj = st_obj_process_n_thread(subproc=None, name="Ltxt", syntraf_instance_type="LISTENER",
                                  starttime=datetime.now(), opposite_side="Ctxt", group="G", port=15999)
    obj.iperf3_obj_process_n_thread = obj
    line = "'2026-11-26 10:00:01 '[  6]  1.00-2.00  sec  10.6 KBytes  87.2 Kbits/sec  0.011 ms  -1/50 (-2%)\n"
    assert rl.parse_line(line, config, "Ltxt", "LISTENER", queue, obj) is True
    (point,) = queue.values()
    assert point["fields"]["RX_PCT_LOSS"] == 0.0 and point["fields"]["RX_PACKET_LOSS"] == 0


# ---------------------------------------------------------------------------- ligne illisible : lecture continue
def test_an_unreadable_line_does_not_stop_the_flow(fake, workers, fast_reader):
    """parse_line renvoyait False sur une ligne qu'il ne sait pas lire et read_log sortait de sa boucle : le fil
    mourait, personne ne le relançait (un listener ne se relance qu'à la fin de sa session) : flux perdu."""
    t0 = time.time()
    fake.lines(start_event(t0), interval_event(1.0), interval_event(2.0).replace('"end": 2.0', '"end": "illisible"'), interval_event(3.0),
               interval_event(4.0))
    config = make_config(fake.path, uid="bad")
    queue = {}
    pt.manage_listeners_process(config, workers, queue, None)
    assert wait_for(lambda: len(queue) >= 3), f"seules {len(queue)} mesures sur 3 lisibles"


# ------------------------------------------------------------------------------- fil de lecture mort relancé
def test_a_dead_read_log_thread_is_restarted_by_the_watchdog(fake, workers, fast_reader):
    fake.lines(start_event(time.time()), interval_event(1.0))
    config = make_config(fake.path, uid="dead")
    queue = {}
    pt.manage_listeners_process(config, workers, queue, None)
    assert wait_for(lambda: len(queue) >= 1)
    reader = pt.get_obj_process_n_thread(workers, "READ_LOG", "Ldead")
    reader.exit_boolean[0] = True  # simule la mort du fil (exception inattendue) : il s'arrête de lui-même
    assert wait_for(lambda: not reader.thread_obj.is_alive())
    reader.exit_boolean[0] = False
    pt.manage_listeners_process(config, workers, queue, None)
    new = pt.get_obj_process_n_thread(workers, "READ_LOG", "Ldead")
    assert new is not reader and new.thread_obj.is_alive()
    assert len([t for t in workers if t.syntraf_instance_type == "READ_LOG"]) == 1


# ---------------------------------------------------------------------------- dernières paroles d'un iperf3 vidé
def test_last_breath_of_a_process_whose_pipes_were_already_drained(fake, workers):
    """iperf3_client / iperf3_server appellent communicate() quand le processus meurt aussitôt : les tubes sont fermés.
    Au tour suivant, iperf3_print_last_breath itérait stderr hors de son try : ValueError, flux jamais relancé et
    boucle de surveillance interrompue pour tous les flux suivants."""
    fake.lines(event("error", "unable to start"))
    monkey = os.environ.copy()
    monkey["FAKE_AFTER"] = "die"
    proc = subprocess.Popen([fake.path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=monkey)
    proc.communicate()
    obj = st_obj_process_n_thread(subproc=proc, name="Kx", syntraf_instance_type="CONNECTOR",
                                  starttime=datetime.now(), opposite_side="Sx", group="G", port=1,
                                  bidir_src_port=0, bidir_local_addr="")
    workers.append(obj)
    pt.iperf3_print_last_breath("Kx", "CONNECTOR", workers, obj)
    assert obj not in workers


# ------------------------------------------------------------------------- arguments iperf3 selon la configuration
def test_group_with_packet_size_and_rate_gives_a_string_bandwidth_in_bits():
    """PACKET_SIZE + PACKET_PER_SECOND : BANDWIDTH était un entier en octets/s (8600), passé tel quel à « -b » qui
    attend des bits/s : débit 8 fois trop bas (6 paquets/s au lieu de 50) ; PACKET_SIZE calculé ou par défaut est
    aussi un entier. Les valeurs de ligne de commande d'iperf3 sont des chaînes."""
    from lib import st_conf_validation as v
    group = {"UID": "grp1", "DSCP": "0", "PACKET_SIZE": "172", "PACKET_PER_SECOND": "50", "INTERVAL": "1"}
    assert v.validate_group({"MESH_GROUP": [group]}, "MESH_GROUP") is True
    assert group["BANDWIDTH"] == "68800"  # 172 octets x 50 paquets/s x 8 bits
    assert group["PACKET_PACING"] == 20000
    group = {"UID": "grp2", "DSCP": "0", "BANDWIDTH": "1M", "PACKET_PER_SECOND": "100", "INTERVAL": "1"}
    assert v.validate_group({"MESH_GROUP": [group]}, "MESH_GROUP") is True
    assert group["PACKET_SIZE"] == "1250"
    group = {"UID": "grp3", "DSCP": "0", "BANDWIDTH": "1M", "PACKET_SIZE": "abc", "INTERVAL": "1"}
    assert v.validate_group({"MESH_GROUP": [group]}, "MESH_GROUP") is True
    assert group["PACKET_SIZE"] == "32"


def test_the_client_accepts_numeric_values_from_an_older_server(fake, workers):
    """Un serveur plus ancien envoie PACKET_SIZE / BANDWIDTH en entiers : " ".join(args) levait TypeError, le
    connecteur ne démarrait jamais (une erreur par tour de surveillance)."""
    fake.lines(start_event(time.time()))
    config = make_config(fake.path, uid="int")
    config["CONNECTORS"]["Kint"].update(PACKET_SIZE=172, BANDWIDTH=8600, DSCP=0, PORT=15999)
    obj = st_obj_process_n_thread(subproc=None, name="Kint", syntraf_instance_type="CONNECTOR",
                                  starttime=datetime.now(), opposite_side="Sint", group="G", port=15999,
                                  bidir_src_port=0, bidir_local_addr="")
    workers.append(obj)
    st_iperf.iperf3_client(config, "Kint", config["CONNECTORS"]["Kint"], workers)
    assert obj.subproc is not None
    assert wait_for(lambda: fake.argv_log.exists() and fake.argv_log.read_text().strip())
    args = fake.argv()[-1]
    assert args[args.index("-l") + 1] == "172" and args[args.index("-b") + 1] == "8600"
