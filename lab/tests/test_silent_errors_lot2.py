"""Erreurs avalées par un « except ... pass » : elles doivent se voir (journal) ou ne plus bloquer silencieusement."""
import logging
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_iperf3_readlog as rl  # noqa: E402
from lib import st_reach as sr  # noqa: E402
from lib import st_twamp as tw  # noqa: E402


def test_wait_iperf3_finds_a_thread_registered_after_it_started():
    """Le fil de lecture démarre parfois avant l'enregistrement du fil iperf3 : il doit le trouver ensuite."""
    config = {"CONNECTORS": {"K1": {"INTERVAL": 1}}}
    threads, exit_boolean, result = [], [False], []
    t = threading.Thread(target=lambda: result.append(rl.wait_iperf3(config, "CONNECTOR", "K1", exit_boolean, threads)),
                         daemon=True)
    t.start()
    time.sleep(0.2)
    obj = SimpleNamespace(name="iperf3 K1", syntraf_instance_type="CONNECTOR", subproc=object())
    threads.append(obj)
    t.join(3)
    exit_boolean[0] = True
    t.join(2)
    assert result == [obj]


def test_reflector_whose_socket_closed_stops_and_says_so(caplog):
    r = tw.Reflector(0, host="127.0.0.1", allowed=None).start()
    try:
        with caplog.at_level(logging.ERROR, logger="syntraf.lib.st_twamp"):
            r.sock.close()  # fermée sous le fil, sans stop()
            r.thread.join(3)
        assert not r.thread.is_alive()
        assert any(rec.levelno >= logging.ERROR for rec in caplog.records)
    finally:
        r._stop.set()
        r.thread.join(1)


def test_corrupt_reach_history_is_reported(tmp_path, caplog):
    path = tmp_path / "reach.json"
    path.write_text("{pas du json", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="syntraf.lib.st_reach"):
        store = sr.ReachStore(path)
    assert store.records == []
    assert any(rec.levelno >= logging.WARNING for rec in caplog.records)


def test_missing_reach_history_is_silent(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="syntraf.lib.st_reach"):
        sr.ReachStore(tmp_path / "absent.json")
    assert not caplog.records


def test_latency_target_with_invalid_values_is_reported(caplog):
    config = {"CLIENT": {"CLIENT_UID": "me"}, "CONNECTORS": {
        "A": {"DESTINATION_ADDRESS": "10.0.0.2", "DSCP": "abc", "INTERVAL": 1, "UID_SERVER": "s", "MESH_GROUP": "g"},
        "B": {"DESTINATION_ADDRESS": "10.0.0.3", "DSCP": 0, "INTERVAL": 1, "UID_SERVER": "s2", "MESH_GROUP": "g"}}}
    with caplog.at_level(logging.WARNING, logger="syntraf.lib.st_twamp"):
        out = tw.targets(config)
    assert [t["peer"] for t in out] == ["s2"]
    assert any(rec.levelno >= logging.WARNING for rec in caplog.records)
