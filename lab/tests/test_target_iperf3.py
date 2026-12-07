"""IPERF3 vers un serveur iperf3 externe (lib/st_target_iperf3.py) : arguments, lecture UDP (sortie réelle capturée
dans le lab), nouvelles tentatives quand le serveur est occupé, deux sens, arrêt au délai."""
import json
import os
import stat
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_target_iperf3 as ip, st_target_runners as tr  # noqa: E402

DATA = Path(__file__).parent / "data"
TCP_JSON = (DATA / "iperf3_tcp_result.json").read_text(encoding="utf-8")
UDP_JSON = (DATA / "iperf3_udp_client.json").read_text(encoding="utf-8")
BUSY = '{"start": {}, "intervals": [], "end": {}, "error": "the server is busy running a test. try again later"}'


def fake_binary(tmp_path, body):
    script = tmp_path / "fake_iperf3.py"
    script.write_text(body, encoding="utf-8")
    if os.name == "nt":
        tool = tmp_path / "iperf3.cmd"
        tool.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        tool = tmp_path / "iperf3"
        tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    return str(tool)


def printing(text):
    return f"import sys\nsys.stdout.write({text!r})\nsys.exit(0)\n"


def test_args_udp_and_reverse():
    a = ip.args_for("iperf3", {"HOST": "h", "PROTOCOL": "UDP", "DIRECTION": "download"}, "download")
    assert "-u" in a and a[a.index("-b") + 1] == "10M" and "-R" in a and "-J" in a and "--username" not in a
    assert a[a.index("-c") + 1] == "h" and a[a.index("-p") + 1] == "5201" and a[a.index("-t") + 1] == "10"
    t = ip.args_for("iperf3", {"HOST": "h", "PROTOCOL": "TCP", "PARALLEL": 4}, "upload")
    assert "-b" not in t and "-u" not in t and "-R" not in t and t[t.index("-P") + 1] == "4"


def test_parse_udp_real_output():
    d = json.loads(UDP_JSON)["end"]["sum_received"]
    f = ip.parse_udp(UDP_JSON)
    assert f["FAILED"] == 0 and f["LOSS_PCT"] == round(d["lost_percent"], 3)
    assert f["JITTER_MS"] == round(d["jitter_ms"], 3) and f["BITRATE_MBPS"] == round(d["bits_per_second"] / 1e6, 2)
    assert f["OUT_OF_ORDER"] == 0
    assert ip.parse_udp(BUSY)["FAILED"] == 1 and ip.parse_udp("not json")["FAILED"] == 1


def test_busy_retries_then_fails(tmp_path):
    waits = []
    f, d = ip.run_iperf3({"HOST": "h", "DIRECTION": "upload", "DURATION_S": 1}, time.monotonic() + 60,
                         binary=fake_binary(tmp_path, printing(BUSY)), sleep=waits.append)
    assert f["FAILED"] == 1 and "busy" in d["error"] and d["attempts"] == 3
    assert len(waits) == 2 and all(5 <= w <= 20 for w in waits)


def test_both_runs_two_passes(tmp_path):
    f, d = ip.run_iperf3({"HOST": "h", "DIRECTION": "both", "DURATION_S": 1}, time.monotonic() + 60,
                         binary=fake_binary(tmp_path, printing(TCP_JSON)), sleep=lambda s: None)
    assert f["FAILED"] == 0 and f["UP_BITRATE_MBPS"] > 0 and f["DOWN_BITRATE_MBPS"] > 0, (f, d)
    assert "UP_RETRANSMITS" in f and d["attempts"] == 2


def test_deadline_kills(tmp_path):
    t0 = time.monotonic()
    f, d = ip.run_iperf3({"HOST": "h", "DIRECTION": "upload", "DURATION_S": 1}, time.monotonic() + 3,
                         binary=fake_binary(tmp_path, "import time\ntime.sleep(30)\n"), sleep=lambda s: None)
    assert f["FAILED"] == 1 and time.monotonic() - t0 < 12


def test_invalid_host_refused(tmp_path):
    f, d = ip.run_iperf3({"HOST": "-f"}, time.monotonic() + 10, binary=fake_binary(tmp_path, printing(TCP_JSON)))
    assert f["FAILED"] == 1 and d["error"] == "Invalid host"


def test_register(tmp_path):
    tr.RUNNERS.pop("IPERF3", None)
    assert ip.register(str(tmp_path / "missing")) is False and "IPERF3" not in tr.RUNNERS
    assert ip.register(fake_binary(tmp_path, printing("iperf 3.17\n"))) is True and "IPERF3" in tr.RUNNERS
    tr.RUNNERS.pop("IPERF3", None)
