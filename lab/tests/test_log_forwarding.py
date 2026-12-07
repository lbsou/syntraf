"""Journaux des clients transmis au serveur, rétention et recherche (lib/st_log_forward.py, lib/st_log_store.py,
lib/st_log_search.py). Modules sans dépendance : tournent dans lab/.venv.
"""
import logging
import os
import sys
import time
from datetime import timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lib import st_log_forward as fwd  # noqa: E402
from lib import st_log_search as search  # noqa: E402
from lib import st_log_store as store  # noqa: E402

LINE = " 2026-11-21 23:45:00+0000 - WARNING - st_mesh (handle,1008) - SOCKET TIMEOUT: 172.30.0.32\n"


# ---------------------------------------------------------------------------------- client : tampon borné

def make_logger(handler):
    logger = logging.getLogger(f"syntraf.test.{id(handler)}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(handler)
    return logger


def test_buffer_keeps_formatted_lines_at_or_above_the_level():
    h = fwd.ForwardHandler(capacity=10, level=logging.INFO)
    log = make_logger(h)
    log.debug("noise")
    log.warning("disk almost full")
    lines, dropped = h.drain(100)
    assert len(lines) == 1 and " - WARNING - " in lines[0] and "disk almost full" in lines[0]
    assert dropped == 0 and h.drain(100) == ([], 0)


def test_buffer_is_bounded_and_counts_what_it_dropped():
    h = fwd.ForwardHandler(capacity=3, level=logging.INFO)
    log = make_logger(h)
    for i in range(5):
        log.info(f"line {i}")
    lines, dropped = h.drain(100)
    assert [l.rsplit(" - ", 1)[1] for l in lines] == ["line 2", "line 3", "line 4"]
    assert dropped == 2


def test_drain_sends_in_batches_and_keeps_the_rest():
    h = fwd.ForwardHandler(capacity=10, level=logging.INFO)
    log = make_logger(h)
    for i in range(5):
        log.info(f"line {i}")
    assert len(h.drain(2)[0]) == 2
    assert len(h.drain(10)[0]) == 3


def test_level_can_change_at_runtime():
    h = fwd.ForwardHandler(capacity=10, level=logging.INFO)
    log = make_logger(h)
    h.set_level_name("ERROR")
    log.warning("not forwarded")
    log.error("forwarded")
    assert len(h.drain(10)[0]) == 1


def test_timestamps_carry_their_utc_offset():
    h = fwd.ForwardHandler(capacity=10, level=logging.INFO)
    make_logger(h).info("x")
    stamp = h.drain(10)[0][0].strip().split(" - ")[0]
    assert search.parse_time(stamp).utcoffset() is not None and stamp[-5] in "+-"


# ---------------------------------------------------------------------------------- serveur : stockage

def test_client_lines_are_written_per_client(tmp_path):
    store.append(str(tmp_path), "LAB_C2", [LINE], dropped=0, max_bytes=10_000, backups=2)
    assert (tmp_path / "clients" / "LAB_C2" / "syntraf.log").read_text() == LINE


def test_lines_dropped_by_the_client_are_recorded(tmp_path):
    store.append(str(tmp_path), "LAB_C2", [LINE], dropped=7, max_bytes=10_000, backups=2)
    text = (tmp_path / "clients" / "LAB_C2" / "syntraf.log").read_text()
    assert "7 log line(s) dropped by the client" in text


def test_client_files_rotate_by_size(tmp_path):
    for _ in range(30):
        store.append(str(tmp_path), "LAB_C2", [LINE], dropped=0, max_bytes=500, backups=2)
    files = sorted(os.listdir(tmp_path / "clients" / "LAB_C2"))
    assert files == ["syntraf.log", "syntraf.log.1", "syntraf.log.2"]


def test_unsafe_client_names_are_refused(tmp_path):
    store.append(str(tmp_path), "../../etc", [LINE], dropped=0, max_bytes=500, backups=2)
    assert not (tmp_path / "clients").exists() or os.listdir(tmp_path / "clients") == []


def test_files_older_than_the_retention_are_purged(tmp_path):
    store.append(str(tmp_path), "LAB_C2", [LINE], dropped=0, max_bytes=500, backups=2)
    old = tmp_path / "clients" / "LAB_C2" / "syntraf.log.1"
    old.write_text(LINE)
    past = time.time() - 10 * 86400
    os.utime(old, (past, past))
    removed = store.purge_older_than(str(tmp_path), days=7)
    assert removed == [str(old)] and not old.exists()
    assert (tmp_path / "clients" / "LAB_C2" / "syntraf.log").exists()  # le fichier courant n'est jamais supprimé


# ---------------------------------------------------------------------------------- recherche

def write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(lines))


def corpus(tmp_path):
    # Les lignes sans décalage (ancien format) sont à l'heure du serveur qui les a écrites : UTC dans le lab.
    search.LOCAL_TZ = timezone.utc
    write(tmp_path / "syntraf.log", [
        " 2026-11-21 23:40:00+0000 - INFO - pywsgi (write,1353) - 172.30.0.1 GET /home.html 200\n",
        " 2026-11-21 23:41:00+0000 - ERROR - st_mesh (handle,1050) - CLIENT: 172.30.0.32 DISCONNECTED\n",
        " 2026-11-21 23:42:00 - WARNING - st_victoriametrics (_set_status,1) - DATABASE 'VM' IS NOW OFFLINE\n",
    ])
    write(tmp_path / "clients" / "LAB_C2" / "syntraf.log", [
        " 2026-11-21 18:43:00-0500 - WARNING - st_outage (record,89) - LAB_C3__TO__LAB_C2 - OUTAGE\n",
        "Traceback (most recent call last):\n",
        "  File x, line 1\n",
        " 2026-11-21 23:44:00+0000 - INFO - st_mesh (client,1) - CONNECTED TO SERVER\n",
    ])


def test_nodes_are_the_server_and_each_client_with_logs(tmp_path):
    corpus(tmp_path)
    assert search.nodes(str(tmp_path)) == ["server", "LAB_C2"]


def test_entries_are_parsed_with_node_type_and_timezone(tmp_path):
    corpus(tmp_path)
    entries = search.search(str(tmp_path))
    assert [e["node"] for e in entries] == ["LAB_C2", "LAB_C2", "server", "server", "server"]  # récent d'abord
    outage = next(e for e in entries if "OUTAGE" in e["message"])
    assert outage["type"] == "measurement" and outage["time"] == "2026-11-21T23:43:00+00:00"
    assert next(e for e in entries if "GET /home" in e["message"])["type"] == "webui"


def test_continuation_lines_stay_with_their_entry(tmp_path):
    corpus(tmp_path)
    outage = next(e for e in search.search(str(tmp_path)) if "OUTAGE" in e["message"])
    assert "Traceback" in outage["detail"] and "File x" in outage["detail"]


def test_filters_combine_node_type_level_keywords_and_time(tmp_path):
    corpus(tmp_path)
    d = str(tmp_path)
    assert [e["node"] for e in search.search(d, nodes=["server"], types=["control"])] == ["server"]
    assert len(search.search(d, level="WARNING")) == 3
    assert len(search.search(d, query="disconnected 172.30.0.32")) == 1          # tous les mots, sans casse
    assert len(search.search(d, query='"is now offline"')) == 1                 # expression exacte
    assert len(search.search(d, query="-pywsgi", nodes=["server"])) == 2         # exclusion
    since = search.parse_time("2026-11-21 23:41:30+0000")
    assert len(search.search(d, since=since)) == 3


def test_limit_keeps_the_most_recent(tmp_path):
    corpus(tmp_path)
    entries = search.search(str(tmp_path), limit=2)
    assert [e["message"].split()[0] for e in entries] == ["CONNECTED", "LAB_C3__TO__LAB_C2"]


def test_configuration_messages_have_their_own_type():
    assert search.log_type("st_conf_validation") == "config"
    assert search.log_type("st_mesh_group_ops") == "config"
    assert "config" in search.TYPES


def test_a_client_cannot_forge_entries_inside_its_lines(tmp_path):
    forged = (" 2026-11-21 23:45:00+0000 - INFO - st_mesh (a,1) - hello\n"
              " 2026-11-21 23:45:01+0000 - CRITICAL - st_mesh (b,2) - FORGED ENTRY")
    store.append(str(tmp_path), "LAB_C2", [forged], dropped=0, max_bytes=10_000, backups=2)
    entries = search.search(str(tmp_path), nodes=["LAB_C2"])
    assert len(entries) == 1 and entries[0]["level"] == "INFO" and "FORGED ENTRY" in entries[0]["detail"]


def test_a_node_name_outside_the_log_directory_is_ignored(tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "syntraf.log").write_text(LINE)
    (tmp_path / "logs").mkdir()
    assert search.search(str(tmp_path / "logs"), nodes=["../elsewhere", str(outside)]) == []


# ------------------------------------------------- B201 : la page des journaux gelait le serveur avec la rétention

def retained(tmp_path, files=4, per_file=2000):
    """Journal du serveur avec rotation : syntraf.log (récent) … syntraf.log.N (ancien), une ligne par seconde."""
    import datetime as dt
    start = dt.datetime(2026, 12, 1, tzinfo=timezone.utc)
    n = 0
    for i in range(files - 1, -1, -1):
        name = "syntraf.log" if i == 0 else f"syntraf.log.{i}"
        lines = []
        for _ in range(per_file):
            t = start + dt.timedelta(seconds=n)
            lines.append(f" {t:%Y-%m-%d %H:%M:%S}+0000 - INFO - st_mesh (handle,1) - LINE {n}\n")
            n += 1
        write(tmp_path / name, lines)
        end = (start + dt.timedelta(seconds=n - 1)).timestamp()
        os.utime(tmp_path / name, (end, end))
    return n


def opened_files(monkeypatch):
    seen = []
    real = open

    def spy(path, *a, **k):
        seen.append(os.path.basename(str(path)))
        return real(path, *a, **k)
    monkeypatch.setattr("builtins.open", spy)
    return seen


def test_a_search_satisfied_by_the_newest_file_never_opens_the_older_ones(tmp_path, monkeypatch):
    total = retained(tmp_path)
    seen = opened_files(monkeypatch)
    entries = search.search(str(tmp_path), limit=50)
    assert [e["message"] for e in entries[:2]] == [f"LINE {total - 1}", f"LINE {total - 2}"]
    assert len(entries) == 50
    assert seen == ["syntraf.log"]


def test_files_older_than_the_period_are_not_read(tmp_path, monkeypatch):
    import datetime as dt
    total = retained(tmp_path)
    seen = opened_files(monkeypatch)
    since = dt.datetime(2026, 12, 1, tzinfo=timezone.utc) + dt.timedelta(seconds=total - 2500)
    entries = search.search(str(tmp_path), since=since, limit=100000)
    assert len(entries) == 2500
    assert sorted(seen) == ["syntraf.log", "syntraf.log.1"]


def test_results_stay_in_order_across_files_and_nodes(tmp_path):
    total = retained(tmp_path, files=3, per_file=50)
    write(tmp_path / "clients" / "C1" / "syntraf.log",
          [" 2026-12-01 00:00:30+0000 - WARNING - st_mesh (a,1) - CLIENT LINE\n"])
    entries = search.search(str(tmp_path), limit=1000)
    times = [e["time"] for e in entries]
    assert times == sorted(times, reverse=True) and len(entries) == total + 1


def test_a_search_matching_nothing_stops_after_its_budget_and_says_so(tmp_path):
    retained(tmp_path, files=3, per_file=2000)
    stats = {}
    assert search.search(str(tmp_path), query="nothing-matches", max_lines=3000, stats=stats) == []
    assert stats["truncated"] is True and stats["lines"] <= 3000 + 2000


def test_the_api_searches_outside_the_web_server_loop():
    """Une recherche longue ne fige plus l'interface : elle tourne dans le pool de fils du serveur web (gevent)."""
    import inspect
    import pytest
    try:
        from lib.webui import st_api_v1
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    assert "off_loop(" in inspect.getsource(st_api_v1.log_search)


def entry_line(when, message, level="INFO"):
    return f" {when}+0000 - {level} - st_mesh (h,1) - {message}\n"


def test_a_node_without_match_does_not_use_the_budget_of_the_others(tmp_path):
    """B208 : budget de lecture partagé, le premier nœud sans résultat privait les suivants."""
    write(tmp_path / "syntraf.log", [entry_line(f"2026-12-01 10:{i // 60:02d}:{i % 60:02d}", "noise") for i in range(300)])
    write(tmp_path / "clients" / "C1" / "syntraf.log",
          [entry_line(f"2026-12-01 09:00:0{i}", f"needle {i}") for i in range(5)])
    assert len(search.search(str(tmp_path), query="needle", max_lines=100)) == 5


def test_entries_written_after_the_clock_went_back_are_still_in_time_order(tmp_path):
    """B209 : l'ordre suivait le fichier quand l'horloge avait reculé."""
    write(tmp_path / "syntraf.log", [entry_line("2026-12-01 10:00:00", "a"), entry_line("2026-12-01 10:30:00", "b"),
                                     entry_line("2026-12-01 10:20:00", "c"), entry_line("2026-12-01 10:21:00", "d")])
    assert [e["message"] for e in search.search(str(tmp_path), limit=2)] == ["b", "d"]


def test_a_clock_that_went_back_hours_does_not_hide_newer_entries_of_the_period(tmp_path):
    """B210 : la lecture s'arrêtait à la première entrée plus vieille que la période (horloge reculée de 2 h)."""
    write(tmp_path / "syntraf.log", [entry_line("2026-12-01 12:00:00", "real new"),
                                     entry_line("2026-12-01 10:00:00", "clock went back"),
                                     entry_line("2026-12-01 12:05:00", "newest")])
    since = search.parse_time("2026-12-01 11:00:00+0000")
    assert [e["message"] for e in search.search(str(tmp_path), since=since)] == ["newest", "real new"]
