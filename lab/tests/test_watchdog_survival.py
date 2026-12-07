"""La boucle de surveillance de syntraf.py ne doit pas mourir d'une exception (B225), et une exception qui tue un fil
ou le processus doit laisser sa trace dans le journal (B226).

Production, 2026-12-07 : la sonde Windows s'est arrêtée au milieu de proc_dump (obj_process_n_thread.txt ouvert, resté
vide) ; la trace est partie sur une sortie d'erreur que personne ne lit (tâche planifiée) : journal muet.
"""
import logging
import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import syntraf
    from lib.st_global import DefaultValues
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


class BrokenWorker:
    """Fil de flux dont l'état ne se lit plus (ex. poignée de l'iperf3 fermée pendant sa relance par un autre fil)."""
    name = "CONNECTOR_X"
    syntraf_instance_type = "CONNECTOR"
    starttime = last_activity = datetime.now()
    port = bidir_src_port = bidir_local_addr = line_read = packet_sent = None

    def getpid(self):
        raise OSError(6, "Descripteur non valide")

    def getstatus(self):
        return True


CRASH = r'''
import logging, sys, threading
sys.path.insert(0, {repo!r})
from lib import st_logging
log = logging.getLogger("syntraf")
log.addHandler(logging.FileHandler({logfile!r}, encoding="utf-8"))
st_logging.log_uncaught_exceptions(log)
t = threading.Thread(target=lambda: 1 / 0, name="FIL_QUI_MEURT"); t.start(); t.join()
raise RuntimeError("cause du plantage")
'''


def test_an_uncaught_exception_leaves_its_trace_in_the_log(tmp_path):
    # B226 : sous la tâche planifiée (ou un service), la sortie d'erreur n'est lue par personne
    import subprocess
    logfile = tmp_path / "syntraf.log"
    code = CRASH.format(repo=str(Path(__file__).resolve().parents[2]), logfile=str(logfile))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    text = logfile.read_text(encoding="utf-8")
    assert "RuntimeError: cause du plantage" in text and "Traceback" in text        # processus principal
    assert "FIL_QUI_MEURT" in text and "ZeroDivisionError" in text                  # un fil
    assert "cause du plantage" in r.stderr                                          # sortie habituelle conservée


def test_the_trace_is_printed_once_when_the_log_already_writes_to_stderr(tmp_path):
    # B234 : syntraf.py ajoute un StreamHandler CRITICAL (stderr) ; le crochet d'origine réécrivait la même trace
    import subprocess
    code = CRASH.format(repo=str(Path(__file__).resolve().parents[2]), logfile=str(tmp_path / "syntraf.log")).replace(
        "st_logging.log_uncaught_exceptions(log)",
        "h = logging.StreamHandler(); h.setLevel(logging.CRITICAL); log.addHandler(h)\n"
        "st_logging.log_uncaught_exceptions(log)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert r.stderr.count('raise RuntimeError("cause du plantage")') == 1, r.stderr      # une seule trace
    assert r.stderr.count("ZeroDivisionError") == 1, r.stderr                       # fil : ERROR, pas sur stderr


class Client:
    status, status_since, bool_dynamic_client, tcp_port, ip_address = "CONNECTED", "t", False, 1, "10.0.0.1"

    def __init__(self, uid, explanation):
        self.client_uid, self.status_explanation = uid, explanation


def test_state_files_are_utf8_and_never_left_empty(tmp_path, monkeypatch):
    # B228 : open(..., "w") sans encodage = cp1252 sous Windows ; « → » levait UnicodeEncodeError après la troncature
    monkeypatch.setattr(DefaultValues, "SYNTRAF_PROC_DIR", str(tmp_path))
    syntraf.proc_dump([], {"A": Client("A", "chemin A → B")}, {"GLOBAL": {}})
    assert "A → B" in (tmp_path / "client.txt").read_text(encoding="utf-8")
    before = (tmp_path / "client.txt").read_bytes()
    monkeypatch.setattr(syntraf, "_proc_clients", lambda clients: 1 / 0)
    syntraf.proc_dump([], {}, {"GLOBAL": {}})
    assert (tmp_path / "client.txt").read_bytes() == before                # l'ancien contenu reste
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]


def test_the_same_error_with_another_message_is_not_logged_again(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(DefaultValues, "SYNTRAF_PROC_DIR", str(tmp_path))
    positions = iter(range(100))
    def failing(clients):
        raise UnicodeEncodeError("charmap", "x", next(positions), 1, "character maps to <undefined>")
    monkeypatch.setattr(syntraf, "_proc_clients", failing)
    with caplog.at_level(logging.ERROR, logger="syntraf"):
        for _ in range(5):
            syntraf.proc_dump([], {}, {"GLOBAL": {}})
    assert len([r for r in caplog.records if "client.txt" in r.getMessage()]) == 1


def test_a_failing_state_dump_does_not_stop_the_watchdog(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(DefaultValues, "SYNTRAF_PROC_DIR", str(tmp_path))
    with caplog.at_level(logging.ERROR, logger="syntraf"):
        syntraf.proc_dump([BrokenWorker()], {}, {"GLOBAL": {}})       # ne lève pas
        syntraf.proc_dump([BrokenWorker()], {}, {"GLOBAL": {}})
    errors = [r for r in caplog.records if "PROC" in r.getMessage()]
    assert errors and "OSError" in errors[0].getMessage()
    assert errors[0].exc_info                                          # la trace, pour trouver la cause
    assert len(errors) == 1                                            # pas une erreur toutes les 10 s
    assert (tmp_path / "threads.txt").exists()                         # les autres fichiers d'état sont écrits
