"""Sondes des capacités d'iperf3 au démarrage (lib/st_conf_validation.py) : un binaire qui ne répond pas ne doit pas
empêcher SYNTRAF de démarrer. Le délai est ramené à 1 s pour le test."""
import os
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_conf_validation as v
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

PROBES = [v.is_iperf3_support_skew_threshold, v.is_iperf3_support_timestamp, v.is_iperf3_support_ssl]


@pytest.fixture
def silent_binary(tmp_path):
    """Faux iperf3 qui dort sans rien écrire (ses sorties vont vers le néant : seul ce processus tient le tube)."""
    if os.name == "nt":
        p = tmp_path / "iperf3_fake.cmd"
        p.write_text("@echo off\r\nping -n 30 127.0.0.1 >nul 2>&1\r\n")
    else:
        p = tmp_path / "iperf3_fake.sh"
        p.write_text("#!/bin/sh\nsleep 30 >/dev/null 2>&1\n")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


@pytest.mark.parametrize("probe", PROBES)
def test_probe_of_a_binary_that_never_answers_gives_up_and_reports_no_support(probe, silent_binary, monkeypatch):
    monkeypatch.setattr(v, "IPERF3_PROBE_TIMEOUT_S", 1, raising=False)
    config = {"GLOBAL": {"IPERF3_BINARY_PATH": silent_binary}}
    start = time.monotonic()
    assert probe(config, silent_binary) is False
    assert time.monotonic() - start < 10
