"""MNAT (Microsoft Teams Network Assessment Tool) sur une sonde Windows (lib/st_target_mnat.py) : lecture du fichier
de résultats, exécution d'un faux outil, enregistrement seulement si l'outil est présent.

REAL : extrait d'un vrai fichier de l'outil (essai du 2026-12-07, adresses du poste remplacées par des adresses de
documentation). SAMPLE : format TSV supposé avant cet essai, gardé pour la tolérance de la lecture."""
import os
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_target_mnat as mn, st_target_runners as tr  # noqa: E402

DATA = Path(__file__).parent / "data"
SAMPLE = (DATA / "mnat_performance_results_synthetic.tsv").read_text(encoding="utf-8")


def test_parse_results():
    rows = mn.parse_results(SAMPLE)
    assert len(rows) == 2
    r = rows[0]
    assert r["LOSS_PCT"] == pytest.approx(0.2) and r["RTT_MS"] == 35 and r["JITTER_MS"] == 4
    assert r["REORDER_PCT"] == 0 and r["PACKETS_SENT"] == 850 and r["PACKETS_RECEIVED"] == 848
    assert r["relay"] == "worldaz.tr.teams.microsoft.com"


def test_parse_tolerates_header_variants():
    text = "packetlossrate(%)\tROUNDTRIPLATENCY(ms)\tjitter\tReorder %\tsent\treceived\tRelay FQDN\n0.2\t35\t4\t0.1\t10\t9\tr\n"
    r = mn.parse_results(text)[0]
    assert r["LOSS_PCT"] == pytest.approx(0.2) and r["REORDER_PCT"] == pytest.approx(0.1)   # déjà en %
    assert r["RTT_MS"] == 35 and r["PACKETS_RECEIVED"] == 9 and r["relay"] == "r"
    assert mn.parse_results("") == [] and mn.parse_results("only a header\n") == []


def fake_tool(tmp_path, body):
    """Faux NetworkAssessmentTool : script Python lancé par un .cmd (Windows) ou un script shell (Linux)."""
    script = tmp_path / "fake.py"
    script.write_text(body, encoding="utf-8")
    if os.name == "nt":
        tool = tmp_path / "NetworkAssessmentTool.cmd"
        tool.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        tool = tmp_path / "NetworkAssessmentTool"
        tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    return str(tool)


def test_run_mnat_with_fake_tool(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    old = results / "performance_results.tsv"
    old.write_text(SAMPLE.splitlines()[0] + "\n" + "x\t" * 7 + "9\t999\t1\t1\t999\t0\n", encoding="utf-8")  # passe d'avant
    body = (f"import sys\nassert sys.argv[1:] == ['/qualitycheck']\n"
            f"line = {SAMPLE.splitlines()[1]!r}\n"
            f"open({str(old)!r}, 'a', encoding='utf-8').write(line + '\\n')\n")
    f, d = mn.run_mnat({}, time.monotonic() + 30, tool=fake_tool(tmp_path, body), results_dirs=[str(results)])
    assert f["FAILED"] == 0 and f["RTT_MS"] == 35 and f["PACKETS_SENT"] == 850, (f, d)   # seule la nouvelle ligne
    assert d["relay"] == "worldaz.tr.teams.microsoft.com"


def test_run_mnat_without_new_results(tmp_path):
    f, d = mn.run_mnat({}, time.monotonic() + 30, tool=fake_tool(tmp_path, "print('no results')\n"),
                       results_dirs=[str(tmp_path)])
    assert f["FAILED"] == 1 and "result" in d["error"].lower()


def test_run_mnat_deadline_kills(tmp_path):
    t0 = time.monotonic()
    f, d = mn.run_mnat({}, time.monotonic() + 2, tool=fake_tool(tmp_path, "import time\ntime.sleep(30)\n"),
                       results_dirs=[str(tmp_path)])
    assert f["FAILED"] == 1 and time.monotonic() - t0 < 10


def test_registered_only_with_tool(tmp_path):
    tr.RUNNERS.pop("MNAT", None)
    assert mn.register(str(tmp_path / "missing.exe")) is (mn.find_tool(None) is not None)
    if mn.find_tool(None) is None:
        assert "MNAT" not in tr.RUNNERS
    tool = fake_tool(tmp_path, "pass\n")
    assert mn.register(tool) is True and "MNAT" in tr.RUNNERS
    tr.RUNNERS.pop("MNAT", None)


REAL = (DATA / "mnat_quality_check_results_real.csv").read_text(encoding="utf-8")   # outil réel, 2026-12 (anonymisé)


def test_parse_the_real_quality_check_csv():
    rows = mn.parse_results(REAL)
    assert len(rows) == 5
    assert rows[0] == {"LOSS_PCT": 0.0, "RTT_MS": 77.47, "JITTER_MS": 5.41, "relay": "52.115.154.100:3478",
                       "public_ip": "203.0.113.7:50004"}


def test_run_mnat_reads_the_new_file_of_its_own_pass(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    (results / "202612010000000000_quality_check_results.csv").write_text(
        REAL.splitlines()[0] + "\n2026-12-01-00:00:00,50,999,99,UDP,a,b,False,c\n", encoding="utf-8")  # passe d'avant
    new = results / "202612071544388466_quality_check_results.csv"
    body = (f"import sys\nassert sys.argv[1:] == ['/qualitycheck']\n"
            f"open({str(new)!r}, 'w', encoding='utf-8').write({REAL!r})\n")
    f, d = mn.run_mnat({}, time.monotonic() + 30, tool=fake_tool(tmp_path, body), results_dirs=[str(results)])
    assert f == {"LOSS_PCT": 0.0, "RTT_MS": pytest.approx(77.552), "JITTER_MS": pytest.approx(6.346),
                 "FAILED": 0}, (f, d)
    assert d == {"relay": "52.115.154.100:3478", "public_ip": "203.0.113.7"}


def test_mnat_offers_only_the_metrics_the_tool_measures():
    from lib import st_targets
    t = st_targets.TYPES["MNAT"]
    assert t.metrics == ("LOSS_PCT", "RTT_MS", "JITTER_MS") and set(t.thresholds) == {"LOSS_PCT", "RTT_MS", "JITTER_MS"}


def test_a_results_folder_listed_twice_is_read_once(tmp_path, monkeypatch):
    # SYSTEM : %LOCALAPPDATA% donne « system32 », la liste de secours « System32 » (même dossier sous Windows)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    dirs = mn.default_results_dirs(str(tmp_path / "tool" / "NetworkAssessmentTool.exe"))
    assert len(dirs) == len({os.path.normcase(os.path.normpath(d)) for d in dirs})
    monkeypatch.setenv("LOCALAPPDATA", os.path.join(str(tmp_path), "system32", "config", "systemprofile", "AppData",
                                                    "Local"))
    dirs = mn.default_results_dirs(str(tmp_path / "tool" / "NetworkAssessmentTool.exe"))
    assert len(dirs) == len({os.path.normcase(os.path.normpath(d)) for d in dirs}) == 3 + (os.name != "nt")
