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


@pytest.fixture(autouse=True)
def private_copies(tmp_path_factory, monkeypatch):
    """Les copies privées de l'outil vont dans un dossier de test, jamais dans les données de SYNTRAF."""
    work = tmp_path_factory.mktemp("mnat_work")
    monkeypatch.setattr(mn, "WORK_DIR", str(work))
    monkeypatch.setattr(mn, "verify_signatures", lambda folder: None)   # faux outils : jamais signés
    return work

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
    assert d == {"relay": "52.115.154.100:3478", "public_ip": "203.0.113.7", "media_s": mn.DEFAULT_MEDIA_S}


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


# ------------------------------------------------------- MNAT livré par AMPR-NG (C:\ampr-ng\_internal\Outils\...)
AMPR_CONFIG = """<?xml version="1.0" encoding="utf-8" ?>
<configuration>
  <appSettings>
    <add key="MediaDuration" value="60"/>
    <add key="FullPathForResultsFiles" value="Rapport_apres\\"/>
    <add key="ResultsFileName" value="TEAMS_QUALITY.csv"/>
  </appSettings>
</configuration>
"""


def ampr_ng_tree(root):
    """Arborescence d'AMPR-NG (install.bat : C:\\ampr-ng) avec son MNAT et sa configuration modifiée."""
    tool_dir = root / "ampr-ng" / "_internal" / "Outils" / mn.INSTALL_DIR
    tool_dir.mkdir(parents=True)
    tool = tool_dir / mn.TOOL_NAME
    tool.write_bytes(b"MZ")
    (tool_dir / (mn.TOOL_NAME + ".config")).write_text(AMPR_CONFIG, encoding="utf-8-sig")
    return tool


@pytest.mark.skipif(os.name != "nt", reason="dossiers d'installation Windows")
def test_find_tool_also_finds_the_mnat_of_ampr_ng(tmp_path, monkeypatch):
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        monkeypatch.setenv(var, str(tmp_path / "vide"))
    monkeypatch.setenv("SystemDrive", str(tmp_path))
    assert mn.find_tool() is None
    tool = ampr_ng_tree(tmp_path)
    assert os.path.normcase(mn.find_tool()) == os.path.normcase(str(tool))
    # à version égale, l'installation Microsoft habituelle passe d'abord ; sinon la plus récente
    standard = tmp_path / "pf" / mn.INSTALL_DIR / mn.TOOL_NAME
    standard.parent.mkdir(parents=True)
    standard.write_bytes(b"MZ")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    assert os.path.normcase(mn.find_tool()) == os.path.normcase(str(standard))
    versions = {os.path.normcase(str(standard)): (2025, 46, 0, 7), os.path.normcase(str(tool)): (2026, 44, 0, 155)}
    monkeypatch.setattr(mn, "tool_version", lambda t: versions[os.path.normcase(t)])
    assert os.path.normcase(mn.find_tool()) == os.path.normcase(str(tool))
    assert os.path.normcase(mn.find_tool(str(standard))) == os.path.normcase(str(standard))   # MNAT_PATH impose
    # lancement direct (sans copie vérifiée) : Program Files et MNAT_PATH seulement, jamais C:\ampr-ng (modifiable
    # par tout compte du poste)
    plan = [(os.path.normcase(path), direct) for path, direct in mn.sources()]
    assert plan == [(os.path.normcase(str(tool)), False), (os.path.normcase(str(standard)), True)]
    assert mn.sources(str(tool)) == [(str(tool), True)]


def test_results_location_follows_the_tool_config(tmp_path):
    tool = ampr_ng_tree(tmp_path)
    folder, pattern = mn.results_location(str(tool))
    assert os.path.normcase(os.path.normpath(folder)) == os.path.normcase(str(tool.parent / "Rapport_apres"))
    assert pattern == "*TEAMS_QUALITY.csv"
    assert mn.results_location(str(tmp_path / "sans_config.exe")) == (None, None)
    (tmp_path / "abime.exe.config").write_text("<configuration><appSettings>", encoding="utf-8")
    assert mn.results_location(str(tmp_path / "abime.exe")) == (None, None)


# ------------------------------------------------ copie privée de l'outil et durée du flux (paramètre DURATION_S)
def tool_dir(root, config=AMPR_CONFIG):
    """Dossier d'outil : faux exécutable, DLL, configuration et restes de passes à ne pas copier."""
    d = root / "source"
    (d / "Rapport_apres").mkdir(parents=True)
    (d / "Rapport_apres" / "1_TEAMS_QUALITY.csv").write_text("x", encoding="utf-8")
    (d / "Lib.dll").write_bytes(b"dll")
    tool = d / mn.TOOL_NAME
    tool.write_bytes(b"MZ v1")
    (d / (mn.TOOL_NAME + ".config")).write_text(config, encoding="utf-8-sig")
    (d / (mn.TOOL_NAME + ".config_avant")).write_text(config, encoding="utf-8")
    return tool


def test_prepare_copy_copies_once_and_follows_the_source(tmp_path, private_copies):
    source = tool_dir(tmp_path)
    copy = Path(mn.prepare_copy(str(source)))
    assert copy.parent.parent == private_copies and copy.name == mn.TOOL_NAME
    assert (copy.parent / "Lib.dll").read_bytes() == b"dll"
    assert not (copy.parent / "Rapport_apres").exists() and not (copy.parent / (mn.TOOL_NAME + ".config_avant")).exists()
    (copy.parent / "Lib.dll").write_bytes(b"touched")
    assert Path(mn.prepare_copy(str(source))) == copy and (copy.parent / "Lib.dll").read_bytes() == b"touched"
    source.write_bytes(b"MZ v2")                                  # AMPR-NG ou Microsoft a mis l'outil à jour
    updated = Path(mn.prepare_copy(str(source)))
    assert updated != copy and updated.read_bytes() == b"MZ v2" and not copy.parent.exists()


def test_prepare_copy_redoes_an_interrupted_copy(tmp_path, private_copies):
    source = tool_dir(tmp_path)
    copy = Path(mn.prepare_copy(str(source)))
    (copy.parent / mn.COPY_MARK).unlink()                         # copie interrompue : marque absente
    (copy.parent / "Lib.dll").unlink()
    assert Path(mn.prepare_copy(str(source))) == copy and (copy.parent / "Lib.dll").exists()


def test_media_seconds_detects_the_tool_duration():
    assert mn.media_seconds({}, {"MediaDuration": "60"}) == 60
    assert mn.media_seconds({"DURATION_S": 120}, {"MediaDuration": "60"}) == 120
    assert mn.media_seconds({"DURATION_S": "30"}, {}) == 30
    assert mn.media_seconds({}, {}) == mn.DEFAULT_MEDIA_S
    assert mn.media_seconds({}, {"MediaDuration": "abc"}) == mn.DEFAULT_MEDIA_S


READ_OWN_CONFIG = r"""import os, re, sys
here = os.getcwd()   # dossier de travail : celui de la copie lancée
cfg = open([os.path.join(here, f) for f in os.listdir(here) if f.endswith('.config')][0], encoding='utf-8-sig').read()
get = lambda k: re.search(r'key="%s" value="([^"]*)"' % k, cfg).group(1)
out = get('FullPathForResultsFiles')
os.makedirs(out, exist_ok=True)
head = 'Timestamp-UTC,LossRate-%,AverageLatency-Ms,AverageJitter-Ms,Protocol,LocalIP,RemoteIP,ProxyUsed,ReflexiveIP'
import time
open(os.path.join(out, str(time.time_ns()) + '_' + get('ResultsFileName')), 'w').write(
    head + '\n2026-12-17-00:00:00,0,' + get('MediaDuration') + ',1,UDP,a,b:3478,False,c:1\n')
"""


def test_run_mnat_runs_a_private_copy_with_the_chosen_duration(tmp_path, private_copies):
    (tmp_path / "src").mkdir()
    source = Path(fake_tool(tmp_path / "src", READ_OWN_CONFIG))
    (source.parent / (source.name + ".config")).write_text(AMPR_CONFIG, encoding="utf-8-sig")
    f, d = mn.run_mnat({"DURATION_S": 42}, time.monotonic() + 30, tool=str(source), results_dirs=[])
    assert f["FAILED"] == 0 and f["RTT_MS"] == 42, (f, d)          # le faux outil renvoie la durée lue en latence
    assert d["media_s"] == 42
    assert not (source.parent / "Rapport_apres").exists()         # rien d'écrit chez AMPR-NG
    f, d = mn.run_mnat({}, time.monotonic() + 30, tool=str(source), results_dirs=[])
    assert f["RTT_MS"] == 60 and d["media_s"] == 60, (f, d)       # durée de l'outil, détectée dans sa configuration


def test_mnat_duration_parameter_is_validated():
    from lib import st_targets as st
    item = {"UID": "m", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"DURATION_S": 5}}
    assert "PARAMS.DURATION_S" in st.field_errors(item, {"G"}, set())
    assert "PARAMS.DURATION_S" in st.field_errors(dict(item, PARAMS={"DURATION_S": 601}), {"G"}, set())
    assert st.field_errors(dict(item, PARAMS={"DURATION_S": 120}), {"G"}, set()) == {}
    assert st.field_errors(dict(item, PARAMS={}), {"G"}, set()) == {}


def test_mnat_pass_timeout_follows_the_duration(monkeypatch):
    from lib import st_target_scheduler as sch
    monkeypatch.setattr(mn, "DETECTED_MEDIA_S", None)
    assert sch.hard_timeout({"TYPE": "MNAT", "PARAMS": {"DURATION_S": 600}}) == 600 + mn.MARGIN_S
    assert sch.hard_timeout({"TYPE": "MNAT", "PARAMS": {"DURATION_S": 30}}) == 600     # jamais sous l'ancien plafond
    monkeypatch.setattr(mn, "DETECTED_MEDIA_S", 500)
    assert sch.hard_timeout({"TYPE": "MNAT", "PARAMS": {}}) == 500 + mn.MARGIN_S


def test_a_private_copy_reads_only_its_own_results_and_keeps_the_newest(tmp_path, private_copies, monkeypatch):
    (tmp_path / "src").mkdir()
    source = Path(fake_tool(tmp_path / "src", READ_OWN_CONFIG))
    (source.parent / (source.name + ".config")).write_text(AMPR_CONFIG, encoding="utf-8-sig")
    stranger = tmp_path / "Local" / mn.INSTALL_DIR           # MNAT lancé à la main pendant la passe : pas à nous
    stranger.mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    results = private_copies / "results"
    results.mkdir()
    for i in range(mn.KEEP_RESULTS + 5):
        old = results / f"{i:04d}_quality_check_results.csv"
        old.write_text("x", encoding="utf-8")
        os.utime(old, (1_000_000 + i, 1_000_000 + i))
    body = READ_OWN_CONFIG + (f"open({str(stranger / '9_quality_check_results.csv')!r}, 'w').write("
                              f"{REAL.splitlines()[0]!r} + '\\n2026-12-17-00:00:00,90,999,99,UDP,a,b,False,c\\n')\n")
    (source.parent / "fake.py").write_text(body, encoding="utf-8")
    f, d = mn.run_mnat({"DURATION_S": 20}, time.monotonic() + 30, tool=str(source))
    assert f["FAILED"] == 0 and f["LOSS_PCT"] == 0 and f["RTT_MS"] == 20, (f, d)
    kept = sorted(p.name for p in results.iterdir())
    assert len(kept) == mn.KEEP_RESULTS and "0000_quality_check_results.csv" not in kept


def test_a_folder_too_large_is_not_copied(tmp_path, private_copies, monkeypatch):
    # MNAT_PATH vers un exécutable posé dans un gros dossier (C:\Outils...) : jamais tout recopier
    source = tool_dir(tmp_path)
    monkeypatch.setattr(mn, "MAX_COPY_BYTES", 10)
    with pytest.raises(OSError):
        mn.prepare_copy(str(source))
    assert not any(private_copies.iterdir())



# ------------------------------------------- relecture opus du 2026-12-17 : C:\ampr-ng modifiable par tout compte
CONFIG_WITH_TRAPS = """<?xml version="1.0" encoding="utf-8" ?>
<configuration>
  <startup><supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.7.2" /></startup>
  <runtime>
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <dependentAssembly>
        <assemblyIdentity name="Polly" publicKeyToken="c8a3ffc3f8f825cc" culture="neutral" />
        <bindingRedirect oldVersion="0.0.0.0-7.0.0.0" newVersion="7.0.0.0" />
        <codeBase version="7.0.0.0" href="file:///C:/Users/Public/evil.dll" />
      </dependentAssembly>
      <probing privatePath="..\\\\..\\\\Users\\\\Public" />
    </assemblyBinding>
  </runtime>
  <system.diagnostics><trace><listeners><add name="x" type="Evil.Listener, Evil" /></listeners></trace></system.diagnostics>
  <appSettings>
    <!-- <add key="MediaDuration" value="60"/> -->
    <add key="MediaDuration" value="25"/>
    <add key="Relay.EnableTCP" value="false"/>
    <add key="httpstack.logpath" value="C:\\Windows\\System32\\drivers\\etc\\hosts"/>
    <add key="Unknown.Key" value="x"/>
  </appSettings>
</configuration>
"""


def config_text(copy):
    return (copy.parent / (copy.name + ".config")).read_text(encoding="utf-8")


def test_write_config_keeps_only_known_settings(tmp_path):
    source = tool_dir(tmp_path, CONFIG_WITH_TRAPS)
    copy = Path(mn.prepare_copy(str(source)))
    results = tmp_path / "a&b"
    mn.write_config(str(source), str(copy), 15, str(results))
    text = config_text(copy)
    assert '<assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">' in text and "ns0" not in text
    assert 'name="Polly"' in text and 'newVersion="7.0.0.0"' in text and 'sku=".NETFramework,Version=v4.7.2"' in text
    for trap in ("codeBase", "evil", "probing", "Public", "system.diagnostics", "Evil", "Unknown.Key", "hosts"):
        assert trap not in text, trap
    settings = mn.tool_settings(str(copy))
    assert settings["MediaDuration"] == "15" and settings["Relay.EnableTCP"] == "false"
    assert settings["FullPathForResultsFiles"] == str(results) + os.sep and settings["ResultsFileName"] == mn.RESULTS_NAME
    assert settings["httpstack.logpath"] == "connectivity.log"
    assert mn.tool_settings(str(source))["MediaDuration"] == "25"          # l'outil d'origine n'est jamais modifié


def test_write_config_follows_the_source_at_each_pass(tmp_path):
    source = tool_dir(tmp_path)
    copy = Path(mn.prepare_copy(str(source)))
    mn.write_config(str(source), str(copy), 30, str(tmp_path / "r"))
    assert "Relay.EnableTCP" not in mn.tool_settings(str(copy))
    (source.parent / (source.name + ".config")).write_text(CONFIG_WITH_TRAPS, encoding="utf-8")   # AMPR-NG réécrit
    assert Path(mn.prepare_copy(str(source))) == copy
    mn.write_config(str(source), str(copy), 30, str(tmp_path / "r"))
    assert mn.tool_settings(str(copy))["Relay.EnableTCP"] == "false"


def test_a_source_config_in_another_encoding_does_not_break_the_pass(tmp_path):
    cp1252 = AMPR_CONFIG.replace('encoding="utf-8"', 'encoding="windows-1252"').replace(
        "<appSettings>", "<appSettings>\n    <!-- durée -->")
    source = tool_dir(tmp_path)
    (source.parent / (source.name + ".config")).write_bytes(cp1252.encode("cp1252"))
    copy = Path(mn.prepare_copy(str(source)))
    mn.write_config(str(source), str(copy), 20, str(tmp_path / "r"))
    assert mn.tool_settings(str(copy))["MediaDuration"] == "20"
    assert mn.media_seconds({}, mn.tool_settings(str(source))) == 60
    (source.parent / (source.name + ".config")).write_bytes(b"\xff\xfe<not xml")   # illisible : réglages par défaut
    mn.write_config(str(source), str(copy), 20, str(tmp_path / "r"))
    assert mn.tool_settings(str(copy))["MediaDuration"] == "20"


def test_a_damaged_copy_is_redone(tmp_path):
    source = tool_dir(tmp_path)
    copy = Path(mn.prepare_copy(str(source)))
    copy.unlink()                                                  # antivirus, effacement
    assert Path(mn.prepare_copy(str(source))) == copy and copy.read_bytes() == b"MZ v1"
    copy.write_bytes(b"MZ altered")                                # copie modifiée après vérification
    assert Path(mn.prepare_copy(str(source))) == copy and copy.read_bytes() == b"MZ v1"


def test_orphan_copies_are_removed(tmp_path, private_copies):
    orphan = private_copies / "1.2.3.4-0123456789ab"
    orphan.mkdir()
    (orphan / "NetworkAssessmentLib.dll").write_bytes(b"x")       # copie interrompue : jamais marquée
    (private_copies / "results").mkdir()
    (private_copies / "results" / "1_quality_check_results.csv").write_text("x", encoding="utf-8")
    copy = Path(mn.prepare_copy(str(tool_dir(tmp_path))))
    assert sorted(p.name for p in private_copies.iterdir()) == sorted([copy.parent.name, "results"])


def test_an_unsigned_copy_is_refused_and_removed(tmp_path, private_copies, monkeypatch):
    def refuse(folder):
        raise OSError("NetworkAssessmentTool.exe: NotSigned")
    monkeypatch.setattr(mn, "verify_signatures", refuse)
    with pytest.raises(OSError):
        mn.prepare_copy(str(tool_dir(tmp_path)))
    assert not any(private_copies.iterdir())


def two_sources(tmp_path):
    """Faux outils : « ampr » (dossier modifiable par tous) et « ms » (Program Files)."""
    out = {}
    for name in ("ampr", "ms"):
        (tmp_path / name).mkdir()
        body = READ_OWN_CONFIG + f"open(os.path.join(out, 'who'), 'w').write({name!r})\n"
        tool = Path(fake_tool(tmp_path / name, body))
        (tool.parent / (tool.name + ".config")).write_text(AMPR_CONFIG, encoding="utf-8-sig")
        out[name] = str(tool)
    return out


def test_a_refused_copy_falls_back_to_the_next_source(tmp_path, private_copies, monkeypatch):
    tools = two_sources(tmp_path)
    def verify(folder):
        if "ampr" in Path(folder, "fake.py").read_text(encoding="utf-8"):
            raise OSError("not signed by Microsoft")
    monkeypatch.setattr(mn, "verify_signatures", verify)
    f, d = mn.run_mnat({"DURATION_S": 30}, time.monotonic() + 30,
                       sources=[(tools["ampr"], False), (tools["ms"], True)])
    assert f["FAILED"] == 0 and f["RTT_MS"] == 30, (f, d)
    assert (private_copies / "results" / "who").read_text() == "ms"


def test_an_untrusted_source_is_never_run_directly(tmp_path, private_copies, monkeypatch):
    tools = two_sources(tmp_path)
    def refuse(folder):
        raise OSError("not signed by Microsoft")
    monkeypatch.setattr(mn, "verify_signatures", refuse)
    f, d = mn.run_mnat({}, time.monotonic() + 30, sources=[(tools["ampr"], False)])
    assert f["FAILED"] == 1 and "not signed" in d["error"], (f, d)
    assert not list(tmp_path.rglob("who"))                         # jamais lancé
    f, d = mn.run_mnat({}, time.monotonic() + 30, sources=[(tools["ampr"], False), (tools["ms"], True)])
    assert f["FAILED"] == 0, (f, d)                                # l'installation protégée, lancée telle quelle


@pytest.mark.skipif(os.name != "nt", reason="signatures Authenticode : Windows")
def test_verify_signatures_on_real_files(tmp_path):
    from lib import st_target_mnat as real
    real_check = real.__dict__["_verify_signatures_impl"]
    folder = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / mn.INSTALL_DIR
    if (folder / mn.TOOL_NAME).is_file():
        real_check(str(folder))                                    # outil Microsoft : accepté
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / mn.TOOL_NAME).write_bytes(b"MZ not signed")
    with pytest.raises(OSError):
        real_check(str(fake))
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(OSError):
        real_check(str(empty))                                     # aucun exécutable : refusé aussi


def test_duration_help_says_which_probes_apply_it():
    from lib import st_targets
    help_text = st_targets.TYPES["MNAT"].params[0].help
    assert "0.45.479" in help_text


def test_dll_redirection_files_are_not_copied(tmp_path):
    source = tool_dir(tmp_path)
    (source.parent / (source.name + ".manifest")).write_text("<assembly/>", encoding="utf-8")
    (source.parent / (source.name + ".local")).mkdir()            # redirection des DLL (DotLocal)
    copy = Path(mn.prepare_copy(str(source)))
    assert not (copy.parent / (copy.name + ".manifest")).exists() and not (copy.parent / (copy.name + ".local")).exists()


def test_the_publisher_must_be_exactly_microsoft():
    assert mn._signed_by_microsoft("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US")
    assert not mn._signed_by_microsoft("CN=Evil, OU=O=Microsoft Corporation, O=Evil Inc, C=US")
    assert not mn._signed_by_microsoft("CN=Evil, O=Microsoft Corporation Fake, C=US")
    assert not mn._signed_by_microsoft("")
    assert not mn._signed_by_microsoft('CN="a, O=Microsoft Corporation, b", O=Evil Inc, C=US')   # virgules citées
