"""Cibles externes (lib/st_targets.py) : registre des types, validation, sondes effectives, charge envoyée à chaque
sonde, créneaux, point de mesure et jugement des seuils."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_targets as st  # noqa: E402


def test_registry_matches_spec():
    assert set(st.TYPES) == {"PING", "TCP_CONNECT", "DNS", "HTTP", "STUN", "MNAT", "IPERF3"}
    assert st.TYPES["IPERF3"].exclusive and st.TYPES["IPERF3"].min_every_s == 300
    assert st.TYPES["IPERF3"].thresholds["UP_BITRATE_MBPS"] == ("<", None)
    assert st.TYPES["MNAT"].platforms == ("windows",) and st.TYPES["MNAT"].requires == "MNAT"
    assert st.TYPES["MNAT"].min_every_s == 900 and st.TYPES["HTTP"].min_every_s == 60
    assert st.TYPES["STUN"].thresholds == {"RTT_MS": (">", 100), "LOSS_PCT": (">", 1), "JITTER_MS": (">", 30),
                                           "REORDER_PCT": (">", 0.05)}
    assert st.TYPES["HTTP"].thresholds["CERT_DAYS_LEFT"] == ("<", 14)
    assert st.TYPES["MNAT"].host_param is None and st.TYPES["HTTP"].host_param == "URL"


def test_every():
    assert st.parse_every("30s") == 30 and st.parse_every("1m") == 60 and st.parse_every("5") == 300
    assert st.parse_every("abc") is None and st.parse_every("0s") is None


def test_validation():
    ok = {"UID": "TEAMS_STUN", "TYPE": "STUN", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
          "PARAMS": {"HOST": "worldaz.tr.teams.microsoft.com"}}
    assert st.field_errors(ok, {"G"}, {"C1"}) == {}
    bad = dict(ok, TYPE="MNAT", EVERY="1m", MESH_GROUP_UID_LIST=[], CLIENT_UID_LIST=["NOPE"])
    e = st.field_errors(bad, {"G"}, {"C1"})
    assert {"EVERY", "ASSIGN"} <= set(e)                       # 1 min < 15 min ; sonde inconnue
    assert st.field_errors(dict(ok, PARAMS={}), {"G"}, set()) == {}        # STUN : relais Teams par défaut
    assert "PARAMS.HOST" in st.field_errors(dict(ok, TYPE="PING", PARAMS={}), {"G"}, set())
    assert "PARAMS.SERVER" in st.field_errors(                 # RECORD MX sans SERVER : refusé
        {"UID": "D", "TYPE": "DNS", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
         "PARAMS": {"NAME": "x.org", "RECORD": "MX"}}, {"G"}, set())
    assert "UID" in st.field_errors(dict(ok, UID="bad name!"), {"G"}, set())
    ip = {"UID": "DC_IPERF", "TYPE": "IPERF3", "EVERY": "1h", "MESH_GROUP_UID_LIST": ["G"],
          "PARAMS": {"HOST": "iperf.example.net"}}
    assert st.field_errors(ip, {"G"}, set()) == {}
    assert "SYNCHRONIZED" in st.field_errors(dict(ip, SYNCHRONIZED=True), {"G"}, set())
    assert "PARAMS.DURATION_S" in st.field_errors(dict(ip, PARAMS={"HOST": "h", "DURATION_S": 120}), {"G"}, set())


def test_host_cannot_be_an_option():
    """L'hôte part dans la ligne de commande de ping et d'iperf3 : jamais une option (« -f », « --file=... »)."""
    t = {"UID": "P", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"HOST": "-f"}}
    assert "PARAMS.HOST" in st.field_errors(t, {"G"}, set())
    t["PARAMS"]["HOST"] = "host name"
    assert "PARAMS.HOST" in st.field_errors(t, {"G"}, set())


def test_thresholds_validation():
    t = {"UID": "S", "TYPE": "STUN", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
         "THRESHOLDS": {"RTT_MS": "80", "LOSS_PCT": ""}}
    assert st.field_errors(t, {"G"}, set()) == {}
    assert "THRESHOLDS.NOPE" in st.field_errors(dict(t, THRESHOLDS={"NOPE": 1}), {"G"}, set())
    assert "THRESHOLDS.RTT_MS" in st.field_errors(dict(t, THRESHOLDS={"RTT_MS": "fast"}), {"G"}, set())


def test_iperf3_offsets_spread():
    cfg = {"SERVER_CLIENT": [{"UID": u, "MESH_GROUP_UID_LIST": ["G"]} for u in ("C", "A", "B")]}
    t = {"TYPE": "IPERF3", "EVERY": "15m", "MESH_GROUP_UID_LIST": ["G"],
         "PARAMS": {"HOST": "h", "DIRECTION": "both", "DURATION_S": 10}}
    offsets, fits = st.iperf3_offsets(t, cfg)
    assert offsets == {"A": 0.0, "B": 300.0, "C": 600.0} and fits is True
    many = {"SERVER_CLIENT": [{"UID": f"P{i:02}", "MESH_GROUP_UID_LIST": ["G"]} for i in range(40)]}
    assert st.iperf3_offsets(t, many)[1] is False              # 40 × 25 s × 1,5 > 900 s


def test_effective_probes_union():
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}, {"UID": "B", "MESH_GROUP_UID_LIST": ["G"]},
                             {"UID": "C", "MESH_GROUP_UID_LIST": []}]}
    t = {"MESH_GROUP_UID_LIST": ["G"], "CLIENT_UID_LIST": ["C", "A", "GONE"]}
    assert st.effective_probes(t, cfg) == ["A", "B", "C"]


def test_skip_reasons():
    assert st.skip_reason("MNAT", None, "windows-x86_64") == "Probe too old"
    assert st.skip_reason("MNAT", ["PING"], "linux-x86_64") == "Windows only"
    assert st.skip_reason("MNAT", ["PING"], "windows-x86_64") == "MNAT not installed"
    assert st.skip_reason("STUN", ["STUN"], "linux-x86_64") is None
    assert st.skip_reason("STUN", ["PING"], "linux-x86_64") == "Not supported by this probe"


def test_payload_skips_invalid_instances():           # Review Focus 2
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}], "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": "OK", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}},
                      {"UID": "BAD1", "TYPE": "WHAT", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"]},
                      {"UID": "BAD2", "TYPE": "PING", "EVERY": "abc", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}},
                      {"UID": "OFF", "TYPE": "PING", "EVERY": "1m", "ENABLED": False,
                       "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"HOST": "1.1.1.1"}},
                      "not a table"]}
    items = st.payload_for("A", cfg, ["PING"], "linux-x86_64")
    assert [i["UID"] for i in items] == ["OK"] and items[0]["EVERY_S"] == 60
    assert items[0]["PARAMS"]["COUNT"] == 10 and items[0]["FP"] == st.fingerprint(items[0])


def test_payload_capped():
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}], "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": f"T{i:03}", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}} for i in range(60)]}
    assert len(st.payload_for("A", cfg, ["PING"], "linux-x86_64")) == 50


def test_payload_iperf3_offset():
    cfg = {"SERVER_CLIENT": [{"UID": u, "MESH_GROUP_UID_LIST": ["G"]} for u in ("A", "B")],
           "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": "IP", "TYPE": "IPERF3", "EVERY": "10m", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "iperf.example.net"}}]}
    assert st.payload_for("B", cfg, ["IPERF3"], "linux-x86_64")[0]["OFFSET_S"] == 300.0


def test_normalize():
    n = st.normalize({"UID": " S ", "TYPE": "stun", "EVERY": "1m", "SYNCHRONIZED": "true",
                      "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"COUNT": "20", "HOST": ""},
                      "THRESHOLDS": {"RTT_MS": "100", "LOSS_PCT": "2"}})
    assert n["UID"] == "S" and n["TYPE"] == "STUN" and n["SYNCHRONIZED"] is True and n["ENABLED"] is True
    assert n["PARAMS"] == {"COUNT": 20}                       # vide : défaut du type, non écrit
    assert n["THRESHOLDS"] == {"LOSS_PCT": 2.0}               # égal au défaut : non écrit
    assert n["CLIENT_UID_LIST"] == []


def test_slots():
    assert st.offset_for("A", "T", 60, True) == 0
    o = st.offset_for("A", "T", 60, False)
    assert 0 <= o < 60 and o == st.offset_for("A", "T", 60, False) != st.offset_for("B", "T", 60, False)
    assert st.next_slot(1000.0, 60, 0) == 1020.0 and st.next_slot(1020.0, 60, 0) == 1080.0
    assert st.next_slot(1000.0, 60, 30.5) == 1050.5           # créneaux 990,5 · 1050,5


def test_point_and_judge():
    p = st.point("A", {"UID": "T", "TYPE": "STUN"}, {"RTT_MS": 120.0, "LOSS_PCT": 0.0}, {"public_ip": "x"},
                 start=1000.0, slot=1000.0, aligned=True, bound_ms=0.4, duration_ms=210.0)
    assert p["measurement"] == "SYNTRAF_TARGET" and p["tags"] == {"TARGET": "T", "TYPE": "STUN", "SERVER": "A"}
    assert p["fields"]["FAILED"] == 0 and p["fields"]["ALIGNED"] == 1 and p["fields"]["SLOT"] == 1000.0
    assert json.loads(p["fields"]["DETAIL"]) == {"public_ip": "x"}
    j = st.judge("STUN", None, p["fields"])
    assert j["RTT_MS"][0] is True and j["LOSS_PCT"][0] is False and j["FAILED"][0] is False
    assert "JITTER_MS" not in j                                     # absente : pas jugée
    assert "RTT_MS" not in st.judge("STUN", {"RTT_MS": ""}, p["fields"])   # seuil vidé : désactivé
    assert st.judge("STUN", {"RTT_MS": 150}, p["fields"])["RTT_MS"][0] is False
    k = st.judge("IPERF3", None, {"UP_BITRATE_MBPS": 5.0})
    assert "UP_BITRATE_MBPS" not in k                               # pas de seuil par défaut
    assert st.judge("IPERF3", {"UP_BITRATE_MBPS": 10}, {"UP_BITRATE_MBPS": 5.0})["UP_BITRATE_MBPS"][0] is True


def test_normalize_omits_empty_params():
    """Une table PARAMS vide ne se relit pas à l'identique en TOML (écriture refusée) : elle n'est pas écrite."""
    out = st.normalize({"UID": "MN", "TYPE": "MNAT", "EVERY": "30m", "MESH_GROUP_UID_LIST": ["G"]})
    assert "PARAMS" not in out and "THRESHOLDS" not in out


def test_an_unknown_reference_does_not_stop_the_other_probes():   # relecture finale I1
    """Une sonde ou un groupe disparu d'une attribution (TOML édité, ancienne version) : les autres sondes gardent la
    cible ; la référence inconnue reste refusée à l'écriture par l'API."""
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}], "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": "T", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G", "GONE"],
                       "CLIENT_UID_LIST": ["LTE"], "PARAMS": {"HOST": "1.1.1.1"}}]}
    assert [i["UID"] for i in st.payload_for("A", cfg, ["PING"], "linux-x86_64")] == ["T"]
    assert st.field_errors(cfg["TARGET"][0], {"G"}, {"A"})["ASSIGN"] == "Unknown: GONE, LTE"
    assert st.field_errors(cfg["TARGET"][0], {"G"}, {"A"}, strict_refs=False) == {}


def test_targets_follow_a_deleted_or_renamed_probe():               # relecture finale I1
    cfg = {"TARGET": [{"UID": "T", "CLIENT_UID_LIST": ["LTE", "B"], "MESH_GROUP_UID_LIST": ["G"]},
                      {"UID": "U", "CLIENT_UID_LIST": ["B"]}]}
    st.rename_client(cfg, "LTE", "LTE2")
    assert cfg["TARGET"][0]["CLIENT_UID_LIST"] == ["LTE2", "B"]
    st.forget_client(cfg, "B")
    assert cfg["TARGET"][0]["CLIENT_UID_LIST"] == ["LTE2"] and cfg["TARGET"][1]["CLIENT_UID_LIST"] == []
    st.forget_group(cfg, "G")
    assert cfg["TARGET"][0]["MESH_GROUP_UID_LIST"] == []


def test_target_texts_shown_in_the_form_are_translated():         # relecture finale (mineur 9)
    """Libellés, aides et messages d'erreur des types (servis par /targets/types et la validation) : une clé de
    fr.json les traduit, telle quelle ou par un modèle {0} (même correspondance que st_i18n.js)."""
    import json
    import re
    fr = json.loads((Path(__file__).resolve().parents[2] / "lib/webui/static/i18n/fr.json").read_text("utf-8"))
    patterns = [re.compile("^" + re.sub(r"\\{\d+\\}", "(.+?)", re.escape(en)) + "$", re.S)
                for en in fr if re.search(r"\{\d+\}", en)]
    values = {"both", "upload", "download", "HTTP(S)", "Ping", "worldaz.tr.teams.microsoft.com",
              "bool", "choice", "host", "int", "str", "url"}             # valeurs et genres de paramètres
    texts = {t.label for t in st.TYPES.values()} | {t.description for t in st.TYPES.values()}
    for t in st.TYPES.values():
        for p in t.params:
            for v in p:
                if isinstance(v, str) and re.search(r"[a-z]{2}", v):
                    texts.add(v)
    texts |= {v["label"] for v in st.TEMPLATES.values()}
    samples = [{"UID": "", "TYPE": "X"},
               {"UID": "A", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["Z"], "PARAMS": {}},
               {"UID": "A", "TYPE": "HTTP", "EVERY": "1m", "CLIENT_UID_LIST": ["A"],
                "PARAMS": {"URL": "ftp://x", "METHOD": "PUT"}}]
    for s in samples:
        texts |= set(st.field_errors(s, set(), {"A"}).values())
    missing = sorted(t for t in texts - values
                     if t not in fr and not any(p.match(t) for p in patterns) and not re.fullmatch(r"[A-Z0-9_]+", t))
    assert missing == [], missing


def test_renaming_into_a_name_already_listed_keeps_one():          # audit 1, P4 n° 5
    cfg = {"TARGET": [{"UID": "T", "CLIENT_UID_LIST": ["OLD", "B"]}]}
    st.rename_client(cfg, "B", "OLD")
    assert cfg["TARGET"][0]["CLIENT_UID_LIST"] == ["OLD"]



def test_assignment_lists_are_written_without_duplicates():        # audit 2
    assert st.normalize({"UID": "T", "TYPE": "PING", "EVERY": "1m", "CLIENT_UID_LIST": "A, A",
                         "PARAMS": {"HOST": "h"}})["CLIENT_UID_LIST"] == ["A"]


def test_a_target_left_without_probe_stays_valid_but_runs_nowhere():   # décision de l'utilisateur (1-b)
    """Supprimer une sonde ou un groupe n'est jamais refusé à cause d'une cible : celle qui n'a plus aucune sonde
    reste dans la configuration (la grille le signale) ; l'API exige toujours une attribution à l'écriture."""
    cfg = {"MESH_GROUP": [], "SERVER_CLIENT": [{"UID": "B", "MESH_GROUP_UID_LIST": []}],
           "TARGET": [{"UID": "T", "TYPE": "PING", "EVERY": "1m", "CLIENT_UID_LIST": ["A"],
                       "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"HOST": "h"}}]}
    st.forget_client(cfg, "A")
    st.forget_group(cfg, "G")
    t = cfg["TARGET"][0]
    assert t["CLIENT_UID_LIST"] == [] and t["MESH_GROUP_UID_LIST"] == []
    assert st.field_errors(t, set(), {"B"}, strict_refs=False) == {}
    assert "ASSIGN" in st.field_errors(t, set(), {"B"})
    assert st.payload_for("B", cfg, ["PING"], "linux-x86_64") == []


def test_head_cannot_look_for_text_in_the_body():                  # mineur reporté n° 11
    t = {"UID": "W", "TYPE": "HTTP", "EVERY": "1m", "CLIENT_UID_LIST": ["A"],
         "PARAMS": {"URL": "https://example.com/", "METHOD": "HEAD", "EXPECT_TEXT": "ok"}}
    assert "PARAMS.EXPECT_TEXT" in st.field_errors(t, set(), {"A"})


def test_the_hub_refusal_is_translated():                           # mineur reporté n° 14 (antérieur à la branche)
    import json
    fr = json.loads((Path(__file__).resolve().parents[2] / "lib/webui/static/i18n/fr.json").read_text("utf-8"))
    assert "'{0}' is a hub of {1}: choose another hub for it first" in fr


def test_the_editor_survives_a_hand_written_type():                 # mineur reporté n° 6 (contrôle statique)
    page = (Path(__file__).resolve().parents[2] / "lib/webui/templates/targets.html").read_text("utf-8")
    assert 'String(source.TYPE || "").trim().toUpperCase()' in page and "if (source && TYPES[typeName])" in page


def test_mnat_is_no_longer_labelled_experimental():                # validé sur un vrai poste (utilisateur et SYSTEM)
    assert st.TYPES["MNAT"].label == "Microsoft Teams Network Assessment Tool"
    assert st.TEMPLATES["teams_mnat"]["label"] == "Teams — MNAT"
