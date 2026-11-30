"""Écriture TOML des textes libres (lib/st_toml.py) : toml 0.10.2 écrit mal « \\x » et les caractères de contrôle,
ce qui rendait config.toml illisible (ex. une description « C:\\Users\\xavier »)."""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
except ImportError:
    pytest.skip("toml absent (lancer dans l'image du lab)", allow_module_level=True)
from lib import st_toml  # noqa: E402

TRICKY = [r"C:\Users\xavier", r"path \x", "\\", "a\\\\b", "x\x01y", "e\x7f", "tab\tand\r\nlines",
          'q"uote', "l'apostrophe", "Québec 🛰️", "\b\f", ""]


@pytest.mark.parametrize("text", TRICKY)
def test_a_string_reads_back_identical(text):
    assert toml.loads(st_toml.dumps({"D": text}))["D"] == text


def test_strings_inside_arrays_of_tables_and_lists_read_back_identical():
    cfg = {"GLOBAL": {"X": r"C:\x"},
           "SERVER_CLIENT": [{"UID": "A", "DESCRIPTION": r"C:\Users\xavier", "MESH_GROUP_UID_LIST": [r"g\x1", "h"],
                              "BEHIND_NAT": True}]}
    assert toml.loads(st_toml.dumps(cfg)) == cfg



# ------------------------------------------------------------------- relecture (revue du 29 novembre)
# toml 0.10.2 relit mal des chaînes pourtant bien échappées : « " » seul ou « ""… » relu vide, un caractère de
# contrôle suivi de « \\u » illisible, « ,x » dans une liste : IndexError. La configuration est relue avec tomllib.
REVIEW = ['"', '""a', '"""', "\x01 C:" + chr(92) + "users", ",x", "C:" + chr(92) + "Users" + chr(92) + "x" + chr(92)]


@pytest.mark.parametrize("text", REVIEW)
def test_what_toml_misread_now_reads_back_identical(text):
    cfg = {"SERVER_CLIENT": [{"UID": "A", "DESCRIPTION": text, "MESH_GROUP_UID_LIST": [text, "g"]}]}
    assert st_toml.loads(st_toml.dumps(cfg)) == cfg


def test_a_file_that_only_the_old_reader_accepts_still_loads(monkeypatch):
    import tomllib

    def refuse(text):
        raise tomllib.TOMLDecodeError("refusé")
    monkeypatch.setattr(st_toml.tomllib, "loads", refuse)
    assert st_toml.loads('a = 1\n') == {"a": 1}


def test_any_reading_failure_is_a_decode_error(monkeypatch):
    with pytest.raises(st_toml.DecodeError):
        st_toml.loads("a = ")
    monkeypatch.setattr(st_toml.toml, "loads", lambda text: [][1])  # IndexError de toml 0.10.2
    with pytest.raises(st_toml.DecodeError):
        st_toml.loads("a = ")


def test_load_reads_a_file(tmp_path):
    f = tmp_path / "c.toml"
    f.write_text(st_toml.dumps({"D": "it's " + chr(92)}), encoding="utf-8")
    assert st_toml.load(f) == {"D": "it's " + chr(92)}
    assert st_toml.load(str(f)) == {"D": "it's " + chr(92)}


def test_write_toml_never_writes_a_file_that_would_not_read_back(monkeypatch, tmp_path):
    from lib import st_read_toml
    f = tmp_path / "config.toml"
    f.write_text("A = 1\n", encoding="utf-8")
    monkeypatch.setattr(st_toml, "loads", lambda text: {"A": "autre chose"})
    assert st_read_toml.write_toml({"A": 2}, str(f)) is False
    assert f.read_text(encoding="utf-8") == "A = 1\n"



def test_a_file_with_a_byte_order_mark_loads(tmp_path):
    f = tmp_path / "c.toml"
    f.write_bytes(b"\xef\xbb\xbf" + 'D = "Québec"\n'.encode("utf-8"))
    assert st_toml.load(f) == {"D": "Québec"}


def test_an_old_file_in_the_system_encoding_still_loads(tmp_path, monkeypatch):
    import locale
    monkeypatch.setattr(locale, "getpreferredencoding", lambda do_setlocale=True: "cp1252")
    f = tmp_path / "c.toml"
    f.write_bytes('D = "Québec"\n'.encode("cp1252"))
    assert st_toml.load(f) == {"D": "Québec"}


def test_a_write_interrupted_midway_leaves_the_previous_config_intact(monkeypatch, tmp_path):
    """write_toml réécrivait config.toml en place (O_TRUNC) : un arrêt ou un disque plein pendant l'écriture le
    laissait vide ou tronqué, et la sonde perdait son serveur et son jeton. Écriture atomique (temporaire + replace)."""
    from lib import st_read_toml
    f = tmp_path / "config.toml"
    f.write_text('[CLIENT]\nSERVER = "10.0.0.1"\nTOKEN = "secret"\n', encoding="utf-8")
    before = f.read_text(encoding="utf-8")
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    try:
        st_read_toml.write_toml({"CLIENT": {"SERVER": "10.0.0.1", "TOKEN": "secret", "KEY": "x"}}, str(f))
    except OSError:
        pass
    assert f.read_text(encoding="utf-8") == before
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"], "fichier temporaire laissé derrière"


def test_write_toml_replaces_the_file_and_keeps_it_private(tmp_path):
    from lib import st_read_toml
    f = tmp_path / "config.toml"
    f.write_text("A = 1\n", encoding="utf-8")
    assert st_read_toml.write_toml({"A": 2, "B": "é"}, str(f)) is True
    assert st_toml.load(f) == {"A": 2, "B": "é"}
    if os.name != "nt":
        assert (f.stat().st_mode & 0o777) == 0o600
