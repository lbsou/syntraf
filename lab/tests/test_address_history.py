"""Adresse « vue en dernier » de chaque sonde et historique de ses changements (lib/st_address_history.py).

Le serveur note, à chaque connexion authentifiée, l'adresse d'où vient la sonde (celle qu'il voit : derrière un NAT,
celle du NAT) et, à la déconnexion, l'heure où elle l'a quittée. Gardé sur disque : la liste Clients et la fiche
d'une sonde le montrent encore après un redémarrage du serveur."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_address_history as ah  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def test_a_new_address_starts_a_new_entry_and_the_same_one_extends_it(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("P", "203.0.113.5", now=1000.0)
    h.left("P", now=1500.0)
    h.seen("P", "203.0.113.5", now=2000.0)
    h.seen("P", "198.51.100.7", now=3000.0)
    assert h.changes("P") == [{"address": "198.51.100.7", "first_seen": 3000.0, "last_seen": 3000.0},
                              {"address": "203.0.113.5", "first_seen": 1000.0, "last_seen": 2000.0}]


def test_the_last_seen_address_and_time(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    assert h.last("P") is None
    h.seen("P", "203.0.113.5", now=1000.0)
    h.left("P", now=1600.0)
    assert h.last("P") == {"address": "203.0.113.5", "at": 1600.0}


def test_it_survives_a_restart(tmp_path):
    path = tmp_path / "a.json"
    h = ah.AddressHistory(path)
    h.seen("P", "203.0.113.5", now=1000.0)
    h.flush()
    assert ah.AddressHistory(path).last("P") == {"address": "203.0.113.5", "at": 1000.0}


def test_the_history_is_bounded_in_entries_and_age(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json", keep=3, days=10)
    for i in range(5):
        h.seen("P", f"203.0.113.{i}", now=1000.0 + i)
    assert [c["address"] for c in h.changes("P")] == ["203.0.113.4", "203.0.113.3", "203.0.113.2"]
    h.seen("P", "198.51.100.1", now=1004.0 + 11 * 86400)
    assert [c["address"] for c in h.changes("P")] == ["198.51.100.1"]


def test_the_last_entry_is_kept_however_old(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json", days=10)
    h.seen("P", "203.0.113.5", now=1000.0)
    h.seen("Q", "203.0.113.6", now=1000.0 + 5 * 86400)  # une autre sonde vue plus tard ne l'efface pas
    assert h.last("P") == {"address": "203.0.113.5", "at": 1000.0}


def test_rename_and_drop(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("P", "203.0.113.5", now=1000.0)
    h.rename("P", "P2")
    assert h.last("P") is None and h.last("P2")["address"] == "203.0.113.5"
    h.drop("P2")
    assert h.last("P2") is None
    assert ah.AddressHistory(tmp_path / "a.json").last("P2") is None


def test_left_without_a_connection_does_nothing(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.left("P", now=10.0)
    assert h.last("P") is None and not (tmp_path / "a.json").exists()


def test_a_damaged_file_starts_empty(tmp_path):
    path = tmp_path / "a.json"
    path.write_text("{not json", encoding="utf-8")
    h = ah.AddressHistory(path)
    assert h.last("P") is None
    (bad,) = tmp_path.glob("a.json.bad-*")
    assert bad.read_text(encoding="utf-8") == "{not json"  # mis de côté, pas écrasé
    h.seen("P", "203.0.113.5", now=1.0)
    h.flush()
    assert json.loads(path.read_text(encoding="utf-8"))["P"]["changes"][0]["address"] == "203.0.113.5"


def test_malformed_entries_are_ignored(tmp_path):
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"P": {"changes": [{"address": 5}, "x", {"address": "203.0.113.5", "first_seen": 1,
                                                                      "last_seen": 2}]}, "Q": "x"}), encoding="utf-8")
    h = ah.AddressHistory(path)
    assert h.changes("P") == [{"address": "203.0.113.5", "first_seen": 1, "last_seen": 2}]
    assert h.last("Q") is None


def test_a_write_failure_never_raises(tmp_path, monkeypatch):
    h = ah.AddressHistory(tmp_path / "a.json")

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(ah.st_files, "write_private_atomic", boom)
    h.seen("P", "203.0.113.5", now=1.0)  # gardée en mémoire, journalisée
    h.flush()
    h.tick(["P"], now=100.0)
    assert h.last("P")["address"] == "203.0.113.5"


def test_an_empty_address_is_not_recorded(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("P", "", now=1.0)
    h.seen("P", None, now=1.0)
    assert h.last("P") is None


# ------------------------------------------------------------------------------------- branchement dans le serveur

def test_the_server_notes_the_address_at_authentication_and_the_time_at_disconnection():
    src = (ROOT / "lib/st_mesh.py").read_text(encoding="utf-8")
    auth = src[src.index("addresses_changed = st_addresses.LEARNED.record("):]
    assert re.search(r"_note_address\(obj_client\.client_uid, obj_client\.ip_address\)", auth[:800])
    gone = src[src.index('obj.status = "DISCONNECTED"') - 400:src.index('obj.status = "DISCONNECTED"') + 200]
    assert "_note_departure(obj.client_uid)" in gone


def test_noting_never_breaks_the_connection(monkeypatch):
    import pytest
    try:
        import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
        from lib import st_mesh
    except (ImportError, SystemExit):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")

    class Broken:
        def seen(self, *a, **k):
            raise RuntimeError("x")

        left = seen
    monkeypatch.setattr(ah, "store", lambda: Broken())
    st_mesh._note_address("P", "203.0.113.5")
    st_mesh._note_departure("P")


# ------------------------------------------------------------------------------- constats de l'audit (94bd6f2)

def test_a_connection_does_not_write_on_the_authentication_thread(tmp_path, monkeypatch):
    writes = []
    monkeypatch.setattr(ah.st_files, "write_private_atomic", lambda *a, **k: writes.append(1))
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("P", "203.0.113.5", now=1.0)
    h.left("P", now=2.0)
    assert not writes


def test_the_server_loop_keeps_connected_probes_seen_and_writes_once_a_minute(tmp_path):
    path = tmp_path / "a.json"
    h = ah.AddressHistory(path)
    h.seen("P", "203.0.113.5", now=1000.0)
    h.tick(["P"], now=1000.0)
    assert ah.AddressHistory(path).last("P")["at"] == 1000.0
    h.tick(["P"], now=1030.0)  # seule l'heure avance : en mémoire seulement
    assert h.last("P")["at"] == 1030.0 and ah.AddressHistory(path).last("P")["at"] == 1000.0
    h.tick(["P"], now=1000.0 + ah.FLUSH_S)
    assert ah.AddressHistory(path).last("P")["at"] == 1000.0  # heure seulement : toutes les REFRESH_S
    h.tick(["P"], now=1000.0 + ah.REFRESH_S)
    assert ah.AddressHistory(path).last("P")["at"] == 1000.0 + ah.REFRESH_S
    h.seen("Q", "198.51.100.2", now=1000.0 + ah.REFRESH_S + 10)
    h.tick(["P", "Q"], now=1000.0 + ah.REFRESH_S + ah.FLUSH_S)  # un vrai changement : au plus une minute
    assert ah.AddressHistory(path).last("Q")["address"] == "198.51.100.2"


def test_a_server_stop_keeps_the_time_the_probe_was_last_connected(tmp_path):
    # audit : arrêt du serveur sans déconnexion notée, sonde jamais revenue : « il y a 20 jours » au lieu de l'heure
    # où elle a été vue en dernier
    path = tmp_path / "a.json"
    h = ah.AddressHistory(path)
    h.seen("P", "203.0.113.5", now=0.0)
    for minute in range(1, 20):
        h.tick(["P"], now=minute * 60.0)
    h.flush()  # atexit
    assert ah.AddressHistory(path).last("P")["at"] == 19 * 60.0


def test_a_removed_probe_not_seen_for_a_year_is_forgotten(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json", days=10)
    h.seen("GONE", "203.0.113.5", now=0.0)  # retirée en éditant le fichier de configuration
    h.seen("AWAY", "203.0.113.7", now=0.0)  # déclarée, absente depuis longtemps (site saisonnier)
    h.seen("P", "203.0.113.6", now=0.0)
    h.tick(["P"], now=11 * 86400.0, declared=["P", "AWAY"])
    assert h.last("GONE") is None and h.last("P")["at"] == 11 * 86400.0
    assert h.last("AWAY") == {"address": "203.0.113.7", "at": 0.0}


def test_a_clock_jump_erases_nothing_declared(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json", days=10)
    h.seen("P", "203.0.113.6", now=0.0)
    h.tick([], now=400 * 86400.0)  # liste des déclarées inconnue : rien n'est purgé
    h.tick([], now=400 * 86400.0, declared=["P"])
    assert h.last("P")["address"] == "203.0.113.6"


def test_renaming_onto_an_old_history_replaces_it(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("OLD", "198.51.100.1", now=1.0)
    h.seen("P", "203.0.113.5", now=2.0)
    h.rename("P", "OLD")
    assert h.changes("OLD") == [{"address": "203.0.113.5", "first_seen": 2.0, "last_seen": 2.0}]


def test_the_store_is_flushed_at_exit_and_ticked_by_the_server_loop():
    src = (ROOT / "lib/st_address_history.py").read_text(encoding="utf-8")
    assert "atexit.register(_STORE[0].flush)" in src
    loop = (ROOT / "syntraf.py").read_text(encoding="utf-8")
    assert "st_address_history.tick(dict_of_clients" in loop


def test_tick_never_raises(monkeypatch):
    def boom():
        raise RuntimeError("x")
    monkeypatch.setattr(ah, "store", boom)
    ah.tick({"P": object()})


# ------------------------------------------------------------------- constats de l'audit de 40a8c41 (P4)

def test_valid_json_of_the_wrong_shape_is_kept_aside(tmp_path):
    for i, text in enumerate(('["x"]', '{"P": {"changes": [{"address": 5}]}}')):
        path = tmp_path / f"a{i}.json"
        path.write_text(text, encoding="utf-8")
        h = ah.AddressHistory(path)
        h.seen("P", "203.0.113.5", now=1.0)
        h.flush()
        (bad,) = tmp_path.glob(f"a{i}.json.bad-*")
        assert bad.read_text(encoding="utf-8") == text


def test_an_empty_object_is_not_kept_aside(tmp_path):
    path = tmp_path / "a.json"
    path.write_text("{}", encoding="utf-8")
    ah.AddressHistory(path)
    assert not list(tmp_path.glob("*.bad-*"))


def test_a_second_failed_start_keeps_the_first_copy(tmp_path, monkeypatch):
    path = tmp_path / "a.json"
    clock = iter([1000.0, 2000.0])
    monkeypatch.setattr(ah.time, "time", lambda: next(clock))
    path.write_text("{abim1", encoding="utf-8")
    ah.AddressHistory(path)
    path.write_text("{abim2", encoding="utf-8")
    ah.AddressHistory(path)
    assert sorted(p.read_text(encoding="utf-8") for p in tmp_path.glob("a.json.bad-*")) == ["{abim1", "{abim2"]


def test_writing_never_holds_the_lock_the_authentication_takes(tmp_path, monkeypatch):
    h = ah.AddressHistory(tmp_path / "a.json")
    held = []
    monkeypatch.setattr(ah.st_files, "write_private_atomic", lambda *a, **k: held.append(h.lock.locked()))
    h.seen("P", "203.0.113.5", now=1.0)
    h.tick(["P"], now=1.0)
    h.rename("P", "Q")
    h.drop("Q")
    assert held == [False, False, False]


def test_an_older_write_never_replaces_a_newer_one(tmp_path):
    h = ah.AddressHistory(tmp_path / "a.json")
    h.seen("P", "203.0.113.5", now=1.0)
    with h.lock:
        old = h._payload(1.0)
    h.seen("P", "198.51.100.1", now=2.0)
    h.flush()
    h._write(old)  # écriture retardée d'un tour précédent
    assert ah.AddressHistory(tmp_path / "a.json").last("P")["address"] == "198.51.100.1"


def test_a_failed_write_is_retried(tmp_path, monkeypatch):
    path = tmp_path / "a.json"
    h = ah.AddressHistory(path)
    h.seen("P", "203.0.113.5", now=1.0)
    real = ah.st_files.write_private_atomic

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(ah.st_files, "write_private_atomic", boom)
    h.tick([], now=1.0)
    monkeypatch.setattr(ah.st_files, "write_private_atomic", real)
    h.tick([], now=1.0 + ah.FLUSH_S)
    assert ah.AddressHistory(path).last("P")["address"] == "203.0.113.5"


def test_the_server_loop_passes_the_declared_probes():
    assert "st_address_history.tick(dict_of_clients, config)" in (ROOT / "syntraf.py").read_text(encoding="utf-8")
