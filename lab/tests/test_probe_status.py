"""État de la sonde pour l'icône de la zone de notification (lib/st_probe_status.py) : status.json, sans secret."""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_probe_status as ps  # noqa: E402

CONFIG = {"CLIENT": {"CLIENT_UID": "SITE-A", "SERVER": "10.0.0.5", "SERVER_PORT": "6531", "TOKEN": "secret-token"},
          "GLOBAL": {}}


@pytest.fixture
def status():
    return ps.ProbeStatus(started_at=1000.0)


def edge(kind, name="X"):
    return SimpleNamespace(syntraf_instance_type=kind, name=name)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def test_the_file_says_who_where_and_the_state_without_any_secret(status, tmp_path):
    path = tmp_path / "status.json"
    assert status.write(CONFIG, [edge("CONNECTOR"), edge("CONNECTOR"), edge("LISTENER"), edge("STATS")], 3, path,
                        now=1002.0)
    d = read(path)
    assert d == {"format": 1, "uid": "SITE-A", "server": "10.0.0.5:6531", "version": ps.version(), "pid": os.getpid(),
                 "started_at": 1000.0, "updated_at": 1002.0, "refresh_s": 10.0, "state": "connecting", "state_since": 1000.0,
                 "problem": None, "flows": {"sent": 2, "received": 1}, "backlog": 3, "delivered_at": None}
    assert "secret-token" not in path.read_text(encoding="utf-8")


def test_retries_do_not_reset_the_disconnection(status):
    """La sonde retente toutes les quelques secondes : « déconnectée depuis » compte depuis la perte de connexion
    (ou le démarrage), pas depuis le dernier essai ; sinon les 2 min du rouge ne seraient jamais atteintes."""
    status.problem("server unreachable: timed out")
    status.set_state("disconnected", now=1001.0)
    status.set_state("connecting", now=1005.0)
    status.set_state("disconnected", now=1006.0)
    s = status.snapshot()
    assert (s["state"], s["state_since"], s["problem"]) == ("disconnected", 1000.0, "server unreachable: timed out")


def test_a_connection_clears_the_problem_and_a_loss_starts_a_new_disconnection(status):
    status.problem("server unreachable: timed out")
    status.set_state("connected", now=1006.0)
    s = status.snapshot()
    assert (s["state"], s["state_since"], s["problem"]) == ("connected", 1006.0, None)
    status.set_state("connected", now=1008.0)
    assert status.snapshot()["state_since"] == 1006.0
    status.problem("connection lost")
    status.set_state("disconnected", now=1010.0)
    status.set_state("connecting", now=1015.0)
    s = status.snapshot()
    assert (s["state"], s["state_since"], s["problem"]) == ("disconnected", 1010.0, "connection lost")


def test_a_refusal_stays_until_the_next_connection(status):
    status.set_state("refused", now=1001.0, problem="waiting for an administrator to approve this probe")
    status.set_state("disconnected", now=1002.0)   # fin de la session refusée
    status.set_state("connecting", now=1010.0)     # essai suivant
    status.set_state("refused", now=1020.0, problem="waiting for an administrator to approve this probe")
    s = status.snapshot()
    assert (s["state"], s["state_since"], s["problem"]) == (
        "refused", 1001.0, "waiting for an administrator to approve this probe")
    status.set_state("connected", now=1030.0)
    assert status.snapshot()["state"] == "connected"


def test_a_failed_connection_after_a_refusal_says_so(status):
    """Refusée, puis le serveur devient injoignable : l'état le dit (le refus n'est plus la raison)."""
    status.set_state("refused", now=1001.0, problem="INVALID TOKEN")
    status.problem("server unreachable: timed out")
    status.set_state("disconnected", now=1010.0, failed=True)
    s = status.snapshot()
    assert (s["state"], s["state_since"], s["problem"]) == ("disconnected", 1010.0, "server unreachable: timed out")


def test_writes_are_spaced_by_five_seconds(status, tmp_path):
    path = tmp_path / "status.json"
    assert status.write(CONFIG, [], 0, path, now=1000.0, mono=10.0)
    assert not status.write(CONFIG, [], 0, path, now=1004.0, mono=14.0)
    assert status.write(CONFIG, [], 0, path, now=1005.0, mono=15.0)
    assert read(path)["updated_at"] == 1005.0


def test_a_clock_set_back_does_not_stop_the_writes(status, tmp_path):
    """Audit 6 : la cadence suivait time.time() ; l'horloge reculée (NTP au démarrage), plus aucune écriture jusqu'à
    ce qu'elle ait rattrapé, et l'icône affichait le dernier état (vert alors que la sonde avait perdu le serveur)."""
    path = tmp_path / "status.json"
    assert status.write(CONFIG, [], 0, path, now=5000.0, mono=10.0)
    assert status.write(CONFIG, [], 0, path, now=1400.0, mono=16.0)     # une heure en arrière
    assert read(path)["updated_at"] == 1400.0


def test_a_file_held_open_by_the_icon_is_replaced_on_a_second_try(status, tmp_path, monkeypatch):
    """Windows : os.replace vers un fichier que l'icône lit au même instant échoue (PermissionError)."""
    path = tmp_path / "status.json"
    real, refusals = os.replace, []

    def replace(a, b):
        if len(refusals) < 2:
            refusals.append(a)
            raise PermissionError(5, "Accès refusé", str(b))
        return real(a, b)
    monkeypatch.setattr(ps.os, "replace", replace)
    monkeypatch.setattr(ps.time, "sleep", lambda s: None)
    assert status.write(CONFIG, [], 0, path, now=1000.0, mono=1.0)
    assert len(refusals) == 2 and read(path)["updated_at"] == 1000.0


def test_a_delivery_is_noted(status):
    status.delivered(now=1234.5)
    assert status.snapshot()["delivered_at"] == 1234.5


def test_a_write_failure_is_never_raised(status, tmp_path):
    assert status.write(CONFIG, [], 0, tmp_path / "missing" / "dir" / "status.json", now=1000.0) is False
    assert not list(tmp_path.iterdir())


def test_the_write_is_atomic(status, tmp_path, monkeypatch):
    path = tmp_path / "status.json"
    path.write_text('{"format": 1, "state": "connected"}', encoding="utf-8")
    calls = []
    real = os.replace
    monkeypatch.setattr(ps.os, "replace", lambda a, b: calls.append((a, b)) or real(a, b))
    status.write(CONFIG, [], 0, path, now=1000.0)
    # Windows : un antivirus ou l'indexeur qui lit le fichier fait refaire le remplacement (REPLACE_TRIES) ; un fil
    # d'un autre test peut aussi appeler os.replace pendant ce temps : seuls comptent les appels vers ce fichier
    mine = [c for c in calls if c[1] == str(path)]
    assert mine and set(mine) == {mine[0]} and not os.path.exists(mine[0][0])
    assert [p.name for p in tmp_path.iterdir()] == ["status.json"]


def test_the_default_path_is_in_the_data_folder():
    from lib.st_global import DefaultValues
    assert ps.default_path() == os.path.join(str(DefaultValues.SYNTRAF_DATA_DIR), "status.json")


def test_an_unknown_state_is_refused(status):
    with pytest.raises(ValueError):
        status.set_state("sleeping")


def test_the_file_gives_its_rhythm(status, tmp_path):
    """L'icône juge la sonde arrêtée si le fichier n'est plus rafraîchi : elle doit connaître le rythme du chien de
    garde (WATCHDOG_CHECK_RATE, 10 s par défaut, réglable), jamais moins que WRITE_EVERY_S."""
    path = tmp_path / "status.json"
    status.write({"CLIENT": {}, "GLOBAL": {"WATCHDOG_CHECK_RATE": "60"}}, [], 0, path, now=1000.0, mono=100.0)
    assert read(path)["refresh_s"] == 60.0
    status.write({"CLIENT": {}, "GLOBAL": {"WATCHDOG_CHECK_RATE": "0.5"}}, [], 0, path, now=2000.0, mono=200.0)
    assert read(path)["refresh_s"] == 5.0
    status.write({"CLIENT": {}, "GLOBAL": {"WATCHDOG_CHECK_RATE": "abc"}}, [], 0, path, now=3000.0, mono=300.0)
    assert read(path)["refresh_s"] == 10.0
