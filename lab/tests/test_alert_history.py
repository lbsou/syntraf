"""Historique des alertes gardé sur disque (lib/st_alert_history.py) : il survit à un redémarrage du serveur, comme
les alertes ouvertes, et se filtre par période, type et mots."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_alert_history as ah  # noqa: E402
from lib import st_baseline as bl  # noqa: E402

BAD, GOOD = bl.Verdict(True, 3.0, "loss 4 % (usual 0 %)"), bl.Verdict(False, 0.1, "ok")
KEY = ("G1", "LAB_C1", "LAB_C2", "loss")
T0 = (int(__import__("time").time()) // 60 - 600) * 60  # il y a 10 h : dans la rétention
INFO = {"MESH_GROUP": "G1", "CLIENT": "LAB_C1", "SERVER": "LAB_C2", "METRIC": "loss"}


def cycle(book, key, info, start, open_after=3, close_after=3):
    t = start
    for _ in range(open_after):
        book.update(key, BAD, t, info)
        t += 60
    for _ in range(close_after):
        book.update(key, GOOD, t, info)
        t += 60
    return t


def test_closed_alerts_survive_a_restart(tmp_path):
    book = bl.AlertBook(open_after=3, close_after=3)
    book.persist(ah.AlertHistory(tmp_path), "flow")
    cycle(book, KEY, INFO, T0)
    assert len(book.recent()) == 1
    again = bl.AlertBook(open_after=3, close_after=3)          # redémarrage : carnet neuf
    again.persist(ah.AlertHistory(tmp_path), "flow")
    [alert] = again.recent()
    assert alert["CLIENT"] == "LAB_C1" and alert["opened_at"] == T0 + 120 and alert["closed_at"] == T0 + 300


def test_an_open_alert_resumes_with_its_opening_time_and_still_closes(tmp_path):
    book = bl.AlertBook(open_after=3, close_after=3)
    book.persist(ah.AlertHistory(tmp_path), "flow")
    for t in (0, 60, 120):
        book.update(KEY, BAD, T0 + t, INFO)
    again = bl.AlertBook(open_after=3, close_after=3)
    again.persist(ah.AlertHistory(tmp_path), "flow")
    [alert] = again.open()
    assert alert["opened_at"] == T0 + 120
    assert again.update(KEY, BAD, T0 + 600, INFO) == []         # toujours ouverte : pas de seconde ouverture
    for t in (660, 720):
        assert again.update(KEY, GOOD, T0 + t, INFO) == []
    assert again.update(KEY, GOOD, T0 + 780, INFO) == ["close"]
    assert again.open() == [] and again.recent()[0]["opened_at"] == T0 + 120


def test_an_open_alert_of_a_flow_gone_during_the_restart_is_closed(tmp_path):
    book = bl.AlertBook(open_after=1)
    book.persist(ah.AlertHistory(tmp_path), "flow")
    book.update(KEY, BAD, T0, INFO)
    again = bl.AlertBook(open_after=1)
    again.persist(ah.AlertHistory(tmp_path), "flow")
    again.forget(set())
    assert again.open() == [] and again.recent()[0]["closed_at"] == T0
    assert bl.AlertBook().persist(ah.AlertHistory(tmp_path), "flow") is None  # rien d'ouvert n'est repris
    assert ah.AlertHistory(tmp_path).load_open("flow") == []


def test_each_book_keeps_its_own_alerts(tmp_path):
    h = ah.AlertHistory(tmp_path)
    flow, health = bl.AlertBook(), bl.AlertBook()
    flow.persist(h, "flow")
    health.persist(h, "health")
    cycle(flow, KEY, INFO, T0)
    cycle(health, ("SYNTRAF", "LAB_C3", "", "probe_disconnected"),
          {"KIND": "health", "SUBJECT": "LAB_C3", "METRIC": "probe_disconnected", "MESH_GROUP": "SYNTRAF"}, T0)
    again = bl.AlertBook()
    again.persist(ah.AlertHistory(tmp_path), "health")
    assert [a["METRIC"] for a in again.recent()] == ["probe_disconnected"]


def test_the_history_filters_by_period_kind_and_words(tmp_path):
    h = ah.AlertHistory(tmp_path)
    for i, (group, client, metric, kind) in enumerate([("G1", "LAB_C1", "loss", ""), ("G2", "LAB_C2", "jitter", ""),
                                                       ("SYNTRAF", "LAB_C3", "probe_disconnected", "health")]):
        h.append({"MESH_GROUP": group, "CLIENT": client, "METRIC": metric, "KIND": kind, "opened_at": i * 1000,
                  "closed_at": i * 1000 + 500, "explanation": f"{metric} on {client}"}, now=0)
    assert [a["CLIENT"] for a in h.query()] == ["LAB_C3", "LAB_C2", "LAB_C1"]             # récentes d'abord
    assert [a["CLIENT"] for a in h.query(since=1000)] == ["LAB_C3", "LAB_C2"]
    assert [a["CLIENT"] for a in h.query(until=1600)] == ["LAB_C2", "LAB_C1"]
    assert [a["CLIENT"] for a in h.query(kind="health")] == ["LAB_C3"]
    assert [a["CLIENT"] for a in h.query(kind="flow")] == ["LAB_C2", "LAB_C1"]
    assert [a["CLIENT"] for a in h.query(text="g2 JITTER")] == ["LAB_C2"]
    assert [a["CLIENT"] for a in h.query(metric="loss")] == ["LAB_C1"]
    assert len(h.query(limit=1)) == 1


def test_alerts_older_than_the_retention_are_purged(tmp_path):
    h = ah.AlertHistory(tmp_path, days=90)
    day = 86400
    h.append({"METRIC": "old", "closed_at": 0}, now=0)
    h.append({"METRIC": "new", "closed_at": 95 * day}, now=95 * day)  # purge du jour : l'ancienne a 95 jours
    assert [a["METRIC"] for a in h.query()] == ["new"]
    assert len((tmp_path / ah.HISTORY_FILE).read_text().splitlines()) == 1


def test_a_damaged_line_is_skipped(tmp_path):
    h = ah.AlertHistory(tmp_path)
    h.append({"METRIC": "loss", "closed_at": 10}, now=0)
    with open(tmp_path / ah.HISTORY_FILE, "a", encoding="utf-8") as f:
        f.write("{not json\n")
    assert [a["METRIC"] for a in h.query()] == ["loss"]


def test_an_unwritable_history_does_not_stop_the_alerts(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    book = bl.AlertBook(open_after=1, close_after=1)
    book.persist(ah.AlertHistory(blocker / "sub"), "flow")      # répertoire impossible à créer
    assert book.update(KEY, BAD, 0, INFO) == ["open"]
    assert book.update(KEY, GOOD, 60, INFO) == ["close"]


@pytest.fixture
def api_env(request):
    try:
        import test_webui_api  # noqa: F401
    except (ImportError, SystemExit, pytest.skip.Exception):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return request.getfixturevalue("env")


try:
    from test_webui_api import env  # noqa: F401,E402 - fixture du serveur de test
except (ImportError, SystemExit, pytest.skip.Exception):
    pass


def test_the_api_returns_the_filtered_history(api_env, tmp_path, monkeypatch):
    h = ah.AlertHistory(tmp_path)
    monkeypatch.setattr(ah, "_HISTORY", [h])
    import time
    now = time.time()
    # dans l'ordre de fermeture, comme le carnet les écrit
    h.append({"MESH_GROUP": "G1", "CLIENT": "OLD", "METRIC": "loss", "opened_at": now - 9 * 86400,
              "closed_at": now - 8 * 86400, "explanation": "loss"}, now=now)
    h.append({"MESH_GROUP": "G1", "CLIENT": "LAB_C1", "METRIC": "loss", "opened_at": now - 900, "closed_at": now - 600,
              "explanation": "loss"}, now=now)
    c = api_env["client"]
    r = c.get("/api/v1/alerts/history?since=7d")
    assert r.status_code == 200 and [a["CLIENT"] for a in r.get_json()["alerts"]] == ["LAB_C1"]
    assert [a["CLIENT"] for a in c.get("/api/v1/alerts/history?since=30d&q=old").get_json()["alerts"]] == ["OLD"]
    assert c.get("/api/v1/alerts/history").get_json()["retention_days"] == ah.RETENTION_DAYS
    json.dumps(r.get_json())


def test_attaching_the_history_again_changes_nothing(tmp_path):
    """Le serveur l'appelle depuis sa boucle principale : rattacher ne doit ni recharger les ouvertes ni remettre à
    zéro leur retour à la normale (sinon une alerte reprise ne se referme jamais)."""
    h = ah.AlertHistory(tmp_path)
    book = bl.AlertBook(open_after=1, close_after=3)
    book.persist(h, "flow")
    book.update(KEY, BAD, T0, INFO)
    for i, t in enumerate((60, 120, 180)):
        book.persist(h, "flow")
        events = book.update(KEY, GOOD, T0 + t, INFO)
    assert events == ["close"] and book.open() == []


def test_persist_alerts_attaches_both_books_once(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "HEALTH_BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "_PERSIST_TRIED", False)
    h = ah.AlertHistory(tmp_path)
    bl.persist_alerts(h)
    bl.persist_alerts(ah.AlertHistory(tmp_path / "other"))
    assert bl.BOOK._history is h and bl.HEALTH_BOOK._history is h


# ------------------------------------------------------------------ chasse aux bogues (B211 à B214)

def test_an_old_alert_written_last_does_not_hide_the_recent_ones(tmp_path):
    """B211 : une alerte fermée à sa dernière activité (flux retiré, des jours plus tôt) écrite en dernier arrêtait la
    lecture : l'historique récent paraissait vide."""
    h = ah.AlertHistory(tmp_path)
    for i in range(5):
        h.append({"METRIC": "loss", "CLIENT": f"C{i}", "closed_at": T0 - 3600 + i}, now=T0)
    h.append({"METRIC": "loss", "CLIENT": "OLD", "closed_at": T0 - 3 * 86400}, now=T0)
    assert len(h.query(since=T0 - 2 * 3600)) == 5


def test_the_last_activity_of_open_alerts_is_saved(tmp_path):
    """B212 : last_at n'était écrit qu'à l'ouverture ; après un redémarrage, un flux retiré se refermait à l'heure de
    son ouverture."""
    h = ah.AlertHistory(tmp_path)
    book = bl.AlertBook(open_after=1)
    book.persist(h, "flow")
    book.update(KEY, BAD, T0, INFO)
    book.update(KEY, BAD, T0 + 3600, INFO)
    book.forget({KEY})                                           # fin d'une évaluation : l'état est écrit
    assert h.load_open("flow")[0]["last_at"] == T0 + 3600


def test_an_unusable_history_is_tried_once_and_bad_entries_are_skipped(tmp_path, monkeypatch, caplog):
    """B213 : persist_alerts réessayait à chaque tour de la boucle (avertissement chaque seconde) ; une clé mal formée
    dans alerts_open.json levait TypeError à chaque démarrage."""
    monkeypatch.setattr(bl, "BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "HEALTH_BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "_PERSIST_TRIED", False)
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [
        {"key": ["G", ["nested"], "x", "loss"], "opened_at": 1}, {"key": "abc", "opened_at": 1},
        {"key": ["G1", "LAB_C1", "LAB_C2", "loss"], "opened_at": 5, "last_at": 5, "explanation": "", "score": 1}]}))
    h = ah.AlertHistory(tmp_path)
    bl.persist_alerts(h)
    assert [a["key"] for a in bl.BOOK.open()] == [["G1", "LAB_C1", "LAB_C2", "loss"]]
    calls = []
    monkeypatch.setattr(ah.AlertHistory, "load_open", lambda self, name: calls.append(name) or [])
    monkeypatch.setattr(bl, "BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "_PERSIST_TRIED", False)
    broken = ah.AlertHistory(tmp_path)
    monkeypatch.setattr(broken, "query", lambda **k: (_ for _ in ()).throw(RuntimeError("disk")))
    bl.persist_alerts(broken)
    bl.persist_alerts(broken)
    assert calls.count("flow") == 1                              # une seule tentative


def test_damaged_lines_never_lose_the_next_alert_nor_break_the_reading(tmp_path):
    """B214 : une ligne finale tronquée (arrêt brutal) collait l'alerte suivante à elle ; une ligne JSON qui n'est pas
    un objet levait AttributeError (500, et dans le carnet d'alertes)."""
    h = ah.AlertHistory(tmp_path)
    with open(tmp_path / ah.HISTORY_FILE, "w", encoding="utf-8") as f:
        f.write('null\n123\n{"METRIC": "cut", "closed_at": ')
    h.append({"METRIC": "loss", "closed_at": T0}, now=T0)
    assert [a["METRIC"] for a in h.query()] == ["loss"]
    h._purge(T0 + 1)
    assert [a["METRIC"] for a in h.query()] == ["loss"]


def test_the_history_filters_external_target_alerts(tmp_path):
    """Alertes des cibles externes (KIND target, lib/st_targets_server.py) : filtre à part, hors des flux."""
    h = ah.AlertHistory(tmp_path)
    for i, kind in enumerate(["", "health", "target"]):
        h.append({"CLIENT": f"C{i}", "METRIC": "loss", "KIND": kind, "opened_at": i * 1000,
                  "closed_at": i * 1000 + 500, "explanation": "x"}, now=0)
    assert [a["CLIENT"] for a in h.query(kind="target")] == ["C2"]
    assert [a["CLIENT"] for a in h.query(kind="flow")] == ["C0"]
    assert [a["CLIENT"] for a in h.query(kind="health")] == ["C1"]
