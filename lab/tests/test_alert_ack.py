"""Acquittement des alertes ouvertes (page Alertes) : « vue, je m'en occupe ».

Une alerte acquittée garde son cours (elle se referme toute seule comme les autres) ; on note qui l'a acquittée, quand,
et un commentaire. Le compteur du menu ne la compte plus. L'acquittement suit l'alerte dans l'historique ; une alerte
qui se rouvre plus tard est une nouvelle alerte, non acquittée."""
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_alert_history as ah  # noqa: E402
from lib import st_baseline as bl  # noqa: E402

BAD = bl.Verdict(True, 2.0, "out", None, None, None)
GOOD = bl.Verdict(False, 0.1, "ok", None, None, None)
KEY = ("G", "A", "B", "loss")
INFO = {"KIND": "flow", "MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B", "METRIC": "loss"}


def opened(book=None, key=KEY, t0=0.0):
    book = book or bl.AlertBook()
    for minute in range(book.open_after):
        book.update(key, BAD, t0 + minute * 60.0, INFO)
    return book


def only(book):
    (alert,) = book.open()
    return alert


def close(book, key=KEY, t0=1000.0):
    for minute in range(book.close_after):
        book.update(key, GOOD, t0 + minute * 60.0, INFO)


def test_an_open_alert_has_an_id():
    assert re.fullmatch(r"[0-9a-f]{16}", only(opened())["id"])


def test_two_alerts_have_different_ids():
    book = opened()
    opened(book, ("G", "A", "B", "jitter"))
    assert len({a["id"] for a in book.open()}) == 2


def test_acknowledging_notes_who_when_and_the_comment():
    book = opened()
    alert_id = only(book)["id"]
    got = book.acknowledge(alert_id, "alice", 500.0, "ticket 42")
    assert got["ack"] == {"by": "alice", "at": 500.0, "comment": "ticket 42"}
    assert only(book)["ack"] == {"by": "alice", "at": 500.0, "comment": "ticket 42"}


def test_an_unknown_id_is_not_acknowledged():
    book = opened()
    assert book.acknowledge("0123456789abcdef", "alice", 500.0) is None
    assert "ack" not in only(book)


def test_the_acknowledgement_stays_while_the_alert_is_judged():
    book = opened()
    book.acknowledge(only(book)["id"], "alice", 500.0)
    book.update(KEY, BAD, 600.0, INFO)
    book.update(KEY, GOOD, 660.0, INFO)
    assert only(book)["ack"]["by"] == "alice"


def test_an_acknowledged_alert_still_closes_on_its_own_and_keeps_the_ack_in_the_history():
    book = opened()
    book.acknowledge(only(book)["id"], "alice", 500.0, "vu")
    close(book)
    assert book.open() == []
    (closed,) = book.recent()
    assert closed["ack"] == {"by": "alice", "at": 500.0, "comment": "vu"}


def test_an_alert_that_opens_again_is_a_new_alert_not_acknowledged():
    book = opened()
    first = only(book)["id"]
    book.acknowledge(first, "alice", 500.0)
    close(book)
    opened(book, t0=5000.0)
    alert = only(book)
    assert "ack" not in alert and alert["id"] != first


def test_a_closed_alert_cannot_be_acknowledged():
    book = opened()
    alert_id = only(book)["id"]
    close(book)
    assert book.acknowledge(alert_id, "alice", 9000.0) is None
    assert "ack" not in book.recent()[0]


def test_withdrawing_the_acknowledgement():
    book = opened()
    alert_id = only(book)["id"]
    book.acknowledge(alert_id, "alice", 500.0)
    alert, had = book.unacknowledge(alert_id)
    assert had and "ack" not in alert
    assert "ack" not in only(book)
    assert book.unacknowledge("0123456789abcdef") == (None, False)


def test_the_same_person_can_change_the_comment():
    book = opened()
    alert_id = only(book)["id"]
    book.acknowledge(alert_id, "alice", 500.0, "a")
    book.acknowledge(alert_id, "alice", 600.0, "b")
    assert only(book)["ack"] == {"by": "alice", "at": 600.0, "comment": "b"}


def test_someone_else_does_not_erase_the_first_acknowledgement():
    """Deux personnes cliquent en même temps : la seconde apprend qui s'en occupe déjà, rien n'est effacé."""
    book = opened()
    alert_id = only(book)["id"]
    book.acknowledge(alert_id, "alice", 500.0, "a")
    got = book.acknowledge(alert_id, "bob", 600.0, "b")
    assert got["ack"] == {"by": "alice", "at": 500.0, "comment": "a"}
    assert only(book)["ack"] == {"by": "alice", "at": 500.0, "comment": "a"}


def test_withdrawing_says_whether_there_was_an_acknowledgement():
    book = opened()
    alert_id = only(book)["id"]
    assert book.unacknowledge(alert_id)[1] is False
    book.acknowledge(alert_id, "alice", 500.0)
    assert book.unacknowledge(alert_id)[1] is True


def test_the_acknowledgement_survives_a_server_restart(tmp_path):
    h = ah.AlertHistory(tmp_path)
    book = bl.AlertBook()
    book.persist(h, "flow")
    opened(book)
    alert_id = only(book)["id"]
    book.acknowledge(alert_id, "alice", 500.0, "vu")
    again = bl.AlertBook()
    again.persist(ah.AlertHistory(tmp_path), "flow")
    alert = only(again)
    assert alert["id"] == alert_id and alert["ack"] == {"by": "alice", "at": 500.0, "comment": "vu"}


def test_an_alert_restored_from_an_older_release_gets_an_id(tmp_path):
    h = ah.AlertHistory(tmp_path)
    h.save_open("flow", [dict(INFO, key=list(KEY), opened_at=0.0, last_at=0.0, closed_at=None, explanation="x",
                              score=2.0)])
    book = bl.AlertBook()
    book.persist(h, "flow")
    alert_id = only(book)["id"]
    assert re.fullmatch(r"[0-9a-f]{16}", alert_id)
    assert book.acknowledge(alert_id, "alice", 1.0) is not None
    # gardé tel quel au prochain démarrage
    again = bl.AlertBook()
    again.persist(ah.AlertHistory(tmp_path), "flow")
    assert only(again)["id"] == alert_id


@pytest.mark.parametrize("bad", ["vu", True, {"at": 1}, {"by": None}, {"by": ""}, ["alice"]])
def test_a_malformed_acknowledgement_counts_as_none(tmp_path, bad):
    """Fichier des alertes ouvertes abîmé ou édité à la main : l'acquittement repris n'est pas compris, il est
    ignoré (l'alerte est non acquittée) au lieu de bloquer tout acquittement suivant."""
    h = ah.AlertHistory(tmp_path)
    h.save_open("flow", [dict(INFO, key=list(KEY), id="0123456789abcdef", opened_at=0.0, last_at=0.0, closed_at=None,
                              explanation="x", score=2.0, ack=bad)])
    book = bl.AlertBook()
    book.persist(h, "flow")
    assert "ack" not in only(book)
    assert book.acknowledge("0123456789abcdef", "bob", 5.0, "x")["ack"]["by"] == "bob"


def test_an_acknowledgement_restored_from_an_edited_file_is_normalized(tmp_path):
    """Champs illisibles (date en texte, commentaire avec un substitut isolé) : l'acquittement est gardé, nettoyé, et
    les alertes ouvertes s'enregistrent de nouveau (un substitut isolé faisait échouer chaque écriture)."""
    h = ah.AlertHistory(tmp_path)
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [dict(INFO, key=list(KEY), id="0123456789abcdef",
        opened_at=0.0, last_at=0.0, closed_at=None, explanation="x", score=2.0,
        ack={"by": "alice", "at": "hier", "comment": "vu\ud800", "extra": 1})]}))
    book = bl.AlertBook()
    book.persist(h, "flow")
    assert only(book)["ack"] == {"by": "alice", "at": None, "comment": "vu"}
    again = bl.AlertBook()
    again.persist(ah.AlertHistory(tmp_path), "flow")
    assert only(again)["ack"] == {"by": "alice", "at": None, "comment": "vu"}


@pytest.mark.parametrize("by", ["al\ud800ice", "x" * 1000, "a\u202eevil", "a\x1b[31m", "   ", "\u200b", "a\nb",
                                "admin ", "\x1c", "\U000e0041"])
def test_an_unreadable_author_drops_the_acknowledgement(tmp_path, by):
    h = ah.AlertHistory(tmp_path)
    import json as _json
    (tmp_path / ah.OPEN_FILE).write_text(_json.dumps({"flow": [dict(INFO, key=list(KEY), id="0123456789abcdef",
        opened_at=0.0, last_at=0.0, closed_at=None, explanation="x", score=2.0, ack={"by": by, "at": 1.0})]}))
    book = bl.AlertBook()
    book.persist(h, "flow")
    assert "ack" not in only(book)


class _SpyHistory:
    """Historique qui note si le carnet tenait son verrou pendant l'écriture (disque, purge quotidienne)."""
    def __init__(self, book):
        self.book, self.held = book, []
    def load_open(self, name):
        return []
    def query(self, **kw):
        return []
    def save_open(self, name, alerts):
        self.held.append(("save_open", self.book.lock.locked()))
    def append(self, alert):
        self.held.append(("append", self.book.lock.locked()))


@pytest.mark.parametrize("at", [float("nan"), float("inf"), -1.0, True, "hier", 10 ** 400, -10 ** 400])
def test_a_restored_acknowledgement_time_that_is_not_a_time_is_dropped(tmp_path, at):
    """NaN rendrait la réponse de GET /api/v1/alerts illisible pour le navigateur (JSON invalide)."""
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [dict(INFO, key=list(KEY), id="0123456789abcdef",
        opened_at=0.0, last_at=0.0, closed_at=None, explanation="x", score=2.0, ack={"by": "alice", "at": at})]}))
    book = bl.AlertBook()
    book.persist(ah.AlertHistory(tmp_path), "flow")
    assert only(book)["ack"] == {"by": "alice", "at": None, "comment": ""}


@pytest.mark.parametrize("by", ["admin", "token:noc-1", "Équipe réseau"])
def test_a_readable_author_is_kept(tmp_path, by):
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [dict(INFO, key=list(KEY), id="0123456789abcdef",
        opened_at=0.0, last_at=0.0, closed_at=None, explanation="x", score=2.0, ack={"by": by, "at": 1.0})]}))
    book = bl.AlertBook()
    book.persist(ah.AlertHistory(tmp_path), "flow")
    assert only(book)["ack"]["by"] == by


@pytest.mark.parametrize("field, value", [("score", "x"), ("score", float("nan")), ("opened_at", None),
                                          ("last_at", None), ("opened_at", "hier"), ("explanation", 3),
                                          ("opened_at", -5.0), ("score", True)])
def test_an_open_alert_with_an_unreadable_field_is_not_restored(tmp_path, field, value, caplog):
    """Fichier édité : une alerte dont un champ ferait lever plus tard (évaluation à chaque minute, page Alertes,
    /metrics) n'est pas reprise ; le journal dit laquelle. Les autres le sont."""
    bad = dict(INFO, key=["G", "A", "B", "loss"], id="00000000000000aa", opened_at=0.0, last_at=0.0, closed_at=None,
               explanation="x", score=2.0)
    if value is None:
        del bad[field]
    else:
        bad[field] = value
    good = dict(bad, key=["G", "A", "B", "rtt"], id="00000000000000bb", opened_at=0.0, last_at=0.0, explanation="x",
                score=2.0)
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [bad, good]}))
    book = bl.AlertBook()
    book.persist(ah.AlertHistory(tmp_path), "flow")
    assert [a["key"][-1] for a in book.open()] == ["rtt"]
    assert "00000000000000aa" in caplog.text
    book.update(("G", "A", "B", "rtt"), BAD, 60.0, INFO)
    bl.summary(book=book, health_book=bl.AlertBook(), target_book=bl.AlertBook())


def test_an_unreadable_book_does_not_stop_the_other_books(tmp_path, monkeypatch):
    """{"flow": null} : le carnet des flux reprend vide, ceux de la santé et des cibles sont repris quand même."""
    health = dict(INFO, key=["SYNTRAF", "probe_disconnected", "C5"], id="00000000000000cc", opened_at=0.0,
                  last_at=0.0, closed_at=None, explanation="x", score=2.0)
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": None, "health": [health], "targets": 7}))
    for name in ("BOOK", "HEALTH_BOOK", "TARGET_BOOK"):
        monkeypatch.setattr(bl, name, bl.AlertBook())
    monkeypatch.setattr(bl, "_PERSIST_TRIED", False)
    bl.persist_alerts(ah.AlertHistory(tmp_path))
    assert [a["id"] for a in bl.HEALTH_BOOK.open()] == ["00000000000000cc"]
    assert bl.BOOK._history is not None and bl.TARGET_BOOK._history is not None


def test_an_unreadable_key_is_logged_short(tmp_path, caplog):
    bad = dict(INFO, key=[{"x": "y" * 100000}], opened_at=0.0, last_at=0.0, closed_at=None, explanation="x",
               score=2.0)
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": [bad]}))
    bl.AlertBook().persist(ah.AlertHistory(tmp_path), "flow")
    assert caplog.text and max(len(line) for line in caplog.text.splitlines()) < 500


def test_one_unreadable_alert_does_not_stop_the_others_from_being_restored(tmp_path, monkeypatch):
    """Une alerte reprise qui fait lever quoi que ce soit est ignorée seule : les autres reprennent, et les autres
    carnets aussi (persist_alerts s'arrêtait au premier carnet en échec)."""
    alerts = [dict(INFO, key=["G", "A", "B", m], id=f"{i:016x}", opened_at=0.0, last_at=0.0, closed_at=None,
                   explanation="x", score=2.0, ack={"by": "alice", "at": 1.0}) for i, m in enumerate(("loss", "rtt"))]
    (tmp_path / ah.OPEN_FILE).write_text(json.dumps({"flow": alerts}))
    real = bl._restored_ack
    calls = []
    def flaky(ack):
        calls.append(1)
        if len(calls) == 1:
            raise OverflowError("trop grand")
        return real(ack)
    monkeypatch.setattr(bl, "_restored_ack", flaky)
    book = bl.AlertBook()
    book.persist(ah.AlertHistory(tmp_path), "flow")
    assert [a["key"][-1] for a in book.open()] == ["rtt"]


def test_the_book_never_writes_to_disk_while_holding_its_lock():
    """GET /api/v1/alerts et /metrics lisent les carnets dans la boucle du serveur web : un carnet tenu pendant une
    écriture (purge quotidienne de l'historique) figerait toute l'interface."""
    book = bl.AlertBook()
    spy = _SpyHistory(book)
    book.persist(spy, "flow")
    opened(book)
    alert_id = only(book)["id"]
    book.acknowledge(alert_id, "alice", 1.0)
    book.unacknowledge(alert_id)
    close(book)
    opened(book, ("G", "A", "B", "jitter"), t0=9000.0)
    book.forget(set())
    assert {kind for kind, _ in spy.held} == {"save_open", "append"}
    assert [h for h in spy.held if h[1]] == []


class _OrderHistory(_SpyHistory):
    """Note l'ordre des écritures : refermées (append) et contenu du fichier des ouvertes (save_open)."""
    def __init__(self, book):
        super().__init__(book)
        self.ops = []
    def save_open(self, name, alerts):
        self.ops.append(("open", sorted(a["key"][-1] for a in alerts)))
    def append(self, alert):
        self.ops.append(("history", alert["key"][-1]))


def test_a_closed_alert_reaches_the_history_before_the_open_file_forgets_it(monkeypatch):
    """L'évaluateur referme X et rend le verrou ; avant qu'il écrive, une requête (acquittement de Y) écrit le fichier
    des ouvertes. X doit déjà être dans l'historique : sinon un arrêt du serveur à cet instant la perdrait."""
    book = bl.AlertBook()
    spy = _OrderHistory(book)
    book.persist(spy, "flow")
    opened(book)                                             # X = loss
    opened(book, ("G", "A", "B", "jitter"), t0=100.0)        # Y = jitter
    y = [a["id"] for a in book.open() if a["key"][-1] == "jitter"][0]
    monkeypatch.setattr(book, "_flush", lambda: None)        # l'évaluateur n'a pas encore écrit
    close(book)
    monkeypatch.undo()
    spy.ops.clear()
    book.acknowledge(y, "alice", 1.0)
    assert spy.ops == [("history", "loss"), ("open", ["jitter"])]
    spy.ops.clear()
    book._flush()                                            # l'évaluateur écrit enfin : rien en double
    assert spy.ops == [("open", ["jitter"])]


def test_any_lone_surrogate_never_blocks_the_alert_files(tmp_path):
    """Texte repris d'un fichier édité (explication, groupe...) : les fichiers sont écrits en JSON ASCII."""
    h = ah.AlertHistory(tmp_path)
    h.save_open("flow", [{"key": ["x"], "explanation": "bad \ud800"}])
    import time
    h.append({"MESH_GROUP": "G\ud800", "closed_at": time.time(), "opened_at": time.time() - 60})
    assert h.load_open("flow")[0]["explanation"] == "bad \ud800"
    assert h.query(limit=5)[0]["MESH_GROUP"] == "G\ud800"


def test_a_malformed_acknowledgement_in_memory_is_replaced():
    book = opened()
    alert_id = only(book)["id"]
    with book.lock:
        next(iter(book._open.values()))["ack"] = "vu"
    assert book.acknowledge(alert_id, "bob", 5.0)["ack"]["by"] == "bob"


def test_the_module_finds_the_alert_in_any_book(monkeypatch):
    monkeypatch.setattr(bl, "BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "HEALTH_BOOK", opened(bl.AlertBook()))
    monkeypatch.setattr(bl, "TARGET_BOOK", bl.AlertBook(per_result=True))
    alert_id = only(bl.HEALTH_BOOK)["id"]
    assert bl.acknowledge(alert_id, "alice", "ticket", now=500.0)["ack"]["by"] == "alice"
    assert bl.summary()["open"][0]["ack"]["comment"] == "ticket"
    assert bl.summary()["acknowledged"] == 1
    alert, had = bl.unacknowledge(alert_id)
    assert had and "ack" not in alert
    assert bl.summary()["acknowledged"] == 0
    assert bl.acknowledge("0123456789abcdef", "alice", "", now=500.0) is None


@pytest.mark.parametrize("comment, expected", [
    ("", ""), ("  vu  ", "vu"), (None, ""), ("ligne 1\nligne 2\r\n\tfin", "ligne 1 ligne 2 fin"),
    ("x" * bl.ACK_COMMENT_MAX, "x" * bl.ACK_COMMENT_MAX),
    # retirés : contrôles (nul, échappements de terminal), substituts isolés, contrôles bidirectionnels (texte inversé)
    ("\x1b[31mrouge\x1b[0m", "[31mrouge[0m"), ("abc\u202edef", "abcdef"), ("a\x00b", "ab"), ("é à ç", "é à ç"),
    ("a\u2066b\u2069c\u200fd\u061ce", "abcde"), ("x\ud800y", "xy"),
    # tout le reste est gardé tel quel (le commentaire est échappé partout) : émojis, drapeaux, sélecteurs, persan,
    # mongolien, signe de nombre arabe, usage privé, caractère pas encore dans la table
    ("👨\u200d👩\u200d👧", "👨\u200d👩\u200d👧"), ("می\u200cخواهم", "می\u200cخواهم"),
    ("\U0001f3f4\U000e0067\U000e0062\U000e007f", "\U0001f3f4\U000e0067\U000e0062\U000e007f"),
    ("👍\ufe0f", "👍\ufe0f"), ("ᠮᠣᠩᠭᠣᠯ\u180b", "ᠮᠣᠩᠭᠣᠯ\u180b"), ("\u0600١٢", "\u0600١٢"),
    ("\ue000", "\ue000"), ("\U0001fbff", "\U0001fbff"),
])
def test_the_comment_is_one_trimmed_line(comment, expected):
    assert bl.ack_comment(comment) == expected


def test_cleaning_a_comment_twice_changes_nothing():
    import random
    rng = random.Random(7)
    pool = ["a", "é", " ", "\n", "\x00", "\x1b", "\u202e", "\u2066", "\u200b", "\u200d", "\ufe0f", "\U000e0100",
            "\U000e0067", "\U0001f3f4", "👍", "\ud800", "\u0600", "\t", "\u2028"]
    for _ in range(5000):
        once = bl.ack_comment("".join(rng.choice(pool) for _ in range(rng.randint(0, 30))))
        assert bl.ack_comment(once) == once


@pytest.mark.parametrize("comment", [42, ["a"], "x" * (bl.ACK_COMMENT_MAX + 1)])
def test_a_wrong_comment_is_refused(comment):
    with pytest.raises(ValueError):
        bl.ack_comment(comment)


# ------------------------------------------------------------------------------------------------------------ API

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


@pytest.fixture
def books(monkeypatch):
    monkeypatch.setattr(bl, "BOOK", opened(bl.AlertBook()))
    monkeypatch.setattr(bl, "HEALTH_BOOK", bl.AlertBook())
    monkeypatch.setattr(bl, "TARGET_BOOK", bl.AlertBook(per_result=True))
    return only(bl.BOOK)["id"]


def test_the_api_acknowledges_and_withdraws(api_env, books):
    c = api_env["client"]
    r = c.post(f"/api/v1/alerts/{books}/ack", json={"COMMENT": " ticket 42 "})
    assert r.status_code == 200, r.get_json()
    ack = r.get_json()["ack"]
    assert ack["by"] == "token:tests" and ack["comment"] == "ticket 42"
    assert c.get("/api/v1/alerts").get_json()["open"][0]["ack"]["by"] == "token:tests"
    r = c.delete(f"/api/v1/alerts/{books}/ack")
    assert r.status_code == 200 and "ack" not in r.get_json()
    assert "ack" not in c.get("/api/v1/alerts").get_json()["open"][0]
    actions = [e["action"] for e in json.loads("[" + ",".join(
        Path(str(api_env["path"]) + ".audit.jsonl").read_text().splitlines()) + "]")]
    assert actions[-2:] == ["ALERT_ACK", "ALERT_UNACK"]


def test_the_api_without_a_body_acknowledges_without_comment(api_env, books):
    r = api_env["client"].post(f"/api/v1/alerts/{books}/ack")
    assert r.status_code == 200 and r.get_json()["ack"]["comment"] == ""


def audit_actions(api_env):
    path = Path(str(api_env["path"]) + ".audit.jsonl")
    return [json.loads(line)["action"] for line in path.read_text().splitlines()] if path.exists() else []


def test_withdrawing_nothing_leaves_no_audit_entry(api_env, books):
    r = api_env["client"].delete(f"/api/v1/alerts/{books}/ack")
    assert r.status_code == 200 and "ack" not in r.get_json()
    assert "ALERT_UNACK" not in audit_actions(api_env)


def test_the_api_refuses_to_replace_someone_elses_acknowledgement(api_env, books):
    bl.BOOK.acknowledge(books, "alice", 500.0, "ticket 7")
    r = api_env["client"].post(f"/api/v1/alerts/{books}/ack", json={"COMMENT": "moi"})
    assert r.status_code == 409 and "alice" in r.get_json()["error"]["message"]
    assert only(bl.BOOK)["ack"]["by"] == "alice"


def test_an_acknowledgement_is_not_a_configuration_change_in_the_databases(monkeypatch):
    """Le journal d'audit prévient les bases (repère « changement de configuration » sur les tableaux de bord) :
    pas pour un acquittement."""
    from lib import st_flow_catalog as fc
    sent = []
    monkeypatch.setattr(fc.EVENTS, "submit", lambda entry, conn_db: sent.append(entry["action"]))
    listener = fc.audit_listener([])
    for action in ("ALERT_ACK", "ALERT_UNACK", "UPDATE_GROUP"):
        listener({"action": action, "summary": "x", "actor": "a", "time": "2026-12-15T10:00:00+00:00"})
    assert sent == ["UPDATE_GROUP"]


def test_the_api_answers_404_for_an_alert_no_longer_open(api_env, books):
    c = api_env["client"]
    for alert_id in ("0123456789abcdef", "not-an-id", "x" * 300):
        assert c.post(f"/api/v1/alerts/{alert_id}/ack", json={}).status_code == 404
        assert c.delete(f"/api/v1/alerts/{alert_id}/ack").status_code == 404


def test_the_api_refuses_a_wrong_comment(api_env, books):
    c = api_env["client"]
    assert c.post(f"/api/v1/alerts/{books}/ack", json={"COMMENT": 42}).status_code == 400
    assert c.post(f"/api/v1/alerts/{books}/ack", json={"COMMENT": "x" * 1000}).status_code == 400
    assert "ack" not in c.get("/api/v1/alerts").get_json()["open"][0]


def test_a_read_only_token_cannot_acknowledge(api_env, books):
    from lib.webui import st_auth
    c = api_env["app"].test_client()
    c.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + st_auth.store_of(api_env["app"]).create_token("ro", "read")
    assert c.post(f"/api/v1/alerts/{books}/ack", json={}).status_code == 403
    assert "ack" not in only(bl.BOOK)


def test_prometheus_never_counts_more_unacknowledged_alerts_than_open_ones(api_env, books):
    """Mêmes carnets que syntraf_alerts_open (flux et santé ; les cibles externes n'y sont pas)."""
    opened(bl.TARGET_BOOK, ("T", "S", "RTT_MS"))
    text = api_env["client"].get("/metrics").get_data(as_text=True)
    value = lambda name: float([x for x in text.splitlines() if x.startswith(name + " ")][0].split()[1])
    assert value("syntraf_alerts_unacknowledged") == value("syntraf_alerts_open") == 1


def test_off_loop_does_not_print_the_exception_of_the_pool(api_env, capfd):
    """Une exception dans le pool de fils de gevent remonte à l'appelant sans trace imprimée par le pool."""
    import gevent
    from lib.webui.st_api_v1 import off_loop
    def boom():
        raise ValueError("refus")
    def run():
        with pytest.raises(ValueError, match="refus"):
            off_loop(boom)
        return off_loop(lambda: 42)
    assert gevent.spawn(run).get(timeout=10) == 42
    assert "Traceback" not in capfd.readouterr().err


def test_prometheus_counts_the_unacknowledged_alerts(api_env, books):
    c = api_env["client"]
    def unacked():
        text = c.get("/metrics").get_data(as_text=True)
        (line,) = [x for x in text.splitlines() if x.startswith("syntraf_alerts_unacknowledged ")]
        return float(line.split()[1])
    assert unacked() == 1
    c.post(f"/api/v1/alerts/{books}/ack", json={})
    assert unacked() == 0
