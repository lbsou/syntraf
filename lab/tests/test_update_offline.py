"""B223 : mise à jour demandée pendant qu'une sonde redémarre.

Production, 2026-12-06 : le serveur passe en 0.45.187 et livre iperf3v ; chaque sonde l'installe et redémarre. La demande
« tout mettre à jour », faite 45 s après, ignorait V0930-TELECOM, hors ligne pendant les 17 s de son redémarrage
(« Skipped: offline ») ; revenue 3 s plus tard, elle est restée sur l'ancienne release sans que rien ne la relance.

Une sonde hors ligne dont on connaît la release (elle s'est déjà authentifiée depuis le démarrage du serveur, donc sait se
mettre à jour à distance) reçoit maintenant la demande en file : elle lui est remise à sa reconnexion.
"""
from test_regressions_lot14 import ops_with, stages


def offline(**kw):
    return dict(update_status=None, **kw)


def probes_with(monkeypatch, probes, gone=()):
    """ops_with, puis les sondes de gone passées hors ligne (l'objet reste connu du serveur)."""
    ops, state = ops_with(monkeypatch, probes)
    for uid in gone:
        state["dict_of_clients"][uid].status = "DISCONNECTED"
    return ops, state


def test_an_offline_probe_with_a_known_release_gets_the_update_at_reconnection(monkeypatch):
    ops, state = probes_with(monkeypatch, {"BACK_SOON": offline(release_id="Q"), "UP": offline(release_id="Q")},
                             gone=["BACK_SOON"])
    result = ops.request_updates(state, ["BACK_SOON", "UP"], "admin")
    assert result["queued"] == ["UP"] and result["deferred"] == ["BACK_SOON"], result
    assert result["skipped"] == {}
    queue = state["dict_of_commands_for_network_clients"]["BACK_SOON"]
    assert [(a["ACTION"], a["RELEASE"]) for a in queue] == [("UPDATE", "R")]
    row = {r["uid"]: r for r in ops.updates_overview(state)["clients"]}["BACK_SOON"]
    assert row["stage"] == "QUEUED" and "reconnect" in row["detail"], row


def test_a_probe_never_seen_or_without_remote_update_stays_skipped(monkeypatch):
    ops, state = probes_with(monkeypatch, {"OLD": offline(release_id=None)})
    state["dict_of_clients"].pop("OLD")  # jamais connectée depuis le démarrage du serveur
    monkeypatch.setattr(ops, "read_disk", lambda s: {"SERVER_CLIENT": [{"UID": "OLD"}, {"UID": "ANCIENT"}]})
    state["dict_of_clients"]["ANCIENT"] = type("C", (), offline(release_id=None, update_failed=None,
                                                                status="DISCONNECTED"))()
    result = ops.request_updates(state, ["OLD", "ANCIENT"], "admin")
    assert result["queued"] == [] and result["deferred"] == []
    assert result["skipped"] == {"OLD": "offline", "ANCIENT": "offline"}
    assert state["dict_of_commands_for_network_clients"] == {}


def test_asking_twice_while_it_is_offline_queues_a_single_update(monkeypatch):
    ops, state = probes_with(monkeypatch, {"BACK_SOON": offline(release_id="Q")}, gone=["BACK_SOON"])
    ops.request_updates(state, ["BACK_SOON"], "admin")
    again = ops.request_updates(state, ["BACK_SOON"], "admin", force=True)
    assert again["deferred"] == ["BACK_SOON"]
    queue = state["dict_of_commands_for_network_clients"]["BACK_SOON"]
    assert [(a["ACTION"], a["FORCE"]) for a in queue] == [("UPDATE", True)]


def test_the_queued_stage_is_kept_until_the_probe_reports(monkeypatch):
    """Revenue, la sonde dépile la demande puis rend compte (STAGED, FAILED…) : ce compte rendu remplace « en file »."""
    ops, state = probes_with(monkeypatch, {"BACK_SOON": offline(release_id="Q")}, gone=["BACK_SOON"])
    ops.request_updates(state, ["BACK_SOON"], "admin")
    probe = state["dict_of_clients"]["BACK_SOON"]
    probe.status = "CONNECTED"
    assert stages(ops, state) == {"BACK_SOON": "QUEUED"}
    probe.update_status = {"RELEASE": "R", "STATE": "STAGED", "AT": "t"}
    assert stages(ops, state) == {"BACK_SOON": "SWITCHING"}


def test_the_update_page_offers_offline_probes_with_a_known_release():
    from pathlib import Path
    page = (Path(__file__).resolve().parents[2] / "lib" / "webui" / "templates" / "updates.html").read_text("utf-8")
    assert "QUEUED" in page and "deferred" in page
