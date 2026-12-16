"""Tableaux de bord Grafana générés (lab/grafana/build_dashboards.py) : couleurs des panneaux."""
import importlib.util
from pathlib import Path

GRAFANA = Path(__file__).resolve().parents[1] / "grafana"
spec = importlib.util.spec_from_file_location("build_dashboards", GRAFANA / "build_dashboards.py")
bd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bd)

RED = {"mode": "shades", "fixedColor": "red"}


def panels():
    for dash in (bd.series_dashboard(), bd.matrix_dashboard(), bd.hubs_dashboard()):
        yield from (p for p in dash["panels"] if p["type"] == "timeseries")


def is_loss(panel):
    return any("LOSS" in t["expr"] for t in panel["targets"])


def test_loss_curves_are_red():
    loss = [p for p in panels() if is_loss(p)]
    assert len(loss) >= 3
    for p in loss:
        assert p["fieldConfig"]["defaults"].get("color") == RED, p["title"]


def test_loss_curves_scale_to_the_losses_so_small_ones_show():
    # une échelle linéaire figée à 100 % écrase une perte de 2 % sur la ligne zéro, et une échelle automatique aussi dès
    # qu'un seul pic à 100 % (coupure, redémarrage) passe dans la période : échelle symlog, linéaire de 0 à 1 % puis
    # logarithmique jusqu'à 100 %
    loss = [p for _, dash in bd.all_dashboards() for p in dash["panels"]
            if p["type"] == "timeseries" and p["fieldConfig"]["defaults"]["unit"] == "percent" and is_loss(p)]
    assert len(loss) >= 3
    for p in loss:
        defaults = p["fieldConfig"]["defaults"]
        assert "max" not in defaults and defaults.get("min") == 0, p["title"]
        assert defaults["custom"].get("axisSoftMax") == 1, p["title"]
        assert defaults["custom"].get("scaleDistribution") == {"type": "symlog", "log": 10, "linearThreshold": 1}, p["title"]


def test_other_curves_keep_their_colors():
    for p in panels():
        if not is_loss(p):
            assert p["fieldConfig"]["defaults"].get("color") != RED, p["title"]


def test_the_provisioned_dashboards_are_up_to_date():
    for name, dash in (("syntraf.json", bd.series_dashboard()), ("syntraf-matrix.json", bd.matrix_dashboard()),
                       ("syntraf-hubs.json", bd.hubs_dashboard()),
                       ("syntraf-correlation.json", bd.correlation_dashboard()),
                       ("syntraf-quality.json", bd.quality_dashboard()),
                       ("syntraf-tcp.json", bd.tcp_dashboard()), ("syntraf-health.json", bd.health_dashboard()),
                       ("syntraf-targets.json", bd.targets_dashboard())):
        import json
        assert json.loads((GRAFANA / "dashboards" / name).read_text(encoding="utf-8")) == dash, name


def test_the_correlation_dashboard_shows_loss_and_jitter_matrices():
    tables = [p for p in bd.correlation_dashboard()["panels"] if p["type"] == "table"]
    assert [("LOSS" in t["targets"][0]["expr"], "JITTER" in t["targets"][0]["expr"]) for t in tables] == [(True, False), (False, True)]
    for t in tables:
        grouping = [x for x in t["transformations"] if x["id"] == "groupingToMatrix"][0]["options"]
        assert (grouping["rowField"], grouping["columnField"]) == ("FLOW_A", "FLOW_B")


def test_the_quality_dashboard_shows_mos_and_bursts():
    exprs = [t["expr"] for p in bd.quality_dashboard()["panels"] for t in p.get("targets", [])]
    assert any("SYNTRAF_RX_MOS" in e for e in exprs)
    assert {m for m in ("BURST_RATIO", "LONGEST_S", "HEAVY_SHARE") if any(m in e for e in exprs)} == {
        "BURST_RATIO", "LONGEST_S", "HEAVY_SHARE"}


def test_the_tcp_dashboard_shows_throughput_retransmits_and_failures():
    d = bd.tcp_dashboard()
    exprs = [t["expr"] for p in d["panels"] for t in p.get("targets", [])]
    for m in ("SYNTRAF_TCP_BITRATE_MBPS", "SYNTRAF_TCP_RETRANSMITS", "SYNTRAF_TCP_RTT_MS", "SYNTRAF_TCP_FAILED"):
        assert any(m in e for e in exprs), m
    assert {v["name"] for v in d["templating"]["list"]} >= {"test", "direction"}
    series = [p for p in d["panels"] if p["type"] == "timeseries"]
    assert all(p["fieldConfig"]["defaults"]["custom"]["showPoints"] == "always" for p in series)  # un point par test


# ------------------------------------------------------------------------------------------- lisibilité

def all_dashboards():
    return [bd.series_dashboard(), bd.matrix_dashboard(), bd.quality_dashboard(), bd.tcp_dashboard(),
            bd.targets_dashboard(), bd.hubs_dashboard(), bd.correlation_dashboard(), bd.health_dashboard()]


def test_dashboards_are_numbered_and_linked_in_reading_order_including_tcp_tests():
    dashes = all_dashboards()
    assert [d["title"].split(" · ")[0] for d in dashes] == ["1", "2", "3", "4", "5", "6", "7", "8"]
    for d in dashes:
        links = d["links"]
        assert [l["url"] for l in links] == [f"/d/{x['uid']}" for x in dashes]
        assert all(l["keepTime"] and l["includeVars"] for l in links)
        assert any("TCP" in l["title"] for l in links)


def test_panel_titles_are_short():
    for d in all_dashboards():
        for p in d["panels"]:
            assert len(p.get("title", "")) <= 40, (d["title"], p["title"])


def test_filters_say_source_and_destination_not_client_and_server():
    for d in [bd.series_dashboard(), bd.matrix_dashboard(), bd.quality_dashboard()]:
        labels = {v["name"]: v["label"] for v in d["templating"]["list"]}
        assert labels == {"mesh_group": "Groupe", "client": "Source", "server": "Destination"}
    tcp = {v["name"]: v["label"] for v in bd.tcp_dashboard()["templating"]["list"]}
    assert tcp["server"] == "Initiateur" and tcp["client"] == "Pair" and tcp["direction"] == "Sens"


def test_dashboards_are_split_into_titled_sections():
    for d in all_dashboards()[:4]:
        rows = [p for p in d["panels"] if p["type"] == "row"]
        assert len(rows) >= 2 and all(r["title"] for r in rows), d["title"]


def test_panels_never_overlap():
    for d in all_dashboards():
        boxes = [(p["gridPos"], p.get("title")) for p in d["panels"]]
        for i, (a, ta) in enumerate(boxes):
            assert a["x"] + a["w"] <= 24
            for b, tb in boxes[i + 1:]:
                overlap = a["x"] < b["x"] + b["w"] and b["x"] < a["x"] + a["w"] and \
                    a["y"] < b["y"] + b["h"] and b["y"] < a["y"] + a["h"]
                assert not overlap, (d["title"], ta, tb)


def test_matrices_fit_six_probes_and_empty_cells_stay_neutral():
    for d in all_dashboards():
        for p in d["panels"]:
            if any(t["id"] == "groupingToMatrix" for t in p.get("transformations", [])):
                assert p["gridPos"]["h"] >= 10, p["title"]
                maps = p["fieldConfig"]["defaults"]["mappings"]
                assert any(m["type"] == "special" and m["options"]["match"] == "null" and
                           m["options"]["result"]["color"] == "transparent" for m in maps), p["title"]


def test_the_round_trip_matrix_is_symmetric():
    rtt = next(p for p in bd.quality_dashboard()["panels"] if p["title"].startswith("RTT"))
    assert "label_replace" in rtt["targets"][0]["expr"]  # le sens non mesuré reprend la valeur de la paire


def test_tcp_results_read_in_the_direction_of_the_data():
    tcp = bd.tcp_dashboard()
    rate = next(p for p in tcp["panels"] if p["type"] == "timeseries" and "BITRATE" in p["targets"][0]["expr"])
    assert rate["targets"][0]["legendFormat"].startswith("{{SRC}} → {{DST}}")
    assert rate["fieldConfig"]["defaults"]["custom"]["scaleDistribution"]["type"] == "log"
    latest = [p for p in tcp["panels"] if any(t["id"] == "groupingToMatrix" for t in p.get("transformations", []))]
    assert latest and all(m["transformations"][-1]["options"]["rowField"] == "SRC" for m in latest)
    assert tcp["annotations"]["list"][0]["enable"] is False  # 24 h de changements masquaient les points


def test_the_overview_shows_the_latest_tcp_tests_and_no_wall_of_tiny_tiles():
    overview = bd.series_dashboard()
    assert any("SYNTRAF_TCP_BITRATE_MBPS" in t["expr"] for p in overview["panels"] for t in p.get("targets", []))
    assert not any(p["type"] == "stat" for p in overview["panels"])


def test_matrices_are_sorted_and_narrow_enough_for_six_columns():
    for d in all_dashboards():
        for p in d["panels"]:
            g = next((t for t in p.get("transformations", []) if t["id"] == "groupingToMatrix"), None)
            if g is None:
                continue
            row, column = g["options"]["rowField"], g["options"]["columnField"]
            # colonnes dans l'ordre alphabétique (ordre des séries), lignes triées par la table
            assert p["targets"][0]["expr"].startswith(f'sort_by_label(') and f'"{column}", "{row}")' in p["targets"][0]["expr"]
            assert p["options"]["sortBy"][0]["desc"] is False
            assert p["fieldConfig"]["defaults"]["custom"]["minWidth"] <= 80, p["title"]


def test_a_pair_of_probes_both_behind_a_nat_says_why_it_has_no_value():
    """Deux sondes derrière un NAT ne se joignent pas : leur case dit « NAT ↔ NAT » au lieu de rester vide."""
    count = 0
    for d in all_dashboards()[:4]:
        for p in d["panels"]:
            g = next((t for t in p.get("transformations", []) if t["id"] == "groupingToMatrix"), None)
            if g is None:
                continue
            count += 1
            assert "SYNTRAF_FLOW_NAT_PAIR" in p["targets"][0]["expr"], (d["title"], p["title"])
            maps = p["fieldConfig"]["defaults"]["mappings"]
            note = [m for m in maps if m["type"] == "value" and str(bd.NAT_PAIR) in m["options"]]
            assert note and note[0]["options"][str(bd.NAT_PAIR)]["text"] == "NAT ↔ NAT"
            assert note[0]["options"][str(bd.NAT_PAIR)]["color"] == "transparent"
    assert count >= 15
    hubs = [p for p in bd.hubs_dashboard()["panels"] if p.get("transformations")]
    assert not any("SYNTRAF_FLOW_NAT_PAIR" in p["targets"][0]["expr"] for p in hubs)  # spokes × hubs seulement


def test_the_quality_dashboard_checks_the_dscp_of_each_direction():
    d = bd.quality_dashboard()
    rows = [p["title"] for p in d["panels"] if p["type"] == "row"]
    assert "Marquage DSCP" in rows
    exprs = " ".join(t["expr"] for p in d["panels"] for t in p.get("targets", []))
    for m in ("SYNTRAF_LATENCY_DSCP_OK_PCT_FWD", "SYNTRAF_LATENCY_DSCP_OK_PCT_REV",
              "SYNTRAF_LATENCY_DSCP_RECV_FWD", "SYNTRAF_LATENCY_DSCP_RECV_REV"):
        assert m in exprs, m


def test_a_rewritten_group_is_never_hidden_by_another_group_on_the_same_pair():
    """Deux groupes peuvent relier les mêmes sondes : la part conservée affichée est la plus mauvaise des deux."""
    ok = next(p for p in bd.quality_dashboard()["panels"] if p.get("title", "").startswith("DSCP conservé"))
    assert ok["targets"][0]["expr"].count("min by (CLIENT, SERVER)") >= 1


def test_the_dscp_matrix_only_shows_a_value_where_the_marking_was_rewritten():
    """« 34 reçu » à côté de « 100 % conservé » (paire reliée par deux groupes, DSCP 0 et 34) n'avait pas de sens :
    la matrice dit « intact », ou la valeur réécrite là où le marquage a changé."""
    d = bd.quality_dashboard()
    titles = [p.get("title") for p in d["panels"]]
    assert "DSCP reçu" not in titles
    m = next(p for p in d["panels"] if p.get("title") == "DSCP réécrit en")
    assert "< 100" in m["targets"][0]["expr"] and f"{bd.DSCP_INTACT}" in m["targets"][0]["expr"]
    note = [x for x in m["fieldConfig"]["defaults"]["mappings"]
            if x["type"] == "value" and str(bd.DSCP_INTACT) in x["options"]]
    assert note and note[0]["options"][str(bd.DSCP_INTACT)]["text"] == "intact"
    assert m["fieldConfig"]["defaults"]["thresholds"]["steps"][0]["color"] == "red"  # toute valeur affichée = réécrite


def test_alerts_are_visible_in_grafana():
    overview = bd.series_dashboard()
    rows = [p["title"] for p in overview["panels"] if p["type"] == "row"]
    assert rows[0] == "Alertes"  # en premier : ce qui demande une action
    exprs = " ".join(t["expr"] for p in overview["panels"] for t in p.get("targets", []))
    assert "SYNTRAF_BASELINE_ALERT" in exprs
    for d in all_dashboards():
        names = [a["name"] for a in d["annotations"]["list"]]
        assert "Alertes" in names, d["title"]
        alert = next(a for a in d["annotations"]["list"] if a["name"] == "Alertes")
        assert "SYNTRAF_ALERT_EVENT" in alert["expr"] and alert["enable"] is True


def test_the_health_of_syntraf_itself_has_its_own_dashboard():
    d = bd.health_dashboard()
    exprs = " ".join(t["expr"] for p in d["panels"] for t in p.get("targets", []))
    for m in ("syntraf_client_connected", "syntraf_client_buffered_points", "syntraf_database_up",
              "syntraf_database_backlog", "syntraf_thread_up", "syntraf_queue_length", 'up{job="syntraf"}'):
        assert m in exprs, m


def test_restarts_updates_and_rollbacks_are_annotations_on_every_dashboard():
    for d in all_dashboards():
        a = next((x for x in d["annotations"]["list"] if x["name"] == "Redémarrages et mises à jour"), None)
        assert a is not None and "SYNTRAF_LIFECYCLE_EVENT" in a["expr"] and a["enable"] is True, d["title"]


def test_maintenance_windows_show_as_regions_in_grafana():
    for d in all_dashboards():
        a = next((x for x in d["annotations"]["list"] if x["name"] == "Maintenance"), None)
        assert a is not None and "SYNTRAF_MAINTENANCE_ACTIVE" in a["expr"], d["title"]


def test_the_load_of_the_probe_hosts_is_charted_for_all_probes_and_for_the_chosen_pair():
    health = " ".join(t["expr"] for p in bd.health_dashboard()["panels"] for t in p.get("targets", []))
    for m in ("syntraf_client_cpu_percent", "syntraf_client_cpu_busiest_core_percent",
              "syntraf_client_memory_used_percent", "syntraf_client_nic_rx_bits_per_second",
              "syntraf_client_nic_tx_bits_per_second"):
        assert m in health, m
    overview = [t["expr"] for p in bd.series_dashboard()["panels"] for t in p.get("targets", [])
                if "syntraf_client_cpu_percent" in t["expr"]]
    assert overview == ['syntraf_client_cpu_percent{client=~"$client"} or syntraf_client_cpu_percent{client=~"$server"}']


def test_udp_views_ignore_echo_only_flows_and_the_rtt_view_ignores_pairs_without_echo():
    from lib import st_grafana_dashboards as gd
    assert 'UDP!="0"' in gd.expected() and 'ECHO!="0"' not in gd.expected()
    assert 'ECHO!="0"' in gd.expected(kind="echo") and 'UDP!="0"' not in gd.expected(kind="echo")
    assert 'UDP!="0"' in gd.current("x", "30s")


def test_the_rtt_matrix_expects_only_pairs_with_echo():
    from lib import st_grafana_dashboards as gd
    rtt = [p for p in gd.quality_dashboard()["panels"] if p.get("title") == "RTT · 1 min"]
    assert len(rtt) == 1 and all('ECHO!="0"' in t["expr"] for t in rtt[0]["targets"])
    loss = [p for p in gd.quality_dashboard()["panels"] if p.get("title") == "MOS · 1 min"]
    assert all('UDP!="0"' in t["expr"] for t in loss[0]["targets"])


def quality_panel(title):
    return next(p for p in bd.quality_dashboard()["panels"] if p.get("title") == title)


def test_the_order_row_has_the_udp_out_of_order_matrix():
    from lib import st_grafana_dashboards as g
    p = quality_panel("Hors d'ordre UDP · 1 min")
    expr = p["targets"][0]["expr"]
    assert "SYNTRAF_RX_PCT_OUT_OF_ORDER" in expr and "SYNTRAF_FLOW_EXPECTED" in expr
    # case vide (pas « no data » rouge) pour une sonde dont iperf3 ne donne pas la mesure
    assert f"* 0 + {g.NO_DATA}" not in expr
    assert p["fieldConfig"]["defaults"]["unit"] == "percent"
    assert p["fieldConfig"]["defaults"]["thresholds"] == g.REORDER_STEPS


def test_the_echo_reorder_matrix_says_it_comes_from_the_echo():
    assert "SYNTRAF_LATENCY_REORDER" in quality_panel("Réordonnés (écho) · 1 min")["targets"][0]["expr"]


def test_the_flow_dashboard_plots_out_of_order_packets():
    p = next(p for p in bd.series_dashboard()["panels"] if p.get("title") == "Paquets hors d'ordre par intervalle")
    assert "SYNTRAF_RX_PACKET_OUT_OF_ORDER" in p["targets"][0]["expr"]


def test_the_order_help_tells_where_the_out_of_order_count_comes_from():
    help_ = quality_panel("Hors d'ordre UDP · 1 min")["description"]
    assert "iperf3v" in help_ and "3.22.1-v4" in help_ and "vide" in help_.lower()
    assert "ne publie ni l'un ni l'autre" not in quality_panel("Réordonnés (écho) · 1 min")["description"]


def test_the_udp_out_of_order_matrix_keeps_one_value_per_cell_across_groups():
    # B177 : une paire présente dans deux mesh groups (filtre « All ») donnait deux séries pour la même case ; la
    # matrice n'en affichait qu'une, un 2 % pouvait disparaître derrière un 0 %
    expr = quality_panel("Hors d'ordre UDP · 1 min")["targets"][0]["expr"]
    assert "max by (CLIENT, SERVER) (((avg_over_time(SYNTRAF_RX_PCT_OUT_OF_ORDER" in expr


def test_the_out_of_order_help_says_duplicates_count_too():
    # B179 : iperf3 compte un paquet dupliqué comme hors d'ordre (numéro déjà reçu) ; l'écho, lui, les sépare
    help_ = quality_panel("Hors d'ordre UDP · 1 min")["description"]
    assert "dupliqu" in help_.lower() and "mesure la même chose" not in help_


PMTU_TITLE = "MTU du chemin · dernière valeur (6 h)"


def test_the_quality_dashboard_dates_the_last_path_mtu_value():
    p = quality_panel("MTU du chemin · âge de la mesure")
    expr = p["targets"][0]["expr"]
    assert "time() - tlast_over_time(SYNTRAF_PMTU_BYTES" in expr and "max by (SRC, DST)" in expr and "[6h]" in expr
    assert p["fieldConfig"]["defaults"]["unit"] == "s"
    steps_ = {s["color"]: s["value"] for s in p["fieldConfig"]["defaults"]["thresholds"]["steps"]}
    assert steps_["orange"] == 900 and steps_["red"] == 3600  # 10 min de sondage + 5 min de marge
    assert "peu fiable" in p["description"] and "âge de la mesure" in quality_panel(PMTU_TITLE)["description"]


def test_the_quality_dashboard_has_the_path_mtu_matrix_by_direction():
    p = quality_panel(PMTU_TITLE)
    expr = p["targets"][0]["expr"]
    # fenêtre longue (6 h) : un balayage peu fiable garde la dernière valeur, que la matrice voisine date
    assert "SYNTRAF_PMTU_BYTES" in expr and "min by (SRC, DST)" in expr and "[6h]" in expr
    grouping = [x for x in p["transformations"] if x["id"] == "groupingToMatrix"][0]["options"]
    assert (grouping["rowField"], grouping["columnField"]) == ("SRC", "DST")
    # la pire MTU des mesh groups de la paire ; Grafana ne lit pas le champ CAPPED : l'aide ne promet pas « ≥ »
    assert "fragment" in p["description"].lower() and "pire" in p["description"].lower() and "borne basse" in p["description"]
    assert "valeur « ≥ »" not in p["description"] and "CAPPED" not in expr


def test_the_path_mtu_panels_show_the_worst_mesh_group_not_the_best():
    for title in (PMTU_TITLE, "MTU du chemin par sens"):
        expr = quality_panel(title)["targets"][0]["expr"]
        assert "min by (SRC, DST) (" in expr and "max by (SRC, DST) (last_over_time(SYNTRAF_PMTU" not in expr, title
        assert "max by (SRC, DST) (SYNTRAF_PMTU" not in expr, title


def test_the_quality_dashboard_plots_the_path_mtu_of_each_direction():
    p = quality_panel("MTU du chemin par sens")
    assert "SYNTRAF_PMTU_BYTES" in p["targets"][0]["expr"] and 'SRC=~"$client"' in p["targets"][0]["expr"]


def test_per_flow_takes_a_field_suffix():
    expr = bd.per_flow("OWD", "avg_over_time", "avg", suffix="_MS")
    assert "SYNTRAF_LATENCY_OWD_REV_MS{" in expr and "SYNTRAF_LATENCY_OWD_FWD_MS{" in expr
    assert bd.per_flow("DUP", "sum_over_time") == bd.per_flow("DUP", "sum_over_time", suffix="")


def test_the_quality_dashboard_shows_the_one_way_delay():
    panels = {p.get("title"): p for p in bd.quality_dashboard()["panels"]}
    matrix = panels["Latence aller simple · 1 min"]
    assert "OWD_FWD_MS" in matrix["targets"][0]["expr"] and "OWD_REV_MS" in matrix["targets"][0]["expr"]
    assert "min_over_time" in panels["Variation par sens (vs minimum 1 h)"]["targets"][0]["expr"]
    assert "OWD_ERR_MS" in panels["Marge d'erreur (±) par paire"]["targets"][0]["expr"]
    ids = [p["id"] for p in bd.quality_dashboard()["panels"]]
    assert len(ids) == len(set(ids))


def test_the_one_way_values_are_hidden_beyond_the_alert_margin():
    """Chasse (P4-4) : la valeur d'un sens s'affichait quelle que soit sa marge (Starlink : 30 ± 27 ms) ; la règle des
    alertes (marge ≤ 10 ms) vaut aussi pour la matrice et les courbes. La variation, juste même avec une grande
    marge, reste affichée."""
    panels = {p.get("title"): p for p in bd.quality_dashboard()["panels"]}
    for title in ("Latence aller simple · 1 min", "Latence aller simple par sens"):
        expr = panels[title]["targets"][0]["expr"]
        # chaque sens (aller, retour) filtré, autant de fois que l'expression le lit
        n = expr.count("SYNTRAF_LATENCY_OWD_FWD_MS") + expr.count("SYNTRAF_LATENCY_OWD_REV_MS")
        assert n >= 2 and expr.count("SYNTRAF_LATENCY_OWD_ERR_MS") == expr.count("<= 10") == n, title
    assert "OWD_ERR_MS" not in panels["Variation par sens (vs minimum 1 h)"]["targets"][0]["expr"]
    from lib import st_baseline
    assert bd.OWD_SHOWN_MAX_ERR_MS == st_baseline.OWD_ALERT_MAX_ERR_MS


def test_targets_dashboard():
    """Cibles externes (lib/st_targets.py) : filtres cible, type, sonde ; un panneau par métrique de chaque type."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from lib import st_targets
    d = bd.targets_dashboard()
    assert d["uid"] == "syntraf-targets"
    assert {v["name"] for v in d["templating"]["list"]} == {"target", "type", "server"}
    exprs = " ".join(t["expr"] for p in d["panels"] for t in p.get("targets", []))
    for type_def in st_targets.TYPES.values():
        for metric in type_def.metrics:
            assert f"SYNTRAF_TARGET_{metric}{{" in exprs, metric
    assert "SYNTRAF_TARGET_FAILED" in exprs
    assert ("syntraf-targets.json", d) in bd.all_dashboards()


def test_the_quality_dashboard_reads_the_path_mtu_value_and_its_age_on_the_same_series():
    # W4 : un sens à deux séries (paire NAT devenue directe) : valeur (min) et âge (max) de la série la plus récente
    from lib import st_pmtu
    for title in (PMTU_TITLE, "MTU du chemin · âge de la mesure"):
        expr = quality_panel(title)["targets"][0]["expr"]
        assert f"and on ({st_pmtu.SERIES_KEYS})" in expr and "group_left" in expr, title
