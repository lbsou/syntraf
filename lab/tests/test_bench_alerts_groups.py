"""Le banc d'alertes écarte la VM Windows (LAB_WIN, éteinte entre deux essais), et seulement elle."""
import bench_alerts


def test_lab_win_alerts_are_ignored():
    alerts = [{"MESH_GROUP": "LAB_MESH", "CLIENT": "LAB_C2"}, {"MESH_GROUP": "LAB_WIN", "CLIENT": "LAB_C6"}]
    assert bench_alerts.without_lab_win(alerts) == [alerts[0]]


def test_health_alerts_count_except_for_the_vm_and_its_reference_probe():
    """Les alertes de santé (groupe SYNTRAF) restent des fausses alertes, sauf celles de W11_LAB et LAB_C6."""
    keep = [{"MESH_GROUP": "SYNTRAF", "METRIC": "thread_dead", "SUBJECT": "HEALTH", "CLIENT": "HEALTH"},
            {"MESH_GROUP": "SYNTRAF", "METRIC": "probe_disconnected", "SUBJECT": "LAB_C2", "CLIENT": "LAB_C2"}]
    drop = [{"MESH_GROUP": "SYNTRAF", "METRIC": "probe_disconnected", "SUBJECT": "W11_LAB", "CLIENT": "W11_LAB"},
            {"MESH_GROUP": "SYNTRAF", "METRIC": "flow_no_data", "SUBJECT": "x", "CLIENT": "LAB_C6"}]
    assert bench_alerts.without_lab_win(keep + drop) == keep
