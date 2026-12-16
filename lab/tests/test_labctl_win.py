"""labctl et le groupe LAB_WIN : canal de contrôle sur le LAN (up --lan) et état de la VM Windows."""
import labctl
from lablib import topology


def test_control_bind_uses_lan_address_when_present():
    assert labctl.control_bind(True, has_address=lambda ip: True) == ("192.168.3.41", None)


def test_control_bind_falls_back_to_loopback():
    addr, warning = labctl.control_bind(True, has_address=lambda ip: False)
    assert addr == "127.0.0.1" and "192.168.3.41" in warning


def test_control_bind_without_lan_is_loopback():
    assert labctl.control_bind(False, has_address=lambda ip: True) == ("127.0.0.1", None)


def test_host_has_address_knows_loopback_and_rejects_a_foreign_address():
    assert labctl.host_has_address("127.0.0.1")
    assert not labctl.host_has_address("203.0.113.7")  # TEST-NET-3 : jamais une adresse du PC


def test_win_summary_vm_offline():
    assert "hors ligne (normal entre deux essais)" in labctl.win_summary({f: None for f in topology.win_flows()})


def test_win_summary_vm_measured():
    text = labctl.win_summary({f: 3.0 for f in topology.win_flows()})
    assert "W11_LAB" in text and "6/6" in text and "hors ligne" not in text


def test_win_summary_counts_only_fresh_flows():
    ages = {f: 3.0 for f in topology.win_flows()}
    ages[topology.win_flows()[0]] = topology.FRESH_S + 50
    assert "5/6" in labctl.win_summary(ages)


def test_win_summary_vm_just_turned_off_is_offline():
    """Juste après l'extinction, les derniers points ont moins de 10 min : aucun flux frais = hors ligne."""
    text = labctl.win_summary({f: topology.FRESH_S + 120 for f in topology.win_flows()})
    assert "hors ligne (normal entre deux essais)" in text


def test_up_without_lan_keeps_a_lan_publication_and_says_so():
    """set-version, un up ordinaire ou le raccourci ne doivent pas couper le canal de la VM sans prévenir."""
    addr, note = labctl.control_bind(False, has_address=lambda ip: True, current="192.168.3.41")
    assert addr == "192.168.3.41" and "down" in note


def test_up_without_lan_stays_on_loopback():
    assert labctl.control_bind(False, has_address=lambda ip: True, current="127.0.0.1") == ("127.0.0.1", None)
    assert labctl.control_bind(False, has_address=lambda ip: True, current=None) == ("127.0.0.1", None)


def test_win_summary_vm_on_but_silent_is_not_called_offline():
    """VM joignable mais aucun flux frais : c'est une panne (canal perdu ?), pas « hors ligne »."""
    text = labctl.win_summary({f: None for f in topology.win_flows()}, vm_up=True)
    assert "hors ligne" not in text and "0/6" in text and "--lan" in text


def test_scenarios_exclude_windows_unless_asked():
    from types import SimpleNamespace as NS
    assert labctl.test_marker(NS(quick=False, win=False)) == "not win"
    assert labctl.test_marker(NS(quick=True, win=False)) == "not slow and not win"
    assert labctl.test_marker(NS(quick=False, win=True)) == "win"
