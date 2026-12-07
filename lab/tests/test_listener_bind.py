"""Écouteurs iperf3 liés à l'adresse par laquelle leur pair joint la sonde (lib/st_iperf.py).

W34650 (production, 2026-12-06) : poste à deux interfaces ; « iperf3 -s » écoutait sur 0.0.0.0 et répondait en UDP
par l'adresse de la route préférée : le client (socket connectée) jetait la réponse, 100 % de pertes vers le poste.
Reproduit sur la boucle locale avec iperf3v 3.22.1-v5 sous Windows : client UDP vers 127.0.0.2 bloqué sans -B,
0 % de pertes avec « -s -B 127.0.0.2 ». -B refuse en revanche toute connexion sur une autre adresse : la sonde ne
lie qu'à une adresse qu'elle a encore."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_iperf
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


def test_a_listener_is_bound_to_an_address_of_the_host():
    assert st_iperf.listener_bind_args("10.2.82.154", {"10.2.82.154", "10.2.96.8"}) == ["-B", "10.2.82.154"]


def test_an_address_the_host_no_longer_has_is_not_used():
    """Portable qui a changé de réseau depuis la génération : lier à une adresse absente ferait échouer iperf3."""
    assert st_iperf.listener_bind_args("10.2.82.154", {"10.9.0.4"}) == []


@pytest.mark.parametrize("value", [None, "", "0.0.0.0", "probe.example.org"])
def test_no_address_or_any_address_means_no_bind(value):
    assert st_iperf.listener_bind_args(value, {"10.2.82.154"}) == []
