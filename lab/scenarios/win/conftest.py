"""Fixtures des scénarios Windows (marqueur win) : VM du lab prête, API avec jeton temporaire, sonde de référence
W11_LAB rétablie après chaque scénario qui la retire, même en échec."""
import pytest

from lablib import docker, labapi, topology, winvm

MAX_SKEW_S = 60
WARMUP_S = 300   # attente maximale d'une VM qui répond à SSH mais pas encore à PowerShell


@pytest.fixture(scope="session")
def win_ready():
    """Saute (sans échouer) si la VM est éteinte, si le canal n'est pas publié sur le LAN ou si l'horloge dérive."""
    if not winvm.reachable():
        pytest.skip(f"VM Windows éteinte ou injoignable ({topology.WIN_VM_IP}:22)")
    if docker.published_control_address() != topology.LAN_HOST_IP:
        pytest.skip("canal de contrôle non publié sur le LAN : lancer « labctl up --lan »")
    # Une VM qui vient de démarrer (ou sort d'un redémarrage du scénario précédent) répond lentement à PowerShell :
    # attente bornée, puis réessais bornés ; une VM réellement injoignable échoue (WinVMError), elle n'est pas sautée.
    winvm.wait_responsive(WARMUP_S)
    winvm.retry(winvm.sync_clock)   # la VM dérive : synchronisée à chaque session de scénarios
    skew = winvm.retry(winvm.clock_skew_s)
    if abs(skew) >= MAX_SKEW_S:
        pytest.skip(f"horloge de la VM décalée de {skew:+.0f} s (w32tm /resync /force dans la VM)")
    return True


@pytest.fixture(scope="session")
def api(win_ready):
    """API du lab (jeton temporaire, révoqué à la fin). En fin de session, la sonde de référence est rétablie quoi qu'aient
    laissé les scénarios (w4 et w5 la mettent à l'épreuve sans reference_restored : une sonde qui ne revient pas est
    justement ce qu'ils détectent)."""
    with labapi.temporary_token() as token:
        client = labapi.Api(token)
        yield client
        if winvm.reachable():
            winvm.ensure_reference(client)


@pytest.fixture
def reference_restored(api):
    """Après le scénario : W11_LAB installée en service avec le code de l'arbre, connectée, flux repris."""
    yield
    winvm.ensure_reference(api)
