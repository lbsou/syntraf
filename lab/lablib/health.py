"""Santé du lab : attente de l'état sain, instantanés de processus par nœud."""
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import docker, topology, vm


@dataclass
class NodeSnapshot:
    iperf3_count: int
    zombies: int
    threads: int
    rss_kb: int
    iperf3_win: int = 0  # iperf3 vers la VM Windows (LAB_WIN), hors de iperf3_count


def read_env(path: Path = docker.ENV_FILE) -> dict[str, str]:
    env = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def metrics_client() -> vm.Client:
    env = read_env()
    return vm.Client(f"http://127.0.0.1:{env.get('VM_HOST_PORT', '18428')}")


ZOMBIE_RECHECK_S = 2.0


def _zombie_pids(out: str) -> set[str]:
    return {p[0] for p in (line.split(None, 4) for line in out.splitlines()) if len(p) == 5 and p[1].startswith("Z")}


def snapshot(service: str) -> NodeSnapshot:
    """État d'une sonde pour les scénarios, limité à LAB_MESH : les iperf3 vers la VM Windows (LAB_WIN, éteinte entre
    deux essais) sont comptés à part, et sur les pairs de la VM (c4, c5, c6) un zombie ne compte que s'il est encore là
    après ZOMBIE_RECHECK_S (leurs relances de connecteur en laissent un, aussitôt récupéré ; une fuite reste)."""
    cmd = ["ps", "-eo", "pid=,stat=,nlwp=,rss=,args="]
    out = docker.exec_(service, cmd).stdout
    zombies = _zombie_pids(out)
    if zombies and service in topology.WIN_PEERS:
        time.sleep(ZOMBIE_RECHECK_S)
        zombies &= _zombie_pids(docker.exec_(service, cmd).stdout)
    iperf3 = iperf3_win = threads = rss = 0
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5 or parts[1].startswith("Z"):
            continue
        _pid, _stat, nlwp, rss_kb, args = parts
        prog = args.split()[0].rsplit("/", 1)[-1]
        if prog == "iperf3":
            if f" -c {topology.WIN_VM_IP} " in f" {args} ":
                iperf3_win += 1
            else:
                iperf3 += 1
        elif "syntraf.py" in args:
            threads, rss = int(nlwp), int(rss_kb)
    return NodeSnapshot(iperf3, len(zombies), threads, rss, iperf3_win)


def stale_flows(client, flows: list[str], max_age_s: float) -> list[str]:
    now = datetime.now(timezone.utc)
    stale = []
    for f in flows:
        t = client.last_point_time(f)
        if t is None or (now - t).total_seconds() > max_age_s:
            stale.append(f)
    return stale


def wait_healthy(client: vm.Client, timeout_s: float = 180) -> None:
    """Sain = VictoriaMetrics répond et chacun des flux attendus a un point de moins de FRESH_S s."""
    deadline = time.monotonic() + timeout_s
    stale = topology.expected_flows()
    while time.monotonic() < deadline:
        if client.ping():
            stale = stale_flows(client, topology.expected_flows(), topology.FRESH_S)
            if not stale:
                return
        time.sleep(2)
    raise TimeoutError(f"lab non sain après {timeout_s:.0f} s ; flux sans point récent : {', '.join(stale)}")
