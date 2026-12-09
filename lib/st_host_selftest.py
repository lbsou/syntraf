"""Auto-test du poste d'une sonde : le poste suit-il, sans le réseau ?

Demandé depuis la page de diagnostic (API POST /api/v1/clients/<uid>/host-selftest). Le serveur envoie l'action
HOST_SELFTEST ; la sonde, dans un fil à part, lance iperf3 en boucle locale (serveur --one-off sur 127.0.0.1, client
UDP) au débit qu'elle reçoit de ses pairs (× 1,5, au moins MIN_RATE), avec leur taille de paquet la plus courante :
1. avec le tampon UDP par défaut du système ;
2. avec un tampon agrandi (-w), borné à ce que le système accorde vraiment (mesuré : setsockopt puis getsockopt ;
   Linux accorde 2 × rmem_max / wmem_max au plus) : au-delà, iperf3 échoue au lieu de se limiter
   (iperf_udp_buffercheck, IESETBUF2).
Lecture : une perte en boucle locale ne doit rien au réseau ; si elle disparaît avec le tampon agrandi, c'est le
tampon de la socket ; sinon le poste ne suit pas (CPU). Les deux iperf3 tournent sur le même poste : le test est
plus exigeant que la réalité. La boucle locale ne passe ni par la carte ni par son pilote (le contrôle « Local
drops » du diagnostic les couvre, lib/st_local_loss.py).

Résultat : mesure SYNTRAF_HOST_SELFTEST{SERVER, CLIENT (la sonde elle-même), RUN_ID}, écrite dans la base et gardée
en mémoire par le serveur (dernier résultat par sonde). Bibliothèque standard uniquement.
"""
import collections
import datetime as dt
import json
import logging
import random
import re
import socket
import subprocess
import threading
import time
import uuid

from lib import st_tcp_tests

log = logging.getLogger("syntraf." + __name__)

MIN_RATE = 10_000_000
MAX_RATE = 2_000_000_000
MARGIN = 1.5
DEFAULT_LENGTH = 1400
DURATION_S = 10
BIG_BUFFER = 4 * 1024 * 1024
LOSS_OK_PCT = 0.1
TIMEOUT_S = 180
RUN_ID_RE = re.compile(r"^[A-Za-z0-9]{1,40}$")


# ------------------------------------------------------------------------------------------ plan (serveur)

def plan(generated, uid):
    """Débit et taille de paquet de l'auto-test : ce que la sonde reçoit (connecteurs de ses pairs vers elle, et ses
    propres connecteurs bidirectionnels), × MARGIN, entre MIN_RATE et MAX_RATE ; la taille la plus courante."""
    rate, sizes = 0.0, collections.Counter()
    for source, cfg in (generated or {}).items():
        for c in list(((cfg or {}).get("CONNECTORS") or {}).values()):
            if c.get("IPERF3") is False:
                continue
            if (source != uid and c.get("UID_SERVER") == uid) or (source == uid and c.get("BIDIR")):
                rate += st_tcp_tests.size_bps(c.get("BANDWIDTH")) or 0
                try:
                    sizes[int(c.get("PACKET_SIZE"))] += 1
                except (TypeError, ValueError):
                    pass
    rate = int(min(MAX_RATE, max(MIN_RATE, rate * MARGIN)))
    length = sizes.most_common(1)[0][0] if sizes else DEFAULT_LENGTH
    return {"RATE_BPS": rate, "LENGTH": length}


def new_command(p):
    return {"ACTION": "HOST_SELFTEST", "RUN_ID": uuid.uuid4().hex[:16], "RATE_BPS": int(p["RATE_BPS"]),
            "LENGTH": int(p["LENGTH"]), "DURATION": DURATION_S}


# -------------------------------------------------------------------------------------- résultats (serveur)

PENDING, RESULTS = {}, {}
LAST_END = {}  # uid → fin au plus tard du dernier auto-test (réception du résultat, ou expiration de la demande)
_LOCK = threading.Lock()
CAPABILITY = "HOST_SELFTEST"  # annoncée par une sonde qui sait faire l'auto-test (lib/st_mesh.CLIENT_CAPABILITIES)


def pending(uid, command, now=None):
    with _LOCK:
        _hold(uid, command, now)


def _hold(uid, command, now):
    PENDING[uid] = {"run_id": command["RUN_ID"], "requested_at": time.time() if now is None else now,
                    "rate_mbps": round(command["RATE_BPS"] / 1e6, 2), "length": command["LENGTH"]}
    LAST_END[uid] = PENDING[uid]["requested_at"] + TIMEOUT_S


def reserve(uid, command, now=None):
    """Retient la demande si aucun auto-test n'est en cours (vérification et réservation d'un bloc) ; False sinon."""
    now = time.time() if now is None else now
    with _LOCK:
        wait = PENDING.get(uid)
        if wait and now - wait["requested_at"] <= TIMEOUT_S:
            return False
        _hold(uid, command, now)
        return True


def still_wanted(uid, run_id, now=None):
    """La commande run_id peut-elle encore partir vers la sonde ? Non si elle a attendu plus de TIMEOUT_S (sonde
    reconnectée tard) : le tir tomberait hors de la mise de côté des compteurs (lib/st_local_loss.selftest_disturbs)."""
    now = time.time() if now is None else now
    with _LOCK:
        wait = PENDING.get(uid)
        return bool(wait and wait["run_id"] == run_id and now - wait["requested_at"] <= TIMEOUT_S)


def window_load(uid, now=None):
    """Pour le diagnostic (lib/st_local_loss.selftest_disturbs) : {"running": True} pendant l'auto-test ; ensuite
    {"running": False, "ago_s": depuis la fin de son trafic} ; None sans auto-test depuis le démarrage du serveur.
    Sans résultat (sonde muette), la fin est l'expiration de la demande : le trafic a pu avoir lieu."""
    now = time.time() if now is None else now
    with _LOCK:
        wait, end = PENDING.get(uid), LAST_END.get(uid)
        if wait and now - wait["requested_at"] <= TIMEOUT_S:
            return {"running": True}
        if end is None:
            return None
        return {"running": False, "ago_s": max(0.0, now - end)}


def record(points, now=None):
    """Retient les résultats d'auto-test reçus (points de la sonde déjà filtrés par st_channel_guard)."""
    for p in points or []:
        if not isinstance(p, dict) or p.get("measurement") != "SYNTRAF_HOST_SELFTEST":
            continue
        tags, fields = p.get("tags") or {}, p.get("fields") or {}
        uid, run_id = tags.get("SERVER"), tags.get("RUN_ID")
        if not uid or not isinstance(fields, dict):
            continue
        t = p.get("time")
        with _LOCK:
            # str(datetime) en transit (« 2026-12-09 04:32:16+00:00 ») : ISO 8601, que tout navigateur sait lire
            when = t.isoformat() if hasattr(t, "isoformat") else str(t).replace(" ", "T", 1)
            RESULTS[uid] = {"run_id": run_id, "time": when, "received_at": time.time() if now is None else now,
                            "fields": {k: v for k, v in fields.items() if isinstance(v, (int, float))
                                       and not isinstance(v, bool)}}
            if (PENDING.get(uid) or {}).get("run_id") == run_id:
                PENDING.pop(uid, None)
                LAST_END[uid] = RESULTS[uid]["received_at"]
            elif uid in LAST_END:  # résultat en retard (demande expirée) : son trafic est plus récent que l'expiration
                LAST_END[uid] = max(LAST_END[uid], RESULTS[uid]["received_at"])
            # sans demande depuis le démarrage du serveur : tir antérieur à l'historique, rien à mettre de côté


def status(uid, now=None):
    """{pending, timed_out, result (avec son verdict)} de la sonde."""
    now = time.time() if now is None else now
    with _LOCK:
        wait = PENDING.get(uid)
        timed_out = bool(wait and now - wait["requested_at"] > TIMEOUT_S)
        if timed_out:
            PENDING.pop(uid, None)
            wait = None
        result = RESULTS.get(uid)
        result = ({k: v for k, v in result.items() if k != "received_at"} | {"verdict": verdict(result["fields"])}
                  if result else None)
    return {"pending": dict(wait) if wait else None, "timed_out": timed_out, "result": result}


def verdict(f):
    """{status (ok, warn, fail), text, action} d'un résultat. Chaque phrase est un gabarit entier (traduit d'un bloc)."""
    rate, length, big = f.get("RATE_MBPS"), f.get("LENGTH"), f.get("BUFFER_BYTES")
    a, b = f.get("LOSS_PCT", 0), f.get("LOSS_PCT_BIG", 0)
    if f.get("FAILED"):
        return {"status": "fail", "text": "The self-test could not run on the probe (iperf3 failed)",
                "action": "Look at the probe's log"}
    if a <= LOSS_OK_PCT:
        return {"status": "ok", "text": f"The host keeps up: {rate} Mb/s in {length}-byte datagrams over its loopback, without loss", "action": None}
    if f.get("FAILED_BIG"):
        return {"status": "warn", "text": f"Loss of {a}% over the loopback at {rate} Mb/s with the default UDP buffer (the larger buffer could not be tested)",
                "action": "Relieve the probe's CPU or try a larger Socket buffer"}
    if b <= LOSS_OK_PCT:
        return {"status": "warn", "text": f"Loss of {a}% over the loopback at {rate} Mb/s with the default UDP buffer, none with {big} bytes: the socket buffer is too small",
                "action": f"Set the Socket buffer of the mesh group to {big} bytes"}
    if isinstance(big, (int, float)) and big < BIG_BUFFER:  # plafonné par rmem_max / wmem_max : pas forcément le CPU
        return {"status": "fail", "text": f"Loss of {a}% over the loopback at {rate} Mb/s, still {b}% with a {big}-byte buffer, the most the system grants",
                "action": f"Raise net.core.rmem_max and net.core.wmem_max to {BIG_BUFFER} on the probe, then run the self-test again"}
    return {"status": "fail", "text": f"Loss of {a}% over the loopback at {rate} Mb/s, still {b}% with a {big}-byte buffer: the host does not keep up",
            "action": "Relieve the probe's CPU or lower the bandwidth of its flows"}


# ----------------------------------------------------------------------------------------- exécution (sonde)

def command_problem(c):
    """None si l'action reçue est sûre (aucune valeur ne peut devenir une option d'iperf3), sinon la raison."""
    if not isinstance(c, dict):
        return "not an object"
    if not RUN_ID_RE.match(str(c.get("RUN_ID", ""))):
        return "bad run id"
    for key, low, high in (("RATE_BPS", 100_000, MAX_RATE), ("LENGTH", 16, 65507), ("DURATION", 2, 30)):
        value = c.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            return f"bad {key.lower()}"
    return None


def big_buffer(granted):
    """Tampon agrandi : BIG_BUFFER, sans dépasser ce que le système accorde (granted, mesuré ; None : inconnu)."""
    return min(BIG_BUFFER, granted) if granted else BIG_BUFFER


def granted_buffer(wanted=BIG_BUFFER):
    """Plus grand tampon UDP que le système accorde à une socket, en émission comme en réception (ce que relit
    getsockopt, la valeur qu'iperf3 compare à sa demande) ; None si la mesure échoue."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            granted = []
            for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
                s.setsockopt(socket.SOL_SOCKET, opt, wanted)
                granted.append(s.getsockopt(socket.SOL_SOCKET, opt))
            return min(granted)
    except OSError:
        return None


def free_port():
    """Port libre en UDP ET en TCP (canal de contrôle d'iperf3 ; wait_listening ne doit voir que le sien).
    Le port vient de TCP : Windows n'attribue jamais un port TCP réservé (Hyper-V, WSL : blocs de 100 ports et plus),
    alors que ses ports UDP éphémères se suivent et peuvent tous tomber dans un bloc réservé en TCP. Ports au hasard en
    dernier recours (la suite TCP peut aussi buter sur un bloc réservé en UDP)."""
    for attempt in range(40):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
                t.bind(("127.0.0.1", 0 if attempt < 20 else random.randint(49152, 65535)))
                port = t.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise OSError("no loopback port free in both UDP and TCP")  # _run répond FAILED plutôt qu'un port pris


def parse_client(text):
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return {"FAILED": 1}
    if not isinstance(d, dict):
        return {"FAILED": 1}
    end = d.get("end") if isinstance(d.get("end"), dict) else {}
    rx = next((s for s in (end.get("sum_received"), end.get("sum")) if isinstance(s, dict)
               and s.get("packets") is not None), None)
    if d.get("error") or rx is None:
        return {"FAILED": 1}
    cpu = end.get("cpu_utilization_percent") if isinstance(end.get("cpu_utilization_percent"), dict) else {}
    try:
        return _fields(d, rx, cpu)
    except (TypeError, ValueError):
        return {"FAILED": 1}


def _fields(d, rx, cpu):
    packets, lost = int(rx.get("packets") or 0), max(0, int(rx.get("lost_packets") or 0))
    f = {"PACKETS": packets, "LOST": lost, "LOSS_PCT": round(100.0 * lost / packets, 2) if packets else 100.0,
         "BITRATE_MBPS": round(float(rx.get("bits_per_second") or 0) / 1e6, 2),
         "CPU_LOCAL": round(float(cpu.get("host_total") or 0), 1), "CPU_REMOTE": round(float(cpu.get("remote_total") or 0), 1),
         "FAILED": 0}
    rcvbuf = (d.get("start") if isinstance(d.get("start"), dict) else {}).get("rcvbuf_actual")
    if isinstance(rcvbuf, int):
        f["RCVBUF_BYTES"] = rcvbuf
    return f


def _listening(port):
    """Un socket TCP écoute-t-il sur ce port ? None : table des connexions illisible."""
    try:
        import psutil
        # l'adresse aussi : un autre programme peut écouter sur 0.0.0.0 au même port (Windows l'admet)
        return any(c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port
                   and c.laddr.ip == "127.0.0.1" for c in psutil.net_connections(kind="tcp4"))
    except Exception:  # noqa: BLE001 - psutil absent ou droits insuffisants
        return None


def wait_listening(port, timeout_s=5.0):
    """Attend que le serveur iperf3 écoute (démarrage lent : antivirus sous Windows), SANS s'y connecter : une
    connexion terminerait iperf3 -s -1. False au bout de timeout_s ; table illisible : l'ancienne pause de 0,5 s."""
    deadline = time.monotonic() + timeout_s
    while True:
        state = _listening(port)
        if state is None:
            time.sleep(0.5)
            return True
        if state:
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)


def _one_pass(binary, port, command, window=None):
    """Un tir en boucle locale : ses champs."""
    no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    server = subprocess.Popen([binary, "-s", "-1", "-B", "127.0.0.1", "-p", str(port), "-J"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=no_window)
    try:
        wait_listening(port)  # sinon le client échoue : FAILED, ce qui reste juste
        args = [binary, "-c", "127.0.0.1", "-p", str(port), "-u", "-b", str(command["RATE_BPS"]),
                "-l", str(command["LENGTH"]), "-t", str(command["DURATION"]), "-J"]  # boucle locale : pas de délai de connexion
        if window:
            args += ["-w", str(window)]
        r = subprocess.run(args, capture_output=True, text=True, timeout=command["DURATION"] + 20,
                           creationflags=no_window)
        return parse_client(r.stdout)
    finally:
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()


def run_command(config, command, queue, enqueue):
    threading.Thread(target=_run, args=(config, command, queue, enqueue),
                     name=f"HOST_SELFTEST:{command.get('RUN_ID')}", daemon=True).start()


_RUNNING = threading.Lock()


def _run(config, command, queue, enqueue):
    if not _RUNNING.acquire(blocking=False):
        log.warning("HOST SELF-TEST ALREADY RUNNING: REQUEST IGNORED")
        return
    try:
        binary = (config.get("GLOBAL") or {}).get("IPERF3_BINARY_PATH") or "iperf3"
        me = (config.get("CLIENT") or {}).get("CLIENT_UID", "")
        big = big_buffer(granted_buffer())
        fields = {"RATE_MBPS": round(command["RATE_BPS"] / 1e6, 2), "LENGTH": command["LENGTH"],
                  "DURATION": command["DURATION"], "BUFFER_BYTES": big}
        start = time.time()
        try:
            fields.update(_one_pass(binary, free_port(), command))
            second = _one_pass(binary, free_port(), command, window=big)
            fields.update({f"{k}_BIG": v for k, v in second.items()})
        except Exception as exc:  # noqa: BLE001 - iperf3 absent, port pris : on répond quand même
            log.warning(f"HOST SELF-TEST {command.get('RUN_ID')}: {type(exc).__name__}:{exc}")
            fields.setdefault("FAILED", 1)
            fields.setdefault("FAILED_BIG", 1)
        enqueue(queue, {"measurement": "SYNTRAF_HOST_SELFTEST",
                        "tags": {"SERVER": me, "CLIENT": me, "RUN_ID": command.get("RUN_ID")},
                        "time": dt.datetime.fromtimestamp(start, dt.timezone.utc), "fields": fields})
        log.info(f"HOST SELF-TEST {command.get('RUN_ID')}: {fields}")
    finally:
        _RUNNING.release()
