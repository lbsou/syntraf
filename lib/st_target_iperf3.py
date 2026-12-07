"""IPERF3 : test TCP ou UDP d'une sonde vers un serveur iperf3 externe (iperf3 -s permanent, hors SYNTRAF).

La sonde lance « iperf3 -c -J » avec son binaire (GLOBAL.IPERF3_BINARY_PATH), sans l'authentification de SYNTRAF ;
arguments et lecture du résultat TCP repris des tests TCP planifiés (lib/st_tcp_tests.py), UDP en plus. « both » :
deux passes successives (envoi, puis -R), pas --bidir (un serveur externe ne l'accepte pas toujours).

Un serveur iperf3 ne sert qu'un test à la fois : le serveur SYNTRAF répartit les sondes d'une instance sur
l'intervalle (lib/st_targets.iperf3_offsets) ; si le serveur répond quand même « busy » (une autre instance, un autre
client), jusqu'à MAX_RETRIES nouvelles tentatives après 5 à 20 s au hasard, tant que l'échéance le permet.

Champs par sens (UP_ : la sonde envoie ; DOWN_ : elle reçoit) : BITRATE_MBPS (reçu) ; TCP : RETRANSMITS, RTT_MS ;
UDP : LOSS_PCT, JITTER_MS, OUT_OF_ORDER. Bibliothèque standard uniquement.
"""
import functools
import json
import os
import random
import shutil
import subprocess
import time

from lib import st_targets, st_target_runners
from lib.st_tcp_tests import client_args, parse_result, result_error

MAX_RETRIES = 2
RETRY_WAIT_S = (5.0, 20.0)
UDP_DEFAULT_BANDWIDTH = "10M"
PREFIX = {"upload": "UP_", "download": "DOWN_"}


def args_for(binary, params, direction):
    p = dict(params)
    udp = str(p.get("PROTOCOL", "TCP")).upper() == "UDP"
    bandwidth = str(p.get("BANDWIDTH") or "").strip() or (UDP_DEFAULT_BANDWIDTH if udp else "")
    test = {"DURATION": int(p.get("DURATION_S") or 10), "PARALLEL": int(p.get("PARALLEL") or 1),
            "DSCP": int(p.get("DSCP") or 0), "BANDWIDTH": bandwidth}
    args = client_args(binary, test, p["HOST"], int(p.get("PORT") or 5201), direction, ())
    return args + (["-u"] if udp else [])


def parse_udp(text):
    """BITRATE_MBPS, LOSS_PCT, JITTER_MS, OUT_OF_ORDER vus par le récepteur (sum_received, sinon sum)."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return {"FAILED": 1}
    end = d.get("end") or {}
    s = end.get("sum_received") or end.get("sum")
    if d.get("error") or not s:
        return {"FAILED": 1}
    ooo = sum(int((st.get("udp") or {}).get("out_of_order") or 0) for st in end.get("streams") or [])
    return {"BITRATE_MBPS": round(float(s.get("bits_per_second") or 0) / 1e6, 2),
            "LOSS_PCT": round(float(s.get("lost_percent") or 0), 3), "JITTER_MS": round(float(s.get("jitter_ms") or 0), 3),
            "OUT_OF_ORDER": ooo, "FAILED": 0}


def is_busy(error):
    return "busy" in str(error or "").lower()


def _one_direction(binary, p, direction, deadline_s, sleep):
    """(champs sans préfixe, erreur ou None, tentatives)."""
    udp = str(p.get("PROTOCOL", "TCP")).upper() == "UDP"
    duration = int(p.get("DURATION_S") or 10)
    attempts, error = 0, None
    while True:
        attempts += 1
        left = deadline_s - time.monotonic()
        if left < 1:
            return {"FAILED": 1}, error or "No time left in the slot", attempts
        try:
            _code, out, err = st_target_runners.run_killable(args_for(binary, p, direction), min(left, duration + 20))
        except subprocess.TimeoutExpired:
            return {"FAILED": 1}, "iperf3 did not finish in time", attempts
        except OSError as exc:
            return {"FAILED": 1}, f"iperf3 not started: {exc}", attempts
        text = (out or b"").decode("utf-8", "replace")
        fields = parse_udp(text) if udp else parse_result(text)
        if not fields.get("FAILED"):
            return fields, None, attempts
        error = result_error(text) or (err or b"").decode("utf-8", "replace").strip()[:200] or "iperf3 failed"
        wait = random.uniform(*RETRY_WAIT_S)
        if not is_busy(error) or attempts > MAX_RETRIES or time.monotonic() + wait + duration + 5 > deadline_s:
            return {"FAILED": 1}, error, attempts
        sleep(wait)


def run_iperf3(params, deadline_s, binary=None, sleep=time.sleep):
    try:
        p = st_target_runners._with_defaults("IPERF3", params)
        if not st_targets.HOST_RE.match(str(p.get("HOST") or "")):   # jamais une option d'iperf3
            return {"FAILED": 1}, {"error": "Invalid host"}
        binary = binary or "iperf3"
        direction = str(p.get("DIRECTION", "both")).lower()
        directions = ["upload", "download"] if direction == "both" else [direction]
        fields, errors, attempts = {}, [], 0
        keep = ("BITRATE_MBPS", "RETRANSMITS", "RTT_MS", "LOSS_PCT", "JITTER_MS", "OUT_OF_ORDER")
        for d in directions:
            f, error, n = _one_direction(binary, p, d, deadline_s, sleep)
            attempts += n
            if error:
                errors.append(f"{d}: {error}" if len(directions) > 1 else error)
            for k in keep:
                if k in f:
                    fields[PREFIX[d] + k] = f[k]
        fields["FAILED"] = 1 if errors else 0
        detail = {"attempts": attempts}
        if errors:
            detail["error"] = "; ".join(errors)
        return fields, detail
    except Exception as exc:  # noqa: BLE001 - une passe ratée ne doit jamais gêner la sonde
        return {"FAILED": 1}, {"error": f"{type(exc).__name__}: {exc}"[:300]}


_CHECKED = {}   # (binaire, date de modification) → répond à --version ; une fois par binaire, pas à chaque AUTH


def _stamp(binary):
    path = shutil.which(binary) or binary
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def register(binary=None):
    """Ajoute IPERF3 aux exécutants si le binaire répond à --version (sinon le retire). True s'il répond. Le résultat
    est gardé tant que le binaire ne change pas (un binaire introuvable est revérifié à chaque fois)."""
    binary = binary or "iperf3"
    key = (binary, _stamp(binary))
    ok = _CHECKED.get(key) if key[1] is not None else None   # binaire introuvable sur le disque : revérifié
    if ok is None:
        try:
            code, out, _ = st_target_runners.run_killable([binary, "--version"], 5)
            ok = code == 0 and b"iperf" in (out or b"").lower()
        except (OSError, subprocess.SubprocessError):
            ok = False
        if ok:
            _CHECKED[key] = True
    if ok:
        st_target_runners.RUNNERS["IPERF3"] = functools.partial(run_iperf3, binary=binary)
    else:
        st_target_runners.RUNNERS.pop("IPERF3", None)
    return ok
