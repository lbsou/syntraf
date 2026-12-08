"""Exécutants des cibles externes, sur la sonde : une passe d'un test, ses mesures et ses détails.

Contrat de chaque exécutant : run_<type>(params, deadline_s) -> (champs numériques, détails). Les paramètres
manquants prennent les défauts du registre (lib/st_targets.py) ; deadline_s est une échéance sur time.monotonic()
que la passe ne dépasse pas ; un exécutant ne lève jamais : un échec rend FAILED = 1 et detail["error"].

Bibliothèque standard uniquement (sonde légère).
"""
import functools
import http.client
import math
import os
import platform
import random
import re
import select
import socket
import ssl
import statistics
import struct
import subprocess
import threading
import time
import urllib.parse

from lib import st_targets

BODY_MAX = 1 << 20
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}


# ------------------------------------------------------------------------------------------------ outils

def _ms(seconds):
    return round(seconds * 1000.0, 3)


def _left(deadline_s, cap=None):
    """Secondes restantes avant l'échéance (au moins 50 ms), bornées par cap."""
    left = max(deadline_s - time.monotonic(), 0.05)
    return min(left, cap) if cap is not None else left


def _with_defaults(type_name, params):
    out = {p.name: p.default for p in st_targets.TYPES[type_name].params if p.default is not None}
    out.update({k: v for k, v in (params or {}).items() if v is not None and v != ""})
    return out


def describe(exc, host=None):
    """Message court et lisible d'une erreur réseau."""
    if isinstance(exc, ConnectionRefusedError):
        return "Connection refused"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"TLS certificate not trusted: {exc.verify_message or exc.reason}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Timed out"
    if isinstance(exc, socket.gaierror):
        return f"Name not resolved: {host}" if host else f"Name not resolved: {exc}"
    return f"{type(exc).__name__}: {exc}"[:300]


def run_killable(args, timeout, cwd=None):
    """(code, sortie, erreurs) d'une commande ; au délai, tout son arbre de processus est arrêté (sous Windows, tuer
    un .cmd laisse vivre ses enfants, qui gardent la sortie ouverte) puis subprocess.TimeoutExpired est levée."""
    kwargs = {"start_new_session": True} if os.name != "nt" else         {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    proc = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=10,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            else:
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, subprocess.SubprocessError):
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise


def _never_raises(fn):
    @functools.wraps(fn)
    def run(params, deadline_s, *args, **kwargs):
        try:
            return fn(params, deadline_s, *args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - une passe ratée ne doit jamais gêner la sonde
            return {"FAILED": 1}, {"error": describe(exc)}
    return run


def _resolve(host, port, deadline_s, family=socket.AF_INET, kind=socket.SOCK_STREAM):
    """Première adresse de host, dans le délai (getaddrinfo n'a pas de délai propre : fil à part)."""
    box = {}

    def work():
        try:
            box["addr"] = socket.getaddrinfo(host, port, family, kind)[0][4]
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(_left(deadline_s))
    if "addr" in box:
        return box["addr"]
    if "error" in box:
        raise box["error"] if not isinstance(box["error"], socket.gaierror) else socket.gaierror(
            f"Name not resolved: {host}")
    raise socket.timeout("Timed out resolving the name")


# ---------------------------------------------------------------------------------------------- TCP_CONNECT

@_never_raises
def run_tcp_connect(params, deadline_s):
    p = _with_defaults("TCP_CONNECT", params)
    if not p.get("HOST") or not p.get("PORT"):
        return {"FAILED": 1}, {"error": "HOST and PORT are required"}
    count, timeout = int(p["COUNT"]), int(p["TIMEOUT_MS"]) / 1000.0
    try:
        address = _resolve(p["HOST"], int(p["PORT"]), deadline_s)
    except Exception as exc:  # noqa: BLE001
        return {"FAILED": 1, "FAILED_PCT": 100.0}, {"error": describe(exc, p["HOST"])}
    times, error = [], None
    for _ in range(count):
        if time.monotonic() >= deadline_s:
            break
        t0 = time.perf_counter()
        try:
            with socket.create_connection(address, timeout=_left(deadline_s, timeout)):
                times.append(time.perf_counter() - t0)
        except Exception as exc:  # noqa: BLE001
            error = describe(exc, p["HOST"])
    fields = {"FAILED_PCT": round(100.0 * (count - len(times)) / count, 1), "FAILED": 0 if times else 1}
    if times:
        fields["CONNECT_MS"] = _ms(statistics.median(times))
    detail = {"address": address[0]}
    if error:
        detail["error"] = error
    return fields, detail


# ------------------------------------------------------------------------------------------------ HTTP(S)

def cert_days_left(not_after, now=None):
    """Jours avant l'expiration d'un certificat (notAfter de getpeercert)."""
    now = time.time() if now is None else now
    return int((ssl.cert_time_to_seconds(not_after) - now) // 86400)


def _status_ok(status, expected):
    m = st_targets.STATUS_RE.match(str(expected or "200-399"))
    if not m:
        return 200 <= status < 400
    low, high = int(m.group(1)), int(m.group(2) or m.group(1))
    return low <= status <= high


def host_header(host, port, tls):
    """En-tête Host : sans le port par défaut du schéma (http.client écrivait « exemple.com:443 », que des CDN et
    pare-feu applicatifs refusent par 400 ou 421)."""
    host = f"[{host}]" if ":" in host else host       # adresse IPv6 littérale
    return host if port == (443 if tls else 80) else f"{host}:{port}"


@_never_raises
def run_http(params, deadline_s):
    p = _with_defaults("HTTP", params)
    u = urllib.parse.urlsplit(str(p.get("URL") or ""))
    if u.scheme not in ("http", "https") or not u.hostname:
        return {"FAILED": 1}, {"error": "Not an http:// or https:// address"}
    tls, host = u.scheme == "https", u.hostname
    port = u.port or (443 if tls else 80)
    timeout = int(p["TIMEOUT_MS"]) / 1000.0
    deadline_s = min(deadline_s, time.monotonic() + timeout)
    fields, detail = {}, {}
    start = time.perf_counter()
    try:
        address = _resolve(host, port, deadline_s)
        fields["DNS_MS"] = _ms(time.perf_counter() - start)
        detail["address"] = address[0]
        t = time.perf_counter()
        sock = socket.create_connection(address, timeout=_left(deadline_s))
        fields["CONNECT_MS"] = _ms(time.perf_counter() - t)
        try:
            if tls:
                verify = p.get("VERIFY_TLS") is not False and str(p.get("VERIFY_TLS")).lower() not in ("false", "0")
                ctx = ssl.create_default_context()
                if not verify:
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                t = time.perf_counter()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                fields["TLS_MS"] = _ms(time.perf_counter() - t)
                cert = sock.getpeercert() if verify else None
                if cert and cert.get("notAfter"):
                    fields["CERT_DAYS_LEFT"] = cert_days_left(cert["notAfter"])
            sock.settimeout(_left(deadline_s))
            conn = http.client.HTTPConnection(host, port)
            conn.sock = sock
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            t = time.perf_counter()
            conn.putrequest(p["METHOD"], path, skip_host=True)
            conn.putheader("Host", host_header(host, port, tls))
            conn.putheader("User-Agent", "SYNTRAF")
            conn.putheader("Connection", "close")
            conn.endheaders()
            resp = conn.getresponse()
            fields["TTFB_MS"] = _ms(time.perf_counter() - t)
            body = resp.read(BODY_MAX) if p["METHOD"] != "HEAD" else b""
            fields["TOTAL_MS"] = _ms(time.perf_counter() - start)
            fields["STATUS"] = resp.status
            detail["status"] = f"{resp.status} {resp.reason}"
        finally:
            sock.close()
    except Exception as exc:  # noqa: BLE001
        fields["FAILED"] = 1
        detail["error"] = describe(exc, host)
        return fields, detail
    problems = []
    if not _status_ok(fields["STATUS"], p.get("EXPECT_STATUS")):
        problems.append(f"Status {fields['STATUS']} not in {p.get('EXPECT_STATUS')}")
    if p.get("EXPECT_TEXT") and p["EXPECT_TEXT"] not in body.decode("utf-8", "replace"):
        problems.append(f"Text {p['EXPECT_TEXT']!r} not found in the page")
    fields["FAILED"] = 1 if problems else 0
    if problems:
        detail["error"] = "; ".join(problems)
    return fields, detail


# ------------------------------------------------------------------------------------------------ DNS

def dns_query(name, rtype, qid):
    """Requête DNS (récursion demandée) pour name et le type rtype (A, AAAA, CNAME, MX, TXT, NS)."""
    qname = b""
    for label in name.strip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) <= 63:
            raise ValueError(f"Invalid name: {name}")
        qname += bytes([len(raw)]) + raw
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + b"\x00" + struct.pack("!HH", DNS_TYPES[rtype], 1)


def _name(data, offset):
    """(nom, position après le nom) ; suit les pointeurs de compression (avec une garde contre les boucles)."""
    labels, end, jumps = [], None, 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or jumps > 20:
                raise ValueError("bad pointer")
            end = offset + 2 if end is None else end
            offset, jumps = ((length & 0x3F) << 8) | data[offset + 1], jumps + 1
            continue
        if length == 0:
            return ".".join(labels), (offset + 1 if end is None else end)
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length


def dns_parse(data, qid):
    """(RCODE, réponses en texte) d'une réponse DNS ; (None, []) si elle n'est pas celle attendue ou illisible."""
    try:
        if len(data) < 12:
            return None, []
        rid, flags, qd, an = struct.unpack("!HHHH", data[:8])
        if rid != qid or not flags & 0x8000:
            return None, []
        offset = 12
        for _ in range(qd):
            offset = _name(data, offset)[1] + 4
        answers = []
        for _ in range(an):
            offset = _name(data, offset)[1]
            rtype, _cls, _ttl, length = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            rdata, rstart = data[offset:offset + length], offset
            offset += length
            if rtype == 1 and length == 4:
                answers.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and length == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype in (2, 5):
                answers.append(_name(data, rstart)[0])
            elif rtype == 15:
                answers.append(f"{struct.unpack('!H', rdata[:2])[0]} {_name(data, rstart + 2)[0]}")
            elif rtype == 16:
                parts, i = [], 0
                while i < len(rdata):
                    parts.append(rdata[i + 1:i + 1 + rdata[i]].decode("utf-8", "replace"))
                    i += 1 + rdata[i]
                answers.append("".join(parts))
        return flags & 0x000F, answers
    except (ValueError, struct.error, IndexError):
        return None, []


def _system_lookup(name, record, deadline_s):
    family = socket.AF_INET6 if record == "AAAA" else socket.AF_INET
    box = {}

    def work():
        try:
            box["infos"] = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(_left(deadline_s))
    if "error" in box:
        raise box["error"]
    if "infos" not in box:
        raise socket.timeout("Timed out")
    return 0, sorted({i[4][0] for i in box["infos"]})


def _server_lookup(name, record, address, port, deadline_s):
    """address : (ip, port) du serveur DNS, déjà résolu."""
    qid = random.randrange(1, 0xFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(dns_query(name, record, qid), address)
        while True:
            s.settimeout(_left(deadline_s))
            data, sender = s.recvfrom(4096)
            if sender[0] != address[0]:
                continue
            rcode, answers = dns_parse(data, qid)
            if rcode is not None:
                return rcode, answers


@_never_raises
def run_dns(params, deadline_s, port=53):
    p = _with_defaults("DNS", params)
    name, record = str(p.get("NAME") or ""), p.get("RECORD", "A")
    if not name:
        return {"FAILED": 1}, {"error": "NAME is required"}
    deadline_s = min(deadline_s, time.monotonic() + int(p["TIMEOUT_MS"]) / 1000.0)
    t = time.perf_counter()
    try:
        if p.get("SERVER"):
            try:
                server = _resolve(p["SERVER"], port, deadline_s, kind=socket.SOCK_DGRAM)
            except socket.gaierror:
                return {"FAILED": 1}, {"error": f"DNS server not resolved: {p['SERVER']}"}
            rcode, answers = _server_lookup(name, record, server, port, deadline_s)
        else:
            rcode, answers = _system_lookup(name, record, deadline_s)
    except Exception as exc:  # noqa: BLE001
        return {"FAILED": 1}, {"error": describe(exc, name)}
    fields = {"RESOLVE_MS": _ms(time.perf_counter() - t), "RCODE": rcode, "ANSWERS": len(answers)}
    detail, problems = {"answers": answers[:20]}, []
    if rcode:
        problems.append(f"DNS error code {rcode}" + (" (name does not exist)" if rcode == 3 else ""))
    elif not answers:
        problems.append(f"No {record} record")
    if p.get("EXPECT"):
        fields["MATCH"] = 1 if any(p["EXPECT"] in a for a in answers) else 0
        if not fields["MATCH"]:
            problems.append(f"No answer contains {p['EXPECT']!r}")
    fields["FAILED"] = 1 if problems else 0
    if problems:
        detail["error"] = "; ".join(problems)
    return fields, detail


# -------------------------------------------------------------------------------------- trains de paquets

def train_stats(sent, received):
    """Statistiques d'un train : sent = [(numéro, envoi)], received = [(numéro, réception)] dans l'ordre d'arrivée
    (secondes). RTT moyen, minimal, maximal ; gigue = moyenne des |ΔRTT| successifs dans l'ordre d'envoi ; pertes ;
    réordonnancement = réponses arrivées après une réponse de numéro supérieur."""
    sent_at = dict(sent)
    rtt, order = {}, []
    for seq, at in received:
        if seq in sent_at and seq not in rtt:
            rtt[seq] = round((at - sent_at[seq]) * 1000.0, 3)
            order.append(seq)
    out = {"LOSS_PCT": round(100.0 * (len(sent) - len(rtt)) / len(sent), 1) if sent else 100.0}
    if not rtt:
        return out
    values = [rtt[s] for s in sorted(rtt)]
    out.update(RTT_MS=round(statistics.fmean(values), 3), RTT_MIN_MS=min(values), RTT_MAX_MS=max(values),
               JITTER_MS=round(statistics.fmean([abs(b - a) for a, b in zip(values, values[1:])]), 3)
               if len(values) > 1 else 0.0)
    late, highest = 0, -1
    for seq in order:
        if seq < highest:
            late += 1
        highest = max(highest, seq)
    out["REORDER_PCT"] = round(100.0 * late / len(order), 2)
    return out


# ------------------------------------------------------------------------------------------------ STUN

STUN_COOKIE = 0x2112A442


def stun_request(tid):
    """Binding Request (RFC 5389) sans attribut : 20 octets."""
    return struct.pack("!HHI", 0x0001, 0, STUN_COOKIE) + tid


def stun_parse(data, tid):
    """{"type", "mapped": "ip:port" ou None} d'une réponse STUN à la transaction tid ; None sinon."""
    if len(data) < 20 or struct.unpack("!I", data[4:8])[0] != STUN_COOKIE or data[8:20] != tid:
        return None
    mtype, length = struct.unpack("!HH", data[:4])
    mapped, offset, end = None, 20, min(20 + length, len(data))
    while offset + 4 <= end:
        atype, alen = struct.unpack("!HH", data[offset:offset + 4])
        value = data[offset + 4:offset + 4 + alen]
        if atype in (0x0020, 0x0001) and len(value) >= 8 and value[1] == 1:
            port = struct.unpack("!H", value[2:4])[0]
            ip = value[4:8]
            if atype == 0x0020:
                port ^= STUN_COOKIE >> 16
                ip = bytes(a ^ b for a, b in zip(ip, struct.pack("!I", STUN_COOKIE)))
            if atype == 0x0020 or mapped is None:
                mapped = f"{socket.inet_ntoa(ip)}:{port}"
        offset += 4 + alen + (-alen % 4)
    return {"type": mtype, "mapped": mapped}


PORT_WAIT_S = 5.0           # STUN : attente d'un port source fixe tenu par une autre instance


@_never_raises
def run_stun(params, deadline_s):
    p = _with_defaults("STUN", params)
    count, spacing = int(p["COUNT"]), int(p["SPACING_MS"]) / 1000.0
    timeout, host = int(p["TIMEOUT_MS"]) / 1000.0, p["HOST"]
    try:
        address = _resolve(host, int(p["PORT"]), deadline_s, kind=socket.SOCK_DGRAM)
    except Exception as exc:  # noqa: BLE001
        return {"FAILED": 1, "LOSS_PCT": 100.0}, {"error": describe(exc, host)}
    detail = {"relay_ip": address[0]}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # Port source fixe occupé : souvent une autre instance synchronisée sur le même port, partie au même instant ;
        # on attend qu'elle le libère (PORT_WAIT_S au plus, en gardant de quoi faire la rafale avant l'échéance)
        source, waited_from = int(p.get("SOURCE_PORT") or 0), time.monotonic()
        give_up = min(waited_from + PORT_WAIT_S, deadline_s - count * spacing - timeout)
        while True:
            try:
                s.bind(("0.0.0.0", source))
                break
            except OSError:
                if not source or time.monotonic() + 0.05 > give_up:
                    return {"FAILED": 1, "LOSS_PCT": 100.0}, dict(detail, error=f"Source port {source} in use")
                time.sleep(0.05)
        if time.monotonic() - waited_from >= 0.05:
            detail["source_port_wait_ms"] = _ms(time.monotonic() - waited_from)
        if int(p.get("DSCP") or 0):
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(p["DSCP"]) << 2)
            except OSError:
                detail["note"] = "DSCP not applied by this system"
        tids, sent, received = {}, [], []

        def listen(until):
            while True:
                wait = min(until, deadline_s) - time.monotonic()
                if wait <= 0:
                    return
                ready, _, _ = select.select([s], [], [], wait)
                if not ready:
                    return
                try:
                    data, sender = s.recvfrom(2048)
                except OSError:
                    continue
                seq = tids.get(data[8:20])
                parsed = stun_parse(data, data[8:20]) if seq is not None and sender[0] == address[0] else None
                if parsed is not None:
                    received.append((seq, time.perf_counter()))
                    if parsed["mapped"]:
                        detail["public_ip"] = parsed["mapped"].rsplit(":", 1)[0]
        for i in range(count):
            if time.monotonic() >= deadline_s:
                break
            tid = os.urandom(12)
            tids[tid] = i
            try:
                s.sendto(stun_request(tid), address)
            except OSError as exc:
                detail["error"] = describe(exc, host)
            sent.append((i, time.perf_counter()))
            listen(time.monotonic() + spacing)
        listen(time.monotonic() + timeout)
    fields = train_stats(sent, received)
    fields["FAILED"] = 0 if received else 1
    if not received:
        detail.setdefault("error", f"No answer from {host}:{p['PORT']}")
    return fields, detail


# ------------------------------------------------------------------------------------------------ ping

_WIN_TIME = re.compile(r"([=<])\s*(\d+)\s*ms\b", re.I)


def parse_ping(text, system):
    """RTT de chaque écho, dans l'ordre (None = perdu), depuis la sortie de ping (iputils ou Windows, toute langue)."""
    if system == "windows":
        lines = [line.strip() for line in text.splitlines()]
        try:
            start = next(i for i, line in enumerate(lines) if line)
        except StopIteration:
            return []
        out = []
        for line in lines[start + 1:]:
            if not line:
                break
            m = _WIN_TIME.search(line)
            out.append((0.5 if m.group(1) == "<" else float(m.group(2))) if m else None)
        return out
    m = re.search(r"(\d+) packets transmitted", text)
    if not m:
        return []
    replies = {int(seq): float(ms) for seq, ms in re.findall(r"icmp_seq=(\d+).*?time[=<]([\d.]+) ?ms", text)}
    return [replies.get(i) for i in range(1, int(m.group(1)) + 1)]


def _decode(raw):
    for codec in ("oem", "utf-8"):
        try:
            return raw.decode(codec)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("latin-1")


@_never_raises
def run_ping(params, deadline_s):
    p = _with_defaults("PING", params)
    host = str(p.get("HOST") or "")
    if not st_targets.HOST_RE.match(host):              # jamais une option de ping
        return {"FAILED": 1, "LOSS_PCT": 100.0}, {"error": "Invalid host"}
    count, system = int(p["COUNT"]), platform.system().lower()
    detail = {}
    if system == "windows":
        args = ["ping", "-n", str(count), "-w", str(int(p["TIMEOUT_MS"])), "-l", str(int(p["SIZE"])), host]
        if int(p["SPACING_MS"]) != 1000 or int(p.get("DSCP") or 0):
            detail["note"] = "Windows ping: one echo per second, no DSCP"
    else:
        args = ["ping", "-n", "-c", str(count), "-i", f"{max(int(p['SPACING_MS']), 200) / 1000:g}",
                "-W", str(max(1, math.ceil(int(p["TIMEOUT_MS"]) / 1000))), "-s", str(int(p["SIZE"]))]
        if int(p.get("DSCP") or 0):
            args += ["-Q", str(int(p["DSCP"]) << 2)]
        args.append(host)
    try:
        r = subprocess.run(args, capture_output=True, timeout=_left(deadline_s), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return {"FAILED": 1, "LOSS_PCT": 100.0}, {"error": "Timed out"}
    text = _decode(r.stdout)
    rtts = parse_ping(text, system)
    if not rtts:
        message = (_decode(r.stderr).strip() or text.strip() or f"ping exited with {r.returncode}").splitlines()
        return {"FAILED": 1, "LOSS_PCT": 100.0}, dict(detail, error=(message[0] if message else "ping failed")[:300])
    stats = train_stats([(i, 0.0) for i in range(len(rtts))],
                        [(i, v / 1000.0) for i, v in enumerate(rtts) if v is not None])
    stats.pop("REORDER_PCT", None)
    stats["FAILED"] = 0 if any(v is not None for v in rtts) else 1
    if stats["FAILED"]:
        detail["error"] = f"No reply from {host}"
    return stats, detail


RUNNERS = {"TCP_CONNECT": run_tcp_connect, "HTTP": run_http, "DNS": run_dns, "STUN": run_stun, "PING": run_ping}
