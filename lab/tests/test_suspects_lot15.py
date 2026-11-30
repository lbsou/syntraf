"""Lot 15 : suspects S001, S002, S003, S005, S006, S007 reproduits un par un.

Les courses sont forcées de façon déterministe : une liste ou un dictionnaire « piégé » lance l'autre fil au point exact
où l'entrelacement fait mal (aucun sleep aléatoire). Dans le code corrigé, le verrou de lib/st_cc_commands.py retient
l'autre fil jusqu'à la fin de l'opération en cours (le test lui laisse 0,3 s, puis le laisse finir).

- S002 : _commit (NEWCONFIG) et rename_client modifiaient la file d'une sonde pendant que sa session la dépile ;
- S001 : next_command, ForgetScheduler, création de file dans st_home_bp : vérification puis action non atomiques ;
- S005 : dernières mesures perdues à la relance d'un iperf3, IPERF3_PASSWORD laissé dans os.environ ;
- S006 : validate_uid acceptait un saut de ligne final ;
- S007 : lecture sans échéance globale, UPDATE avec SIZE illisible, NOK persistant renvoyé chaque seconde ;
- S003 : at= négatif géant transmis à VictoriaMetrics.
"""
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_cc_commands as cc
    from lib import st_iperf, st_mesh, st_process_and_thread as pt
    from lib import st_mesh_group_ops as ops
    from lib.st_conf_validation import generate_client_config_mesh, validate_group, validate_uid
    from lib.st_sockutil import ProtocolViolation
    from test_probe_watchdog import (fake, workers, make_config, start_event, interval_event, wait_for,  # noqa: F401
                                     st_obj_process_n_thread)
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

GRACE_S = 0.3  # temps laissé à l'autre fil : s'il n'est pas retenu par le verrou, il a fini bien avant


class Hook:
    """Lance `fn` dans un autre fil une seule fois, au moment où le conteneur piégé le demande."""

    def __init__(self):
        self.fn = None
        self.thread = None

    def arm(self, fn):
        self.fn = fn

    def fire(self):
        fn, self.fn = self.fn, None
        if fn is None:
            return
        self.thread = threading.Thread(target=fn, daemon=True)
        self.thread.start()
        self.thread.join(GRACE_S)  # code non protégé : l'autre fil a déjà fini ; protégé : il attend le verrou

    def finish(self):
        if self.thread is not None:
            self.thread.join(10)
            assert not self.thread.is_alive()


class HookList(list):
    def __init__(self, items, hook, on):
        super().__init__(items)
        self.hook, self.on = hook, on

    def __bool__(self):
        answer = len(self) > 0  # la réponse est donnée avant que l'autre fil ne passe
        if self.on == "bool":
            self.hook.fire()
        return answer

    def __iter__(self):
        yield from list.__iter__(self)
        if self.on == "iter":  # la liste vient d'être lue en entier
            self.hook.fire()


class HookDict(dict):
    def __init__(self, hook, on, *args):
        super().__init__(*args)
        self.hook, self.on = hook, on

    def get(self, key, default=None):
        value = super().get(key, default)
        if "get" in self.on:
            self.hook.fire()
        return value

    def __contains__(self, key):
        answer = super().__contains__(key)  # la réponse est donnée avant que l'autre fil ne passe
        if "contains" in self.on:
            self.hook.fire()
        return answer

    def setdefault(self, key, default=None):
        if "setdefault" in self.on:
            self.hook.fire()
        return super().setdefault(key, default)


# ------------------------------------------------------------------------------------------------------- S002
class FakeClient:
    def __init__(self, status="CONNECTED", capabilities=()):
        self.status, self.capabilities = status, capabilities


def make_state(tmp_path, clients):
    cfg = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": "15000-15100", "TOKEN": {"site": "shared"}}, "GLOBAL": {},
           "MESH_GROUP": [{"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}],
           "SERVER_CLIENT": [{"UID": u, "IP_ADDRESS": ip, "MESH_GROUP_UID_LIST": ["GROUP1"]}
                             for u, ip in (("NODE_A", "10.0.0.1"), ("NODE_B", "10.0.0.2"))]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(cfg))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    return {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
            "_dict_by_group_of_generated_tuple_for_map": tuples, "dict_of_clients": clients,
            "dict_of_commands_for_network_clients": {}, "dynamic_uids": set(),
            "history_rename_delay_s": None, "history_sweep_delay_s": 0}


def test_commit_does_not_resurrect_an_action_the_session_just_took(tmp_path):
    """_commit retirait les NEWCONFIG en attente par `queue[:] = [filtre de queue]` : une action dépilée par la session
    entre la lecture et l'écriture revenait dans la file (envoyée deux fois)."""
    state = make_state(tmp_path, {"NODE_A": FakeClient(capabilities=("LIVE_CONFIG",)),
                                  "NODE_B": FakeClient("DISCONNECTED")})
    hook, sent = Hook(), []
    first, stale = {"ACTION": "TCP_TEST", "RUN_ID": "1"}, {"ACTION": "NEWCONFIG"}
    commands = {"NODE_A": HookList([first, stale], hook, "iter")}
    state["dict_of_commands_for_network_clients"] = commands
    hook.arm(lambda: sent.append(cc.next_command(commands, "NODE_A")))
    result = ops.update(state, "GROUP1", {"BANDWIDTH": "120K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"},
                        actor="t")
    hook.finish()
    assert result["reconfigured_clients"] == ["NODE_A"]
    assert sent == [first]
    assert list(commands["NODE_A"]) == [{"ACTION": "NEWCONFIG"}]  # la TCP_TEST n'est plus dans la file


def test_rename_does_not_duplicate_the_action_the_session_is_taking(tmp_path):
    """rename_client déplaçait la file sous le nouveau nom par une copie ; la session qui tenait l'ancienne liste en
    retirait SET_UID, resté dans la copie : envoyé deux fois."""
    state = make_state(tmp_path, {"NODE_A": FakeClient(), "NODE_B": FakeClient("DISCONNECTED")})
    hook, sent = Hook(), []
    queued = {"ACTION": "TCP_TEST", "RUN_ID": "1"}
    commands = HookDict(hook, ("get",), {"NODE_A": [queued]})
    state["dict_of_commands_for_network_clients"] = commands
    hook.arm(lambda: ops.rename_client(state, "NODE_A", {"NEW_UID": "STARLINK"}, actor="t"))
    sent.append(cc.next_command(commands, "NODE_A"))  # la session de NODE_A, en plein AWAITING_COMMAND
    hook.finish()
    left = list(commands.get("STARLINK", []))
    everything = [a for a in sent + left if a is not None]
    assert sorted(a["ACTION"] for a in everything) == ["RECONNECT_CLIENT", "SET_UID", "TCP_TEST"], (sent, left)


# ------------------------------------------------------------------------------------------------------- S001
def test_next_command_survives_a_concurrent_dequeue():
    """next_command testait « file non vide » puis dépilait : une autre session du même client (l'ancienne, pas encore
    morte, et la nouvelle) pouvait vider la file entre les deux : IndexError dans la session."""
    hook, other = Hook(), []
    only = {"ACTION": "RECONNECT_CLIENT"}
    commands = {"NODE_A": HookList([only], hook, "bool")}
    hook.arm(lambda: other.append(cc.next_command(commands, "NODE_A")))
    mine = cc.next_command(commands, "NODE_A")
    hook.finish()
    assert [mine] + other in ([only, None], [None, only])  # une seule des deux sessions la reçoit


def test_forget_scheduler_releases_a_token_only_once_even_when_checked_twice_at_once():
    """should_forget lisait le jeton puis le supprimait : deux contrôles simultanés passaient tous deux le test et le
    second `del` levait KeyError."""
    sched, hook, answers = cc.ForgetScheduler(), Hook(), []
    token = sched.schedule("NODE_A")
    sched._tokens = HookDict(hook, ("get",), sched._tokens)
    hook.arm(lambda: answers.append(sched.should_forget("NODE_A", token)))
    answers.append(sched.should_forget("NODE_A", token))
    hook.finish()
    assert sorted(answers) == [False, True]


def test_forget_scheduler_gives_distinct_tokens():
    """schedule() incrémentait un compteur partagé sans verrou : deux déconnexions simultanées d'un même client
    recevaient le même jeton et oubliaient toutes deux son adresse."""
    class Counter(int):
        def __iadd__(self, other):  # « self._next += 1 » : lecture, pause, écriture
            hook.fire()
            return Counter(int(self) + other)

    sched, hook, tokens = cc.ForgetScheduler(), Hook(), []
    sched._next = Counter(0)
    hook.arm(lambda: tokens.append(sched.schedule("NODE_A")))
    tokens.append(sched.schedule("NODE_A"))
    hook.finish()
    assert len(set(tokens)) == 2


def test_webui_command_queue_creation_does_not_drop_a_concurrent_command():
    """st_home_bp : « si la file n'existe pas, la créer » puis ajouter. Deux requêtes simultanées créaient chacune une
    file, la seconde écrasait la première et sa commande était perdue."""
    try:
        from flask import Flask
        from lib.webui.st_home_bp import st_home_bp
    except ImportError as exc:  # gevent, influxdb_client : l'image du lab les a
        pytest.skip(f"paquets du serveur absents ({exc})")
    app = Flask(__name__)
    app.register_blueprint(st_home_bp)
    hook = Hook()
    commands = HookDict(hook, ("contains", "setdefault"))
    app.config.update(dict_of_clients={"NODE_A": FakeClient()}, dict_of_commands_for_network_clients=commands)

    def post(action):
        return app.test_client().post("/api", data={"ACTION": action, "CLIENT": "NODE_A"}).get_data(as_text=True)

    hook.arm(lambda: post("RESTART_CLIENT"))
    assert post("RECONNECT_CLIENT") == "OK"
    hook.finish()
    assert sorted(a["ACTION"] for a in commands["NODE_A"]) == ["RECONNECT_CLIENT", "RESTART_CLIENT"]


# ------------------------------------------------------------------------------------------------------- S005
def test_last_measurements_of_a_dead_iperf3_are_not_thrown_away(fake, workers, monkeypatch):
    """La relance d'un iperf3 mort vidait sa sortie par communicate() : les dernières mesures, pas encore lues par
    READ_LOG, étaient perdues (à chaque fin de session d'un listener --one-off)."""
    t0 = time.time()
    fake.lines(start_event(t0), interval_event(1.0), interval_event(2.0), interval_event(3.0))
    monkeypatch.setenv("FAKE_AFTER", "die")
    monkeypatch.setenv("FAKE_DELAY", "0")
    monkeypatch.setattr(pt, "thread_read_log", lambda *a, **k: None)  # personne ne lit : tout est « non lu »
    config = make_config(fake.path, uid="last")
    sink = {}
    pt.manage_listeners_process(config, workers, sink, None)
    (thr,) = [t for t in workers if t.syntraf_instance_type == "LISTENER"]
    assert wait_for(lambda: thr.subproc.poll() is not None)
    monkeypatch.setattr(pt, "start_iperf3_server", lambda *a, **k: None)  # pas de relance : on regarde la fin
    pt.manage_listeners_process(config, workers, sink, None)
    assert thr not in workers
    assert len(sink) == 3, f"{len(sink)} mesure(s) sur 3 conservée(s)"


def test_iperf3_password_goes_to_the_child_only_not_into_os_environ(fake, workers, monkeypatch):
    """iperf3_client écrivait IPERF3_PASSWORD dans os.environ : tout sous-processus de la sonde (traceroute, tests...)
    en héritait."""
    monkeypatch.setenv("IPERF3_PASSWORD", "x")
    monkeypatch.delenv("IPERF3_PASSWORD")
    fake.lines(start_event(time.time()))
    config = make_config(fake.path, uid="env")
    config["CLIENT"]["IPERF3_PASSWORD"] = "secret-pw"
    seen = {}
    real_popen = subprocess.Popen

    def spy(*args, **kwargs):
        seen.update(kwargs.get("env") or {})
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(st_iperf.subprocess, "Popen", spy)
    obj = st_obj_process_n_thread(subproc=None, name="Kenv", syntraf_instance_type="CONNECTOR", starttime=None,
                                  opposite_side="Senv", group="G", port=15999, bidir_src_port=0, bidir_local_addr="")
    workers.append(obj)
    st_iperf.iperf3_client(config, "Kenv", config["CONNECTORS"]["Kenv"], workers)
    assert seen.get("IPERF3_PASSWORD") == "secret-pw"
    assert "IPERF3_PASSWORD" not in os.environ


# ------------------------------------------------------------------------------------------------------- S006
@pytest.mark.parametrize("uid", ["ABCD\n", "ABCD\n\n", "AB CD", "ABC", "A" * 51, ""])
def test_validate_uid_rejects_a_trailing_newline_and_other_bad_names(uid):
    """« $ » accepte un saut de ligne final (comme SAFE_UID_RE avant B048) : un nom « NODE\\n » entrait dans la
    configuration, les chemins et les étiquettes."""
    assert validate_uid(uid) is False


@pytest.mark.parametrize("uid", ["ABCD", "node_1-x", "A" * 50])
def test_validate_uid_still_accepts_good_names(uid):
    assert validate_uid(uid) is True


# ------------------------------------------------------------------------------------------------------- S007
def test_a_server_trickling_bytes_cannot_hold_the_probe_for_ever(monkeypatch):
    """Les lectures de la sonde n'avaient que l'échéance par recv() (15 s) : un serveur envoyant un octet de temps en
    temps la gardait indéfiniment sur un seul message."""
    monkeypatch.setattr(st_mesh, "CLIENT_MESSAGE_DEADLINE_S", 0.5, raising=False)
    # la taille annoncée prolonge l'échéance de taille / débit minimal (lot 17) : ici 10 octets/s envoyés pour 1000 annoncés
    monkeypatch.setattr(st_mesh, "CLIENT_MIN_RATE_BYTES_S", 10_000, raising=False)
    server, probe = socket.socketpair()
    probe.settimeout(1.0)
    stop = threading.Event()

    def trickle():
        server.sendall(b"\x00\x00\x03\xe8")  # annonce 1000 octets
        for _ in range(15):
            if stop.is_set():
                return
            server.sendall(b"x")
            time.sleep(0.1)

    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        with pytest.raises(ProtocolViolation):
            st_mesh.client_awaiting_command(probe)
        assert time.monotonic() - started < 1.2
    finally:
        stop.set()
        thread.join(5)
        server.close()
        probe.close()


def test_update_with_an_unreadable_size_is_reported_not_raised(monkeypatch):
    """int(SIZE) était hors de tout try : un SIZE illisible faisait lever ValueError dans la session (connexion
    coupée, aucun compte rendu à la page Mises à jour)."""
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda sckt, payload, command: sent.append((command, payload)))
    message = {"COMMAND": "UPDATE", "PAYLOAD": {"RELEASE": "0.45.99", "SHA256": "0" * 64, "SIZE": "pas un nombre",
                                                "SIGNATURE": "x"}}
    st_mesh.client_command_update({"CLIENT": {}}, object(), message)
    assert [c for c, _ in sent] == ["UPDATE_STATUS"]
    assert sent[0][1]["STATE"] == "FAILED" and sent[0][1]["RELEASE"] == "0.45.99"


def test_a_persistent_nok_is_not_resent_every_second(monkeypatch):
    """Le serveur répond NOK (base d'écriture en panne) : le même lot repartait à chaque tour (1 s) avec une erreur
    journalisée à chaque fois. Recul progressif, borné ; remis à zéro par un OK."""
    now = [1000.0]
    monkeypatch.setattr(st_mesh, "_mono", lambda: now[0], raising=False)
    answers = [{"COMMAND": "ACK", "PAYLOAD": "NOK"}]
    sends = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda sckt, payload, command: sends.append(command))
    monkeypatch.setattr(st_mesh, "sock_rcv", lambda sckt, *a, **k: answers[0])
    config = {"CLIENT": {"SERVER": "s", "SERVER_PORT": 1}}
    retry = config["CLIENT"].setdefault("_METRICS_RETRY", {"delay": 0.0, "until": 0.0})
    queue = {"h1": {"measurement": "SYNTRAF"}}
    send = lambda: st_mesh.client_send_metrics(config, object(), queue)  # noqa: E731
    assert send() is True
    assert sends == ["SAVE_METRIC"]
    for later in (1000.4, 1000.8):  # recul d'une seconde : les tours suivants n'envoient rien
        now[0] = later
        assert send() is True
    assert sends == ["SAVE_METRIC"] and queue == {"h1": {"measurement": "SYNTRAF"}}
    now[0] = 1001.0  # le lot repart ; refusé de nouveau : recul de 2 s
    assert send() is True and len(sends) == 2
    now[0] = 1002.5
    assert send() is True and len(sends) == 2
    now[0] = 1003.0
    assert send() is True and len(sends) == 3
    for _ in range(12):  # le recul est borné
        now[0] = retry["until"]
        assert send() is True
    assert retry["delay"] == st_mesh.METRICS_RETRY_MAX_S == 60
    answers[0] = {"COMMAND": "ACK", "PAYLOAD": "OK"}  # la base est revenue
    now[0] = retry["until"]
    assert send() is True
    assert queue == {}
    queue["h2"] = {"measurement": "SYNTRAF"}
    count = len(sends)
    assert send() is True  # plus de recul après un OK
    assert len(sends) == count + 1


# ------------------------------------------------------------------------------------------------------- S003
@pytest.mark.parametrize("at", ["-1e18", "-99999999999999999999", -1, "-1"])
def test_replay_refuses_a_negative_instant(at):
    """at= négatif géant passait tel quel à VictoriaMetrics (requête sans fin utile, ou refus brouillon)."""
    with pytest.raises(ops.OpError) as err:
        ops._replay_instant(at)
    assert err.value.status == 400


def test_live_topology_refuses_a_negative_instant_before_any_database_access(tmp_path):
    state = make_state(tmp_path, {})
    with pytest.raises(ops.OpError) as err:
        ops.live_topology(state, at="-99999999999999999999")
    assert err.value.status == 400


def test_replay_still_accepts_a_past_instant():
    assert ops._replay_instant("1700000000.7") == 1700000000
    assert ops._replay_instant(0) == 0
