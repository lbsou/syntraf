"""Écriture des mesures d'une sonde vers les bases de données du serveur.

Avant : les bases étaient écrites l'une après l'autre, chacune avec son délai HTTP (10 s). Deux bases lentes faisaient
20 s, plus que le délai du canal de contrôle (15 s) : la sonde coupait la session et renvoyait tout. Une base OFFLINE
était de plus réinterrogée, avec son délai plein, à chaque message.

Maintenant :
- les bases sont écrites en parallèle (la durée est celle de la plus lente, pas la somme) ;
- une échéance globale par message (WRITE_BUDGET_S, sous le délai du canal) : une base qui n'a pas répondu à temps compte
  comme une erreur, et son écriture, qui se termine dans son fil, ne retient plus la réponse ;
- une base OFFLINE n'est réessayée qu'au bout de OFFLINE_RETRY_S (l'essai tient lieu de contrôle de santé) ; entre deux
  essais elle compte comme une erreur, sans appel.

Le résultat est la liste des réponses « OK » / « ERROR », dans l'ordre des bases : l'appelant n'acquitte (« OK ») que si
une base a vraiment écrit, la sonde ne retire donc ses mesures qu'après une écriture réelle. Protocole inchangé.

Module sans dépendance externe.
"""
import logging
import threading
import time

log = logging.getLogger("syntraf." + __name__)

# Sous CONTROL_CHANNEL_TIMEOUT (15 s) : la réponse part avant que la sonde ne coupe
WRITE_BUDGET_S = 12.0
OFFLINE_RETRY_S = 20.0

_STATE_LOCK = threading.Lock()


def _now():
    return time.monotonic()


def _state(conn):
    """État d'écriture propre à une connexion (dernier essai, écriture en cours), rangé sur l'objet."""
    with _STATE_LOCK:
        state = getattr(conn, "_st_write_state", None)
        if state is None:
            state = {"last_try": None, "thread": None, "thread_started": None}
            try:
                conn._st_write_state = state
            except AttributeError:  # objet sans __dict__ : pas de mémoire entre les messages
                pass
        return state


def _uid(conn):
    try:
        return conn.get_Database_UID()
    except Exception:  # noqa: BLE001
        return getattr(conn, "DB_UID", "?")


def _skipped(conn, state, now):
    """Base à ne pas interroger maintenant : écriture précédente BLOQUÉE (toujours en cours au-delà de l'échéance), ou
    OFFLINE depuis peu d'essais. Une écriture simplement en cours (une autre sonde au même moment) ne fait rien sauter :
    l'état est partagé par toutes les sessions."""
    thread = state["thread"]
    begun = state.get("thread_started")
    if thread is not None and thread.is_alive() and begun is not None and now - begun > WRITE_BUDGET_S:
        return "PREVIOUS WRITE STILL BLOCKED"
    last = state["last_try"]
    if getattr(conn, "status", None) == "OFFLINE" and last is not None and now - last < OFFLINE_RETRY_S:
        return f"OFFLINE, NEXT TRY IN {OFFLINE_RETRY_S - (now - last):.0f} S"
    return None


def write_to_databases(conn_db, payload, address, client_uid):
    results = ["ERROR"] * len(conn_db)
    started = _now()
    attempts = []  # (index, conn, state)
    for i, conn in enumerate(conn_db):
        state = _state(conn)
        why = _skipped(conn, state, started)
        if why:
            log.debug(f"DATABASE '{_uid(conn)}' NOT WRITTEN FOR {client_uid}: {why}")
            continue
        state["last_try"] = started
        attempts.append((i, conn, state))

    def write(i, conn):
        try:
            results[i] = conn.save_metrics_to_database_with_buffer(payload, address, client_uid)
        except Exception as exc:  # noqa: BLE001 - une base défaillante n'empêche pas les autres
            log.error(f"DATABASE '{_uid(conn)}': WRITE FROM {client_uid} FAILED: {type(exc).__name__}:{exc}")
            results[i] = "ERROR"

    if len(attempts) == 1:  # une seule base : dans ce fil, bornée par le délai de son propre protocole
        write(attempts[0][0], attempts[0][1])
        return list(results)

    threads = []
    for i, conn, state in attempts:
        t = threading.Thread(target=write, args=(i, conn), name=f"DB_WRITE:{_uid(conn)}", daemon=True)
        state["thread"], state["thread_started"] = t, started
        t.start()
        threads.append((t, conn))
    deadline = started + WRITE_BUDGET_S
    for t, conn in threads:
        t.join(max(0.0, deadline - _now()))
        if t.is_alive():
            log.warning(f"DATABASE '{_uid(conn)}' DID NOT ANSWER WITHIN {WRITE_BUDGET_S:.0f} S: "
                        f"THE WRITE FROM {client_uid} IS NOT CONFIRMED")
    return list(results)  # copie : une écriture tardive ne change plus ce que l'appelant a lu
