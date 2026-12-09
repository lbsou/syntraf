"""B308 : la fiche d'une sonde ne passe à CONNECTED qu'une fois toute sa session recopiée (st_mesh.adopt_session_fields).
Constaté dans le lab (HERALD) : au redémarrage du serveur, la première sonde reconnectée était CONNECTED sans types de
cibles le temps d'écrire sa release sur disque (st_release_memory) ; st_targets_server._cleanup la prenait pour une
sonde trop ancienne et refermait ses alertes de cibles, qui se rouvraient deux minutes plus tard (deux courriels)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
pytest.importorskip("lib.st_process_and_thread")  # charge st_mesh dans l'ordre du serveur (image du lab)
from lib import st_mesh  # noqa: E402


class Recorder:
    client_uid, release_id, update_status = "P1", None, None

    def __init__(self):
        object.__setattr__(self, "order", [])

    def __setattr__(self, name, value):
        self.order.append((name, value))
        object.__setattr__(self, name, value)


class Session:
    status, bool_dynamic_client, status_since, status_explanation = "CONNECTED", False, "t", "AUTHENTICATION SUCCESSFUL"
    clock_skew_in_seconds, syntraf_version, public_key, public_key_sha256 = 0, "0.45", "k", "h"
    release_id, update_failed, capabilities, target_types, platform = "r1", None, {"TARGETS"}, ["PING"], "linux-x86_64"


def test_status_is_set_last(monkeypatch, tmp_path):
    from lib import st_release_memory
    seen = []

    class Memory:
        def remember(self, uid, release):
            seen.append(getattr(known, "status", None))
    monkeypatch.setattr(st_release_memory, "memory", lambda: Memory())
    known = Recorder()
    st_mesh.adopt_session_fields(known, Session())
    names = [n for n, _ in known.order]
    assert seen == [None]                                   # pas encore CONNECTED pendant l'écriture sur disque
    assert names.index("status") > max(names.index(n) for n in ("capabilities", "target_types", "platform"))
    assert known.status == "CONNECTED"


def test_the_new_session_owns_the_record_before_it_becomes_connected():
    """Audit 5 (P4, antérieur) : une ancienne session qui finit pendant la reconnexion ne remet pas DISCONNECTED une
    fiche que la nouvelle vient de passer à CONNECTED : la fiche change de propriétaire d'abord, et l'ancienne
    session revérifie qu'elle est toujours la sienne juste avant d'écrire."""
    source = (Path(__file__).resolve().parents[2] / "lib" / "st_mesh.py").read_text(encoding="utf-8")
    assert source.index("known.session = session") < source.index("    adopt_session_fields(known, obj)")
    end = source[source.index("# Updating the status"):][:400]
    assert "session_is_current(obj, session)" in end
