"""labapi : API du serveur du lab avec un jeton temporaire, créé dans le conteneur et toujours révoqué."""
import io
import json
import subprocess

import pytest

from lablib import labapi


def fake_exec(monkeypatch, create_codes):
    """create_codes : codes de sortie successifs du script de création (0 = créé, 9 = existe déjà)."""
    calls, codes = [], iter(create_codes)

    def exec_(service, cmd, check=True, timeout=60):
        action = cmd[-2]
        calls.append((service, action))
        code = next(codes) if action == "create" else 0
        return subprocess.CompletedProcess(cmd, code, "secret-value\n" if code == 0 and action == "create" else "", "")

    monkeypatch.setattr(labapi.docker, "exec_", exec_)
    return calls


def test_temporary_token_revoked_on_exception(monkeypatch):
    calls = fake_exec(monkeypatch, [0])
    with pytest.raises(RuntimeError, match="boum"):
        with labapi.temporary_token("t1") as token:
            assert token == "secret-value"
            raise RuntimeError("boum")
    assert calls == [("server", "create"), ("server", "revoke")]


def test_temporary_token_replaces_a_leftover(monkeypatch):
    calls = fake_exec(monkeypatch, [9, 0])
    with labapi.temporary_token("t1") as token:
        assert token == "secret-value"
    assert calls == [("server", "create"), ("server", "revoke"), ("server", "create"), ("server", "revoke")]


def test_api_sends_bearer_and_json(monkeypatch):
    seen = {}

    def urlopen(req, timeout, context):
        seen.update(url=req.full_url, auth=req.get_header("Authorization"), method=req.get_method(),
                    body=json.loads(req.data), ctype=req.get_header("Content-type"))
        return io.BytesIO(b'{"ok": true}')

    monkeypatch.setattr(labapi.urllib.request, "urlopen", urlopen)
    api = labapi.Api("tok", base="https://127.0.0.1:18080")
    assert api.post("/api/v1/updates", {"CLIENTS": ["W11_LAB"]}) == {"ok": True}
    assert seen == {"url": "https://127.0.0.1:18080/api/v1/updates", "auth": "Bearer tok", "method": "POST",
                    "body": {"CLIENTS": ["W11_LAB"]}, "ctype": "application/json"}


def test_failed_revocation_is_reported(monkeypatch, capsys):
    # relecture finale : un jeton admin resté actif sur le serveur du lab passait sans un mot
    def exec_(service, cmd, check=True, timeout=60):
        if cmd[-2] == "create":
            return subprocess.CompletedProcess(cmd, 0, "secret-value\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "base verrouillée")
    monkeypatch.setattr(labapi.docker, "exec_", exec_)
    with labapi.temporary_token("t1"):
        pass
    err = capsys.readouterr().err
    assert "t1" in err and "non révoqué" in err and "secret-value" not in err
