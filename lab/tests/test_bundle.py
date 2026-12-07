"""Paquet de diagnostic (lib/st_bundle.py) : un seul téléchargement à remettre à quelqu'un d'autre sans lui donner
d'accès : configuration sans secrets, état, adresses, accessibilité, diagnostic, alertes, derniers journaux."""
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_bundle as sb  # noqa: E402

try:
    from test_webui_api import env  # noqa: F401,E402 - fixture du serveur de test
except (ImportError, SystemExit, pytest.skip.Exception):
    pass

SECRET = "s3cr3t-Value-0123456789abcdef"


def test_secrets_are_masked_in_the_configuration():
    toml = (f'[SERVER]\nSERVER = "10.0.0.1"\nTOKEN_DEFAULT = "{SECRET}"\n[SERVER.TOKEN]\nSITE_A = "{SECRET}"\n'
            f'[[SERVER_CLIENT]]\nUID = "A"\nIPERF3_PASSWORD = "{SECRET}"\nRSA_KEY = """-----BEGIN RSA PRIVATE KEY-----\n'
            f'{SECRET}\n-----END RSA PRIVATE KEY-----"""\n')
    out = sb.redact_config(toml)
    assert SECRET not in out
    assert 'SERVER = "10.0.0.1"' in out and 'UID = "A"' in out


@pytest.mark.parametrize("line", [
    f"2026-12-06 10:00:00 - WARNING - x - TOKEN={SECRET}",
    f"Authorization: Bearer {SECRET}",
    f"password: {SECRET}",
    f'"IPERF3_PASSWORD": "{SECRET}"',
    f"'TOKEN': '{SECRET}'",
    "-----BEGIN PRIVATE KEY-----",
])
def test_secrets_are_masked_in_the_logs(line):
    out = sb.redact_log(line + "\n")
    assert SECRET not in out and "BEGIN PRIVATE KEY" not in out


def test_a_log_line_without_a_secret_is_kept():
    line = "2026-12-06 10:00:00 - INFO - st_mesh - LAB_C3 CONNECTED FROM 172.30.0.33\n"
    assert sb.redact_log(line) == line


def test_secrets_are_removed_from_json_records():
    rec = {"id": "1-a", "nonce": "ab" * 16, "testers": {"T": {"result": {"NONCE": "cd" * 16, "udp": {}}}},
           "TOKEN": SECRET, "fine": "yes"}
    out = sb.scrub(rec)
    assert "ab" * 16 not in json.dumps(out) and "cd" * 16 not in json.dumps(out) and SECRET not in json.dumps(out)
    assert out["fine"] == "yes" and out["id"] == "1-a"


def test_the_tail_of_a_log_is_its_last_lines(tmp_path):
    p = tmp_path / "syntraf.log"
    p.write_text("".join(f"line {i}\n" for i in range(5000)), encoding="utf-8")
    tail = sb.tail(str(p), 100)
    assert tail.splitlines()[0] == "line 4900" and tail.splitlines()[-1] == "line 4999"


@pytest.fixture
def api_env(request):
    try:
        import test_webui_api  # noqa: F401
    except (ImportError, SystemExit, pytest.skip.Exception):
        pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)")
    return request.getfixturevalue("env")


def test_the_bundle_of_the_running_server_holds_everything_and_no_secret(api_env):
    import os
    import toml
    from lib import st_log_search
    c = api_env["client"]
    path = Path(api_env["path"])
    disk = toml.loads(path.read_text(encoding="utf-8"))
    disk["SERVER"].setdefault("TOKEN", {})["SITE_X"] = SECRET
    disk["SERVER_CLIENT"][0]["IPERF3_PASSWORD"] = SECRET
    path.write_text(toml.dumps(disk), encoding="utf-8")
    logdir = disk["GLOBAL"]["LOGDIR"]
    os.makedirs(logdir, exist_ok=True)
    with open(os.path.join(logdir, st_log_search.FILENAME), "a", encoding="utf-8") as f:
        f.write(f"2026-12-06 10:00:00,000 - WARNING - st_mesh - (x:1) - TOKEN={SECRET}\n")
        f.write("2026-12-06 10:00:01,000 - INFO - st_mesh - (x:2) - NODE_A CONNECTED\n")
    r = c.get("/api/v1/diagnostic-bundle?client=NODE_A")
    assert r.status_code == 200 and r.mimetype == "application/zip"
    assert "attachment" in r.headers["Content-Disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.data))
    names = set(z.namelist())
    assert {"README.txt", "config.toml", "status.json", "alerts.json", "diagnosis/NODE_A.json",
            "addresses/NODE_A.json", "logs/server.log"} <= names
    for name in names:
        assert SECRET not in z.read(name).decode("utf-8", "replace"), name
    assert "SITE_X" in z.read("config.toml").decode() and "NODE_A CONNECTED" in z.read("logs/server.log").decode()
    assert json.loads(z.read("diagnosis/NODE_A.json"))["uid"] == "NODE_A"
    whole = c.get("/api/v1/diagnostic-bundle")
    assert {"diagnosis/NODE_A.json", "diagnosis/NODE_B.json"} <= set(zipfile.ZipFile(io.BytesIO(whole.data)).namelist())
    assert c.get("/api/v1/diagnostic-bundle?client=NOPE").status_code == 404
