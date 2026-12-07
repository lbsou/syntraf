"""Authentification de l'interface et de l'API (lib/webui/st_auth.py) : comptes, jetons d'API,
contrôle d'accès, protection CSRF, limitation des échecs, en-têtes de sécurité.
Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib.webui import st_auth
    from test_webui_api import env  # noqa: F401 - fixture réutilisée
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

PASSWORD = "correct horse battery staple"


# ---------------------------------------------------------------------------------- comptes et jetons

def test_passwords_are_hashed_and_checked(tmp_path):
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    store.add_user("admin", PASSWORD)
    raw = (tmp_path / "access.json").read_text()
    assert PASSWORD not in raw
    assert store.check_password("admin", PASSWORD) and not store.check_password("admin", "wrong password!")
    assert not store.check_password("nobody", PASSWORD)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(tmp_path / "access.json").st_mode) == 0o600


def test_short_passwords_and_bad_names_are_refused(tmp_path):
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    with pytest.raises(st_auth.AccessError):
        store.add_user("admin", "short")
    with pytest.raises(st_auth.AccessError):
        store.add_user("bad name!", PASSWORD)


def test_the_last_user_cannot_be_deleted(tmp_path):
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    store.add_user("admin", PASSWORD)
    with pytest.raises(st_auth.AccessError):
        store.delete_user("admin")


def test_api_tokens_are_shown_once_and_stored_hashed(tmp_path):
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    value = store.create_token("grafana")
    assert value not in (tmp_path / "access.json").read_text()
    assert store.check_token(value) == "grafana" and store.check_token("nope") is None
    store.revoke_token("grafana")
    assert store.check_token(value) is None


def test_bootstrap_creates_one_admin_and_writes_its_password_to_a_private_file(tmp_path, monkeypatch):
    monkeypatch.delenv("SYNTRAF_ADMIN_PASSWORD", raising=False)
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    secret_file = st_auth.bootstrap(store, str(tmp_path / "config.toml"))
    password = Path(secret_file).read_text().strip()
    assert store.check_password("admin", password)
    assert st_auth.bootstrap(store, str(tmp_path / "config.toml")) is None  # une seule fois


def test_bootstrap_can_take_the_password_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SYNTRAF_ADMIN_PASSWORD", PASSWORD)
    store = st_auth.AccessStore(str(tmp_path / "access.json"))
    assert st_auth.bootstrap(store, str(tmp_path / "config.toml")) is None
    assert store.check_password("admin", PASSWORD)


# ---------------------------------------------------------------------------------- application

@pytest.fixture
def app_env(monkeypatch, request):
    monkeypatch.setenv("SYNTRAF_ADMIN_PASSWORD", PASSWORD)  # avant la création de l'application (premier compte)
    return request.getfixturevalue("env")


def login(client, password=PASSWORD, origin=None):
    headers = {"Origin": origin} if origin else {}
    return client.post("/login", data={"username": "admin", "password": password}, headers=headers)


def test_everything_needs_authentication_except_health_and_login(app_env):
    c = app_env["client"].application.test_client()
    assert c.get("/healthz").status_code in (200, 503)
    assert c.get("/login").status_code == 200
    assert c.get("/api/v1/mesh-groups").status_code == 401
    assert c.post("/api/v1/server/restart").status_code == 401
    assert c.post("/api/v1/config/tokens/T1/reveal").status_code == 401
    assert c.get("/metrics").status_code == 401
    r = c.get("/home.html")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_a_session_unlocks_the_api_but_writes_need_the_custom_header(app_env):
    c = app_env["client"].application.test_client()
    assert login(c).status_code == 302
    assert c.get("/api/v1/mesh-groups").status_code == 200
    # écriture sans l'en-tête de l'interface : refusée (un autre site ne peut pas l'ajouter sans pré-vol CORS)
    assert c.post("/api/v1/server/restart").status_code == 403
    r = c.put("/api/v1/mesh-groups/GROUP1?dry_run=1", json={"BANDWIDTH": "120K", "DSCP": "0", "PACKET_SIZE": "218",
                                                             "INTERVAL": "1"}, headers={"X-Requested-With": "syntraf"})
    assert r.status_code == 200


def test_mesh_group_members_set_through_the_api_must_be_declared(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    r = c.put("/api/v1/mesh-groups/GROUP1?dry_run=1", json={"BANDWIDTH": "120K", "DSCP": "0", "PACKET_SIZE": "218",
                                                             "INTERVAL": "1", "MEMBER_UIDS": ["NOPE"]},
              headers={"X-Requested-With": "syntraf"})
    assert r.status_code == 400
    assert r.get_json()["error"]["fields"] == {"MEMBER_UIDS": "Declared clients only"}


def test_a_write_from_another_origin_is_refused(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    r = c.put("/api/v1/mesh-groups/GROUP1?dry_run=1", json={"BANDWIDTH": "120K"},
              headers={"X-Requested-With": "syntraf", "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_form_bodies_are_no_longer_accepted_by_the_api(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    r = c.post("/api/v1/config/tokens", data={"NAME": "FORMTOKEN"}, headers={"X-Requested-With": "syntraf"})
    assert r.status_code == 400  # le corps de formulaire est ignoré : NAME manquant


def test_a_bearer_token_works_without_session_and_without_the_custom_header(app_env):
    app = app_env["client"].application
    store = st_auth.store_of(app)
    value = store.create_token("ci")
    c = app.test_client()
    h = {"Authorization": f"Bearer {value}"}
    assert c.get("/api/v1/mesh-groups", headers=h).status_code == 200
    assert c.put("/api/v1/mesh-groups/GROUP1?dry_run=1", json={"BANDWIDTH": "120K", "DSCP": "0",
                                                               "PACKET_SIZE": "218", "INTERVAL": "1"},
                 headers=h).status_code == 200
    assert c.get("/api/v1/mesh-groups", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_repeated_login_failures_are_slowed_down(app_env):
    c = app_env["client"].application.test_client()
    codes = [login(c, password="wrong password!!").status_code for _ in range(st_auth.MAX_FAILURES + 1)]
    assert codes[-1] == 429
    assert login(c).status_code == 429  # même le bon mot de passe, le temps du blocage


def test_audit_names_the_user(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    c.put("/api/v1/mesh-groups/GROUP1", json={"BANDWIDTH": "120K", "DSCP": "0", "PACKET_SIZE": "218",
                                             "INTERVAL": "1"}, headers={"X-Requested-With": "syntraf"})
    entry = c.get("/api/v1/audit?limit=1").json[0]
    assert entry["actor"].startswith("admin")


def test_security_headers_are_set(app_env):
    r = app_env["client"].application.test_client().get("/login")
    # cadre : la même origine seulement (fenêtres d'édition ouvertes par-dessus la carte en direct), aucun autre site
    assert r.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'self'" in r.headers["Content-Security-Policy"]


def test_session_cookie_is_http_only_and_same_site(app_env):
    c = app_env["client"].application.test_client()
    r = login(c)
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_users_and_tokens_are_managed_through_the_api(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    h = {"X-Requested-With": "syntraf"}
    assert c.post("/api/v1/auth/users", json={"NAME": "alice", "PASSWORD": PASSWORD}, headers=h).status_code == 200
    assert [u["NAME"] for u in c.get("/api/v1/auth/users").json] == ["admin", "alice"]
    r = c.post("/api/v1/auth/tokens", json={"NAME": "grafana"}, headers=h)
    assert r.status_code == 200 and len(r.json["value"]) > 30
    assert "value" not in str(c.get("/api/v1/auth/tokens").json)
    assert c.delete("/api/v1/auth/users/alice", headers=h).status_code == 200


# ----------------------------------------------------------------------------- accès en lecture seule

def test_tokens_have_a_scope_and_users_a_role(tmp_path):
    s = st_auth.AccessStore(str(tmp_path / "access.json"))
    s.add_user("admin", PASSWORD)
    s.add_user("viewer", PASSWORD, role="read")
    assert {u["NAME"]: u["ROLE"] for u in s.users()} == {"admin": "admin", "viewer": "read"}
    assert s.role("viewer") == "read" and s.role("admin") == "admin" and s.role("nobody") is None
    s.create_token("ci")
    s.create_token("grafana", scope="read")
    assert {t["NAME"]: t["SCOPE"] for t in s.tokens()} == {"ci": "admin", "grafana": "read"}
    assert s.token_scope("grafana") == "read"
    with pytest.raises(st_auth.AccessError):
        s.add_user("x", PASSWORD, role="god")
    with pytest.raises(st_auth.AccessError):
        s.create_token("y", scope="write")


def test_an_existing_token_or_user_without_scope_keeps_full_access(tmp_path):
    import json
    path = tmp_path / "access.json"
    s = st_auth.AccessStore(str(path))
    s.add_user("admin", PASSWORD)
    s.create_token("old")
    data = json.loads(path.read_text())
    data["users"]["admin"].pop("role", None)
    data["tokens"]["old"].pop("scope", None)
    path.write_text(json.dumps(data))
    assert s.role("admin") == "admin" and s.token_scope("old") == "admin"


def test_the_last_admin_cannot_be_demoted_or_deleted(tmp_path):
    s = st_auth.AccessStore(str(tmp_path / "access.json"))
    s.add_user("admin", PASSWORD)
    s.add_user("viewer", PASSWORD, role="read")
    with pytest.raises(st_auth.AccessError):
        s.set_role("admin", "read")
    with pytest.raises(st_auth.AccessError):
        s.delete_user("admin")
    s.set_role("viewer", "admin")
    s.set_role("admin", "read")
    assert s.role("admin") == "read"


def _concrete(rule):
    """URL d'une règle Flask, chaque paramètre remplacé par une valeur quelconque."""
    import re
    return re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", "X1", rule.rule)


def test_a_read_token_gets_403_on_every_change_and_cannot_reveal_a_token(app_env):
    app = app_env["client"].application
    value = st_auth.store_of(app).create_token("viewer", scope="read")
    c = app.test_client()
    h = {"Authorization": f"Bearer {value}"}
    assert c.get("/api/v1/mesh-groups", headers=h).status_code == 200
    assert c.get("/api/v1/status", headers=h).status_code == 200
    assert c.get("/api/v1/config/clients", headers=h).status_code == 200
    checked = 0
    for rule in app.url_map.iter_rules():
        for method in sorted((rule.methods or set()) - {"GET", "HEAD", "OPTIONS"}):
            if rule.rule in ("/login", "/logout"):
                continue
            r = c.open(_concrete(rule), method=method, json={}, headers=h)
            assert r.status_code == 403, f"{method} {rule.rule} -> {r.status_code}"
            checked += 1
    assert checked > 50
    assert c.post("/api/v1/config/tokens/T1/reveal", headers=h).status_code == 403
    assert c.get("/api/v1/auth/tokens", headers=h).status_code == 403
    assert c.get("/api/v1/auth/users", headers=h).status_code == 403
    assert c.get("/api/v1/auth/me", headers=h).json["read_only"] is True


def test_a_read_only_user_reads_changes_only_their_password_and_is_named_in_the_audit(app_env):
    app = app_env["client"].application
    st_auth.store_of(app).add_user("viewer", PASSWORD, role="read")
    c = app.test_client()
    c.post("/login", data={"username": "viewer", "password": PASSWORD})
    h = {"X-Requested-With": "syntraf"}
    assert c.get("/api/v1/mesh-groups").status_code == 200
    assert c.get("/home.html").status_code == 200
    me = c.get("/api/v1/auth/me").json
    assert me["user"] == "viewer" and me["role"] == "read" and me["read_only"] is True
    r = c.put("/api/v1/mesh-groups/GROUP1?dry_run=1", json={"BANDWIDTH": "120K"}, headers=h)
    assert r.status_code == 403 and "Read-only" in r.json["error"]["message"]
    assert c.put("/api/v1/auth/users/admin", json={"PASSWORD": PASSWORD + "x"}, headers=h).status_code == 403
    assert c.put("/api/v1/auth/users/viewer", json={"ROLE": "admin"}, headers=h).status_code == 403
    assert c.put("/api/v1/auth/users/viewer", json={"PASSWORD": PASSWORD + "y"}, headers=h).status_code == 200
    assert c.post("/logout", headers=h).status_code == 200


def test_an_admin_sets_roles_and_token_scopes_through_the_api(app_env):
    c = app_env["client"].application.test_client()
    login(c)
    h = {"X-Requested-With": "syntraf"}
    assert c.post("/api/v1/auth/users", json={"NAME": "bob", "PASSWORD": PASSWORD, "ROLE": "read"},
                  headers=h).status_code == 200
    assert {u["NAME"]: u["ROLE"] for u in c.get("/api/v1/auth/users").json}["bob"] == "read"
    assert c.put("/api/v1/auth/users/bob", json={"ROLE": "admin"}, headers=h).status_code == 200
    assert {u["NAME"]: u["ROLE"] for u in c.get("/api/v1/auth/users").json}["bob"] == "admin"
    assert c.put("/api/v1/auth/users/bob", json={"ROLE": "boss"}, headers=h).status_code == 400
    r = c.post("/api/v1/auth/tokens", json={"NAME": "dash", "SCOPE": "read"}, headers=h)
    assert r.status_code == 200
    assert {t["NAME"]: t["SCOPE"] for t in c.get("/api/v1/auth/tokens").json}["dash"] == "read"
    assert c.get("/api/v1/auth/me").json["read_only"] is False
