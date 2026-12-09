"""HERALD : interface (page Serveur › Notifications, fiche d'un mesh group)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "lib" / "webui" / "templates"
BASE = (TEMPLATES / "base.html").read_text(encoding="utf-8")
SERVER = (TEMPLATES / "server.html").read_text(encoding="utf-8")
GROUPS = (TEMPLATES / "mesh_group_config.html").read_text(encoding="utf-8")


def section():
    start = SERVER.index('<section class="st-card" id="notifications" data-sub="notifications"')
    return SERVER[start:SERVER.index("</section>", start)]


def test_server_menu_has_a_notifications_entry_after_logs():
    assert '("logs", "fa-file-alt", "Logs"), ("notifications", "fa-envelope", "Notifications")' in BASE


def test_every_setting_has_its_field():
    s = section()
    for field in ("SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM",
                  "ALERT_EMAIL_TO", "ALERT_EMAIL_LANGUAGE"):
        assert f'data-field="{field}"' in s and f'data-feedback="{field}"' in s, field
    assert 'id="nt_verify"' in s and 'id="nt_close"' in s and 'id="nt_test"' in s and 'id="nt_state"' in s


def test_the_password_is_never_filled_from_the_server():
    s = section()
    tag = re.search(r'<input[^>]*id="nt_password"[^>]*>', s).group(0)
    assert 'type="password"' in tag and 'autocomplete="new-password"' in tag and "value=" not in tag
    script = SERVER[SERVER.index("// ---- Courriels d'alerte"):]
    assert re.findall(r'el\("nt_password"\)\.value\s*=\s*([^;]+);', script) == ['""']


def test_periodic_refresh_only_updates_the_state():
    script = SERVER[SERVER.index("// ---- Courriels d'alerte"):]
    m = re.search(r"setInterval\(\(\) => \{[^}]*\}, 15000\)", script)
    assert m and "loadNotifications(false)" in m.group(0)


def test_saving_goes_through_a_preview():
    script = SERVER[SERVER.index("// ---- Courriels d'alerte"):]
    assert '"/api/v1/config/notifications?dry_run=1"' in script and "st.previewNode" in script


def test_mesh_group_form_sends_alert_email():
    assert re.search(r'<select[^>]*id="mg_alert_email_mode"', GROUPS)
    for value in ('value=""', 'value="list"', 'value="off"'):
        assert value in GROUPS[GROUPS.index('id="mg_alert_email_mode"'):][:600]
    assert "ALERT_EMAIL:" in GROUPS and 'data-feedback="ALERT_EMAIL"' in GROUPS
