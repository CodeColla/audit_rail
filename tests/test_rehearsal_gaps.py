"""#45 — gaps found rehearsing 1.1.0 on a copy of the KIAM data with every login type.

B1  the forced password change is enforced by the API, not just the UI
B4  the API says which role to DISPLAY (not the legacy "member")
B2  the API reports one version, and the UI package agrees
    plus: a Viewer cannot complete a task on the server (the UI used to still offer the button)
"""

import json
import uuid
from pathlib import Path

from sqlalchemy import text as sqltext

from tests.test_people import _new_org, _roles
from tests.test_rbac import _member_with_role, _signup

REPO = Path(__file__).resolve().parent.parent


def _h(tok):
    return {"Authorization": f"Bearer {tok}"}


def _owner(client):
    org, _email = _signup(client)
    return org, _h(org["access_token"])


def _temp_login(client, role="Editor"):
    """An org plus a login holding an admin-set temporary password (must change it)."""
    tag = f"gap{uuid.uuid4().hex[:6]}"
    org, h = _new_org(client, tag)
    email = f"hire-{tag}@example.com"
    pid = client.post("/api/people", headers=h, json={"full_name": "New Hire", "email": email}).json()["id"]
    r = client.post(f"/api/people/{pid}/invite", headers=h,
                    json={"role_id": _roles(client, h)[role], "password": "Temp1234"})
    assert r.status_code == 201, r.text
    li = client.post("/api/auth/login", json={"email": email, "password": "Temp1234",
                                              "tenant_id": org["tenant_id"]})
    assert li.status_code == 200, li.text
    return org, h, email, li.json()


# ------------------------------------------------------------------ B1

def test_a_temporary_password_cannot_use_the_api_until_changed(app_client):
    _org, _admin, _email, li = _temp_login(app_client)
    assert li["must_change_password"] is True
    th = _h(li["access_token"])

    # everything but the allowed three is refused, reads and writes alike, with a signal the UI can act on
    for method, path in [("get", "/api/dashboard"), ("get", "/api/documents"), ("get", "/api/people"),
                         ("get", "/api/tasks"), ("get", "/api/activity"), ("get", "/api/activity/export.csv"),
                         ("get", "/api/lookups"), ("get", "/api/notifications"),
                         ("post", "/api/tasks"), ("post", "/api/auth/switch-org")]:
        kw = {"json": {"title": "x"}} if method == "post" else {}
        r = getattr(app_client, method)(path, headers=th, **kw)
        assert r.status_code == 403, (path, r.status_code, r.text)
        assert r.headers.get("x-password-change-required") == "1", path
        assert "password" in r.json()["detail"].lower()

    # the allowed endpoints still work
    me = app_client.get("/api/auth/me", headers=th)
    assert me.status_code == 200 and me.json()["must_change_password"] is True
    bad = app_client.post("/api/auth/change-password", headers=th,
                          json={"current_password": "wrong", "new_password": "TheirOwn9Pass"})
    assert bad.status_code == 400                      # reached the handler, not blocked
    ok = app_client.post("/api/auth/change-password", headers=th,
                         json={"current_password": "Temp1234", "new_password": "TheirOwn9Pass"})
    assert ok.status_code == 200, ok.text

    # the SAME token is accepted straight away: the check reads the live state, not the JWT
    assert app_client.get("/api/dashboard", headers=th).status_code == 200
    assert app_client.get("/api/auth/me", headers=th).json()["must_change_password"] is False


def test_an_expired_password_is_refused_mid_session(app_client):
    """A session that was fine when issued stops working the day the 30 days elapse."""
    from api.core.database import owner_engine
    org, h = _owner(app_client)
    h2, uid = _member_with_role(app_client, org["tenant_id"], "Viewer")
    assert app_client.get("/api/dashboard", headers=h2).status_code == 200
    with owner_engine.begin() as c:
        c.execute(sqltext("UPDATE user_password_history SET changed_at='2020-01-01T00:00:00Z' "
                          "WHERE user_id=:u AND level=0"), {"u": uid})
    r = app_client.get("/api/dashboard", headers=h2)
    assert r.status_code == 403 and r.headers.get("x-password-change-required") == "1"
    assert app_client.get("/api/auth/me", headers=h2).status_code == 200


def test_normal_logins_scoped_tokens_and_guests_are_unaffected(app_client):
    org, h = _owner(app_client)
    assert app_client.get("/api/dashboard", headers=h).status_code == 200
    # scoped API tokens are not password-bound, and authenticate as before
    r = app_client.post("/api/api-tokens", headers=h, json={"name": "t", "permissions": ["people.view"]})
    assert r.status_code == 201, r.text
    assert app_client.get("/api/people", headers=_h(r.json()["token"])).status_code == 200


# ------------------------------------------------------------------ B4

def test_role_label_is_the_real_role_not_the_legacy_member(app_client):
    org, owner_h = _owner(app_client)
    me = app_client.get("/api/auth/me", headers=_h(org["access_token"])).json()
    assert me["role_label"] == "Super Admin"
    assert org["role_label"] == "Super Admin"              # login/signup payload too

    for name in ("Admin", "Editor", "Viewer"):
        h, _uid = _member_with_role(app_client, org["tenant_id"], name)
        me = app_client.get("/api/auth/me", headers=h).json()
        assert me["role"] == "member"                      # the legacy column is unchanged...
        assert me["role_label"] == name                    # ...and is not what we display

    # a custom role shows its own name
    rid = app_client.post("/api/roles", headers=owner_h, json={
        "name": "Auditor Lite", "description": "x", "permissions": ["dashboard.view"]})
    assert rid.status_code in (200, 201), rid.text
    from api.core.database import owner_engine
    h, uid = _member_with_role(app_client, org["tenant_id"], None)
    with owner_engine.begin() as c:
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u AND tenant_id=:t"),
                  {"r": rid.json()["id"], "u": uid, "t": org["tenant_id"]})
    assert app_client.get("/api/auth/me", headers=h).json()["role_label"] == "Auditor Lite"


def test_a_legacy_membership_without_a_role_id_gets_the_mapped_label(app_client):
    admin = app_client.post("/api/auth/login", json={"email": "admin@kiam.example", "password": "secret1"}).json()
    member = app_client.post("/api/auth/login", json={"email": "member@kiam.example", "password": "secret2"}).json()
    assert admin["role_label"] == "Admin" and member["role_label"] == "Editor"


# ------------------------------------------------------------------ viewer cannot complete a task

def test_a_viewer_cannot_complete_pause_or_edit_a_task_on_the_server(app_client):
    org, owner_h = _owner(app_client)
    tid = app_client.post("/api/tasks", headers=owner_h, json={
        "title": "Quarterly review", "frequency": "MONTHLY", "interval_count": 1,
        "next_due_at": "2030-01-15"}).json()["id"]
    detail = app_client.get(f"/api/tasks/{tid}", headers=owner_h).json()
    run_id = (detail.get("next_run") or {}).get("id")
    assert run_id
    viewer, _ = _member_with_role(app_client, org["tenant_id"], "Viewer")
    editor, _ = _member_with_role(app_client, org["tenant_id"], "Editor")

    assert app_client.get(f"/api/tasks/{tid}", headers=viewer).status_code == 200      # may read
    for path in (f"/api/tasks/{tid}/runs/{run_id}/complete", f"/api/tasks/{tid}/pause",
                 f"/api/tasks/{tid}/resume"):
        assert app_client.post(path, headers=viewer, json={}).status_code == 403, path
    assert app_client.patch(f"/api/tasks/{tid}", headers=viewer, json={"title": "x"}).status_code == 403
    assert app_client.delete(f"/api/tasks/{tid}", headers=viewer).status_code == 403
    # an editor can
    assert app_client.post(f"/api/tasks/{tid}/runs/{run_id}/complete", headers=editor, json={}).status_code == 200


# ------------------------------------------------------------------ B2

def test_the_api_reports_one_version_and_the_ui_package_agrees(app_client):
    from api.version import __version__
    assert __version__ == "1.1.0"
    assert app_client.get("/").json()["version"] == __version__
    assert app_client.get("/openapi.json").json()["info"]["version"] == __version__
    pkg = json.loads((REPO / "webui" / "package.json").read_text())
    assert pkg["version"] == __version__


# ------------------------------------------------------------------ B3

def test_migration_43_prints_no_pg_temp_notice(app_client):
    """Run it through a raw driver connection so the server's NOTICEs are visible."""
    from api.core.database import owner_engine
    from scripts._db import split_sql
    sql = (REPO / "db" / "migrations" / "43-backfill-linked-people.sql").read_text()
    notices = []
    with owner_engine.connect() as c:
        raw = c.connection.driver_connection
        raw.add_notice_handler(lambda d: notices.append(d.message_primary or ""))
        for _ in range(2):                                  # twice: the second run is the noisy one
            for stmt in split_sql(sql):
                c.execute(sqltext(stmt))
            c.commit()
    assert not [n for n in notices if "pg_temp" in n or "does not exist" in n], notices
