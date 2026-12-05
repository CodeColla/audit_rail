"""Row-level security (issue #25): the app role is not the owner, and a query that forgets
its WHERE tenant_id cannot see or write another tenant's rows.

Runs as the app role (TEST_APP_DATABASE_URL). See conftest.py.
"""

import uuid

from sqlalchemy import text

from api.core.activity import log as activity_log
from api.core.database import engine, tenant_scope


def _login(client, email, password):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _kiam_tenant_id():
    with engine.connect() as c:
        return c.execute(text("SELECT id FROM tenants WHERE slug = 'kiam'")).scalar()


def test_app_role_owns_no_tables(app_client):
    with engine.connect() as c:
        owned = c.execute(text(
            "SELECT count(*) FROM pg_tables WHERE schemaname='public' "
            "AND tableowner = current_user")).scalar()
    assert owned == 0


def test_no_scope_sees_no_tenant_rows(app_client):
    with tenant_scope(None), engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM domains")).scalar() == 0


def test_scoped_query_without_where_sees_only_own_tenant(app_client):
    kiam = _kiam_tenant_id()
    with tenant_scope(kiam), engine.connect() as c:
        rows = c.execute(text("SELECT DISTINCT tenant_id FROM domains")).scalars().all()
    assert rows == [kiam]


def test_cross_tenant_insert_is_refused(app_client):
    kiam = _kiam_tenant_id()
    other = str(uuid.uuid4())
    with tenant_scope(kiam):
        try:
            with engine.begin() as c:
                c.execute(text(
                    "INSERT INTO domains (id, tenant_id, code, name, sort_order) "
                    "VALUES (:i, :t, 'XX', 'Probe', 99)"), {"i": str(uuid.uuid4()), "t": other})
        except Exception:
            return
    raise AssertionError("insert for another tenant was accepted under RLS")


def test_activity_log_writes_the_right_tenant(app_client):
    kiam = _kiam_tenant_id()
    marker = f"rls.probe.{uuid.uuid4().hex[:8]}"
    activity_log(tenant_id=kiam, actor_user_id=None, action=marker)
    with tenant_scope(kiam), engine.connect() as c:
        n = c.execute(text("SELECT count(*) FROM activity_log WHERE action = :a"),
                      {"a": marker}).scalar()
    assert n == 1


def test_login_and_me_still_work(app_client):
    jwt = _login(app_client, "admin@kiam.example", "secret1")
    r = app_client.get("/api/auth/me", headers={"Authorization": f"Bearer {jwt}"})
    assert r.status_code == 200, r.text
