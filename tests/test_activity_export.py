"""#24 — activity log read and CSV export.

Every test makes its own organisation(s) through signup, so tenant isolation is tested
against real second tenants rather than a mocked one.
"""

import csv
import io
import uuid

from sqlalchemy import insert, text as sqlalchemy_text

from api.core import activity
from api.core.database import owner_engine as engine, t
from api.routers import activity as activity_router
from tests.test_rbac import _member_with_role, _signup


def _auth(org: dict) -> dict:
    """Signup returns a session token for the new org's Super Admin."""
    return {"Authorization": f"Bearer {org['access_token']}"}


def _log(tenant_id, action, *, entity_type=None, entity_id=None, actor=None, detail=None):
    activity.log(tenant_id=tenant_id, actor_user_id=actor, action=action,
                 entity_type=entity_type, entity_id=entity_id, detail=detail)


def _rows(resp_text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(resp_text)))


def test_export_is_scoped_to_the_callers_tenant(app_client):
    org_a, _ = _signup(app_client)
    org_b, _ = _signup(app_client)
    _log(org_a["tenant_id"], "test.a_only")
    _log(org_b["tenant_id"], "test.b_only")

    h_a = _auth(org_a)
    csv_a = app_client.get("/api/activity/export.csv", headers=h_a)
    assert csv_a.status_code == 200, csv_a.text
    assert "test.a_only" in csv_a.text
    assert "test.b_only" not in csv_a.text

    preview = app_client.get("/api/activity?limit=500", headers=h_a).json()
    actions = {r["action"] for r in preview["rows"]}
    assert "test.a_only" in actions and "test.b_only" not in actions


def test_actor_list_is_tenant_scoped(app_client):
    org_a, _ = _signup(app_client)
    org_b, _ = _signup(app_client)
    h_a = _auth(org_a)
    ids = {a["user_id"] for a in app_client.get("/api/activity/actors", headers=h_a).json()}
    assert org_b["user_id"] not in ids


def test_filters_narrow_the_result(app_client):
    org, _ = _signup(app_client)
    tag = uuid.uuid4().hex[:8]
    _log(org["tenant_id"], f"test.{tag}.alpha", entity_type="widget", entity_id=f"w-{tag}")
    _log(org["tenant_id"], f"test.{tag}.beta", entity_type="gadget", entity_id=f"g-{tag}",
         actor=org["user_id"])
    h = _auth(org)

    by_action = app_client.get(f"/api/activity?action=test.{tag}.alpha", headers=h).json()
    assert [r["action"] for r in by_action["rows"]] == [f"test.{tag}.alpha"]
    assert by_action["total"] == 1

    by_entity = app_client.get(f"/api/activity?entity_type=gadget&entity_id=g-{tag}", headers=h).json()
    assert [r["action"] for r in by_entity["rows"]] == [f"test.{tag}.beta"]

    by_actor = app_client.get(f"/api/activity?actor_user_id={org['user_id']}&action=test.{tag}.beta",
                              headers=h).json()
    assert by_actor["total"] == 1

    # the CSV honours the same filters
    out = app_client.get(f"/api/activity/export.csv?action=test.{tag}.alpha", headers=h).text
    body = _rows(out)[1:]
    assert len(body) == 1 and body[0][7] == f"test.{tag}.alpha"


def test_date_range_is_inclusive_and_validated(app_client):
    org, _ = _signup(app_client)
    h = _auth(org)
    _log(org["tenant_id"], "test.dated")
    today = app_client.get("/api/activity?limit=1", headers=h).json()["rows"][0]["created_at"][:10]

    inside = app_client.get(f"/api/activity?date_from={today}&date_to={today}&action=test.dated",
                            headers=h).json()
    assert inside["total"] == 1
    outside = app_client.get("/api/activity?date_from=2001-01-01&date_to=2001-01-02&action=test.dated",
                             headers=h).json()
    assert outside["total"] == 0

    bad = app_client.get("/api/activity?date_from=not-a-date", headers=h)
    assert bad.status_code == 400
    assert "YYYY-MM-DD" in bad.json()["detail"]


def test_csv_shape_and_headers(app_client):
    org, _ = _signup(app_client)
    h = _auth(org)
    _log(org["tenant_id"], "test.shape", entity_type="thing", entity_id="t-1")

    r = app_client.get("/api/activity/export.csv", headers=h)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith("attachment; filename=")
    assert r.content.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for Excel
    rows = _rows(r.content.decode("utf-8-sig"))
    assert rows[0] == activity_router.CSV_COLUMNS
    assert all(len(row) == len(activity_router.CSV_COLUMNS) for row in rows)


def test_spreadsheet_formulas_are_neutralised(app_client):
    org, _ = _signup(app_client)
    h = _auth(org)
    tag = uuid.uuid4().hex[:8]
    # actor_label is free text from an external signer, so a formula can arrive here.
    with engine.begin() as c:
        c.execute(insert(t("activity_log")).values(
            id=str(uuid.uuid4()), tenant_id=org["tenant_id"], actor_kind="external",
            actor_label="=HYPERLINK(\"http://x\")", action=f"test.formula.{tag}",
            entry_hash="", created_at="2026-07-01T00:00:00Z"))
    rows = _rows(app_client.get(f"/api/activity/export.csv?action=test.formula.{tag}", headers=h)
                 .content.decode("utf-8-sig"))
    assert rows[1][activity_router.CSV_COLUMNS.index("actor_label")] == "'=HYPERLINK(\"http://x\")"


def test_export_is_refused_over_the_cap_not_truncated(app_client, monkeypatch):
    org, _ = _signup(app_client)
    h = _auth(org)
    tag = uuid.uuid4().hex[:8]
    for _ in range(3):
        _log(org["tenant_id"], f"test.cap.{tag}")
    monkeypatch.setattr(activity_router, "EXPORT_ROW_CAP", 2)

    r = app_client.get(f"/api/activity/export.csv?action=test.cap.{tag}", headers=h)
    assert r.status_code == 400
    assert "3 rows" in r.json()["detail"] and "limit is 2" in r.json()["detail"]

    monkeypatch.setattr(activity_router, "EXPORT_ROW_CAP", 3)
    ok = app_client.get(f"/api/activity/export.csv?action=test.cap.{tag}", headers=h)
    assert ok.status_code == 200 and len(_rows(ok.content.decode("utf-8-sig"))) == 4


def test_export_records_itself_and_excludes_its_own_record(app_client):
    org, _ = _signup(app_client)
    h = _auth(org)
    tag = uuid.uuid4().hex[:8]
    _log(org["tenant_id"], f"test.self.{tag}")

    rows = _rows(app_client.get(f"/api/activity/export.csv?action=test.self.{tag}", headers=h)
                 .content.decode("utf-8-sig"))
    data_rows = len(rows) - 1

    with engine.connect() as c:
        rec = c.execute(sqlalchemy_text(
            "SELECT detail, actor_user_id FROM activity_log WHERE tenant_id=:t AND "
            "action='activity.exported' ORDER BY seq DESC LIMIT 1"),
            {"t": org["tenant_id"]}).mappings().first()
    assert rec is not None
    assert rec["actor_user_id"] == org["user_id"]
    assert f'"row_count": {data_rows}' in rec["detail"]
    assert f'"action": "test.self.{tag}"' in rec["detail"]


def test_viewer_can_export_and_roleless_caller_cannot(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    viewer_h, _ = _member_with_role(app_client, tid, "Viewer")
    assert app_client.get("/api/activity/export.csv", headers=viewer_h).status_code == 200

    # a custom role that holds no reports.view
    role_name = f"NoReports-{uuid.uuid4().hex[:6]}"
    with engine.begin() as c:
        c.execute(sqlalchemy_text("INSERT INTO roles (id,tenant_id,name,description,is_system) "
                                  "VALUES (:i,:t,:n,'no reports',0)"),
                  {"i": str(uuid.uuid4()), "t": tid, "n": role_name})
    h_no, _ = _member_with_role(app_client, tid, role_name)
    assert app_client.get("/api/activity/export.csv", headers=h_no).status_code == 403
    assert app_client.get("/api/activity", headers=h_no).status_code == 403


