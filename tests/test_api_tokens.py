"""#27 — scoped API tokens: create, copy-once, scope enforcement, revoke, expiry."""

import uuid

from sqlalchemy import text as sqltext

from tests.test_identity import uniq_gst
from tests.test_rbac import _member_with_role, _signup


def _bearer(raw: str) -> dict:
    return {"Authorization": f"Bearer {raw}"}


def _new_token(client, h, **body):
    payload = {"name": "machine", "permissions": ["risks.view"]}
    payload.update(body)
    r = client.post("/api/api-tokens", headers=h, json=payload)
    return r


def _actor_of_owner(client, org_email):
    """The signed-up owner's own token (Super Admin): used as the owner for grants."""
    tok = client.post("/api/auth/login", json={"email": org_email, "password": "Passw0rdOne"})
    assert tok.status_code == 200, tok.text
    return {"Authorization": f"Bearer {tok.json()['access_token']}"}


# ------------------------------------------------------------------ copy-once

def test_raw_token_is_shown_once_and_never_listed(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)

    r = _new_token(app_client, h, name="GitHub evidence sync")
    assert r.status_code == 201, r.text
    body = r.json()
    raw = body["token"]
    assert raw.startswith("ar_live_")
    assert body["status"] == "active"
    assert body["permissions"] == ["risks.view"]

    listed = app_client.get("/api/api-tokens", headers=h).json()["tokens"]
    row = next(t for t in listed if t["id"] == body["id"])
    assert "token" not in row
    assert raw not in str(listed)

    # only a prefix and a hash reach the database, never the raw value
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        stored = c.execute(sqltext("SELECT token_prefix, token_hash FROM api_tokens WHERE id=:i"),
                           {"i": body["id"]}).mappings().first()
    assert stored["token_prefix"] == raw[:16]
    assert len(stored["token_hash"]) == 64 and raw not in stored["token_hash"]


# -------------------------------------------------------------- scope enforcement

def test_token_reaches_granted_module_and_no_other(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    raw = _new_token(app_client, h, permissions=["risks.view"]).json()["token"]

    assert app_client.get("/api/risks", headers=_bearer(raw)).status_code == 200
    # same module, action not granted
    assert app_client.post("/api/risks", headers=_bearer(raw),
                           json={"title": "nope"}).status_code == 403
    # module not granted at all
    assert app_client.get("/api/assets", headers=_bearer(raw)).status_code == 403


def test_token_cannot_manage_tokens(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    raw = _new_token(app_client, h, permissions=["risks.view"]).json()["token"]
    assert app_client.get("/api/api-tokens", headers=_bearer(raw)).status_code == 403
    assert _new_token(app_client, _bearer(raw)).status_code == 403


# ------------------------------------------------------------------- privilege

def test_member_without_org_edit_cannot_create_tokens(app_client):
    org, _ = _signup(app_client)
    h, _ = _member_with_role(app_client, org["tenant_id"], "Editor")
    assert app_client.get("/api/api-tokens", headers=h).status_code == 403
    assert _new_token(app_client, h).status_code == 403


def test_grant_cannot_exceed_creators_own_permissions(app_client):
    org, _ = _signup(app_client)
    from api.core.database import owner_engine as engine
    # a role that can manage tokens but holds nothing else
    rid = str(uuid.uuid4())
    with engine.begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name,is_system) VALUES (:i,:t,:n,0)"),
                  {"i": rid, "t": org["tenant_id"], "n": f"TokenOnly-{rid[:6]}"})
        for m, a in [("org", "view"), ("org", "edit")]:
            c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) "
                              "VALUES (:r,:m,:a)"), {"r": rid, "m": m, "a": a})
    h, uid = _member_with_role(app_client, org["tenant_id"], None)
    with engine.begin() as c:
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u"),
                  {"r": rid, "u": uid})

    r = _new_token(app_client, h, permissions=["risks.view"])
    assert r.status_code == 400, r.text
    assert "risks.view" in r.json()["detail"]


def test_unknown_permission_is_rejected(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    assert _new_token(app_client, h, permissions=["nope.view"]).status_code == 400
    assert _new_token(app_client, h, permissions=[]).status_code == 400


# ------------------------------------------------------------------ attribution

def test_write_grant_needs_a_linked_login(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    r = _new_token(app_client, h, permissions=["risks.view", "risks.add"])
    assert r.status_code == 400
    assert "linked" in r.json()["detail"]


def test_linked_login_must_belong_to_the_organisation(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    stranger = str(uuid.uuid4())
    r = _new_token(app_client, h, permissions=["risks.add"], actor_user_id=stranger)
    assert r.status_code == 400


def test_write_through_token_is_attributed_and_logged_under_its_label(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    me = app_client.get("/api/auth/me", headers=h).json()
    body = _new_token(app_client, h, name="writer", permissions=["risks.add"],
                      actor_user_id=me["user_id"]).json()
    raw = body["token"]

    assert app_client.post("/api/risks", headers=_bearer(raw),
                           json={"title": "from a machine"}).status_code == 201

    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        row = c.execute(sqltext(
            "SELECT actor_user_id, detail FROM activity_log "
            "WHERE tenant_id=:t AND action='api_token.used' AND entity_id=:e "
            "ORDER BY seq DESC LIMIT 1"), {"t": org["tenant_id"], "e": body["id"]}).mappings().first()
        last_used = c.execute(sqltext("SELECT last_used_at FROM api_tokens WHERE id=:i"),
                              {"i": body["id"]}).scalar()
    assert row is not None
    assert "writer" in row["detail"]
    assert raw not in row["detail"]
    assert last_used is not None


# ------------------------------------------------------------------- revocation

def test_revoked_token_is_401_and_revoke_is_idempotent(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    body = _new_token(app_client, h).json()
    raw = body["token"]
    assert app_client.get("/api/risks", headers=_bearer(raw)).status_code == 200

    assert app_client.post(f"/api/api-tokens/{body['id']}/revoke", headers=h).status_code == 200
    assert app_client.get("/api/risks", headers=_bearer(raw)).status_code == 401
    again = app_client.post(f"/api/api-tokens/{body['id']}/revoke", headers=h)
    assert again.status_code == 200 and again.json()["already_revoked"] is True
    listed = app_client.get("/api/api-tokens", headers=h).json()["tokens"]
    assert next(t for t in listed if t["id"] == body["id"])["status"] == "revoked"


def test_token_of_another_organisation_cannot_be_revoked(app_client):
    org_a, email_a = _signup(app_client)
    ha = _actor_of_owner(app_client, email_a)
    body = _new_token(app_client, ha).json()

    org_b, email_b = _signup(app_client)
    hb = _actor_of_owner(app_client, email_b)
    assert app_client.post(f"/api/api-tokens/{body['id']}/revoke", headers=hb).status_code == 404
    # and it still works for its own organisation
    assert app_client.get("/api/risks", headers=_bearer(body["token"])).status_code == 200


# ----------------------------------------------------------------------- expiry

def test_expiry_date_in_the_past_is_refused(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    assert _new_token(app_client, h, expires_on="2020-01-01").status_code == 400


def test_expired_token_is_401(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    body = _new_token(app_client, h, expires_on="2099-06-01").json()
    raw = body["token"]
    assert app_client.get("/api/risks", headers=_bearer(raw)).status_code == 200

    from api.core.database import owner_engine as engine
    with engine.begin() as c:
        c.execute(sqltext("UPDATE api_tokens SET expires_at='2020-01-01T23:59:59Z' WHERE id=:i"),
                  {"i": body["id"]})
    assert app_client.get("/api/risks", headers=_bearer(raw)).status_code == 401


def test_disabled_linked_login_disables_its_tokens(app_client):
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    me = app_client.get("/api/auth/me", headers=h).json()
    body = _new_token(app_client, h, permissions=["risks.add"],
                      actor_user_id=me["user_id"]).json()
    from api.core.database import owner_engine as engine
    with engine.begin() as c:
        c.execute(sqltext("UPDATE users SET status='disabled' WHERE id=:u"), {"u": me["user_id"]})
    assert app_client.post("/api/risks", headers=_bearer(body["token"]),
                           json={"title": "x"}).status_code == 401
    with engine.begin() as c:
        c.execute(sqltext("UPDATE users SET status='active' WHERE id=:u"), {"u": me["user_id"]})


def test_unknown_token_with_valid_shape_is_401(app_client):
    assert app_client.get("/api/risks",
                          headers=_bearer("ar_live_" + "A" * 43)).status_code == 401


# ---------------------------------------------------------------------- startup

def test_drift_check_refuses_a_database_without_the_token_tables():
    from api.main import _REQUIRED_COLUMNS
    tables = {(tbl, col) for tbl, col, _ in _REQUIRED_COLUMNS}
    assert ("api_tokens", "token_prefix") in tables
    assert ("api_token_permissions", "token_id") in tables


# ------------------------------------------------------------ linkable owner

def test_signup_owner_is_a_linkable_person(app_client):
    """The owner appears in People already linked to their login, so the Linked login picker on
    the API tokens page offers them without a manual step (#27)."""
    org, owner_email = _signup(app_client)
    h = _actor_of_owner(app_client, owner_email)
    me = app_client.get("/api/auth/me", headers=h).json()

    people = app_client.get("/api/people", headers=h).json()
    owner = [p for p in people if p["email"] == owner_email]
    assert len(owner) == 1, people
    assert owner[0]["user_id"] == me["user_id"]
    assert owner[0]["full_name"] == me["full_name"]
    assert owner[0]["state"] == "ACTIVE"

    # and a token can be linked to them
    r = _new_token(app_client, h, permissions=["risks.add"], actor_user_id=me["user_id"])
    assert r.status_code == 201, r.text
