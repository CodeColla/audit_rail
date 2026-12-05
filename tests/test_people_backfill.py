"""#43 — db/migrations/43-backfill-linked-people.sql.

Every membership without a person linked by people.user_id gets one (same fields as signup,
b1bf822), an existing login-less person with the same email is linked instead of duplicated,
and a second run changes nothing. The migration runs as the owner (RLS-exempt, #25).
"""

import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from scripts._db import split_sql

MIGRATION = Path(__file__).resolve().parent.parent / "db" / "migrations" / "43-backfill-linked-people.sql"
NOW = "2026-07-16T00:00:00Z"


def _run_migration(conn):
    for stmt in split_sql(MIGRATION.read_text()):
        conn.execute(sqltext(stmt))


def _tenant(c, name):
    tid = str(uuid.uuid4())
    c.execute(sqltext("INSERT INTO tenants (id,name,slug,status,created_at) VALUES (:i,:n,:s,'active',:now)"),
              {"i": tid, "n": name, "s": f"bf-{uuid.uuid4().hex[:8]}", "now": NOW})
    return tid


def _user(c, email, name, status="active"):
    uid = str(uuid.uuid4())
    c.execute(sqltext("INSERT INTO users (id,email,full_name,status,created_at) VALUES (:i,:e,:n,:s,:now)"),
              {"i": uid, "e": email, "n": name, "s": status, "now": NOW})
    return uid


def _member(c, tid, uid, role="member"):
    c.execute(sqltext("INSERT INTO tenant_members (id,tenant_id,user_id,role,created_at) "
                      "VALUES (:i,:t,:u,:r,:now)"),
              {"i": str(uuid.uuid4()), "t": tid, "u": uid, "r": role, "now": NOW})


def _person(c, tid, email, name="Pre Existing", uid=None, state="ACTIVE"):
    pid = str(uuid.uuid4())
    c.execute(sqltext("INSERT INTO people (id,tenant_id,user_id,full_name,email,state,department) "
                      "VALUES (:i,:t,:u,:n,:e,:s,'Ops')"),
              {"i": pid, "t": tid, "u": uid, "n": name, "e": email, "s": state})
    return pid


def _people(c, tid):
    return [dict(r._mapping) for r in c.execute(
        sqltext("SELECT * FROM people WHERE tenant_id=:t ORDER BY email"), {"t": tid})]


@pytest.fixture()
def owner(app_client):
    from api.core.database import owner_engine
    return owner_engine


def test_backfill_creates_and_links_and_is_idempotent(owner):
    tag = uuid.uuid4().hex[:8]
    with owner.begin() as c:
        t1, t2 = _tenant(c, "BF One"), _tenant(c, "BF Two")

        # 1. plain login, no person -> inserted; mixed-case email, padded name -> normalised
        plain = _user(c, f"Plain.{tag}@bf.example", f"  Plain User {tag} ")
        _member(c, t1, plain, "admin")
        # 2. login whose email matches a login-less person -> linked, not duplicated
        match = _user(c, f"match.{tag}@bf.example", "Match Login")
        _member(c, t1, match)
        match_pid = _person(c, t1, f"match.{tag}@bf.example", name="HR Record Name")
        # 3. already linked -> untouched
        linked = _user(c, f"linked.{tag}@bf.example", "Linked Login")
        _member(c, t1, linked)
        linked_pid = _person(c, t1, f"linked.{tag}@bf.example", name="Keep Me", uid=linked)
        # 4. disabled login -> skipped
        gone = _user(c, f"gone.{tag}@bf.example", "Gone", status="disabled")
        _member(c, t1, gone)
        # 5. email taken by ANOTHER login's person -> skipped, no error
        other = _user(c, f"other.{tag}@bf.example", "Other Login")
        _member(c, t1, other)
        clash = _user(c, f"Clash.{tag}@bf.example", "Clash Login")  # same address, other case
        _member(c, t1, clash)
        _person(c, t1, f"clash.{tag}@bf.example", name="Other Person", uid=other)
        # 6. a login in two organisations -> one person in each
        both = _user(c, f"both.{tag}@bf.example", "Both Orgs")
        _member(c, t1, both)
        _member(c, t2, both)
        # 7. a person with the same email in ANOTHER org must not be linked across tenants
        cross = _user(c, f"cross.{tag}@bf.example", "Cross Login")
        _member(c, t1, cross)
        foreign_pid = _person(c, t2, f"cross.{tag}@bf.example", name="Other Org Person")

    with owner.begin() as c:
        _run_migration(c)

    with owner.begin() as c:
        p1 = {r["email"]: r for r in _people(c, t1)}
        p2 = {r["email"]: r for r in _people(c, t2)}

        # 1
        row = p1[f"plain.{tag}@bf.example"]
        assert row["user_id"] == plain and row["tenant_id"] == t1
        assert row["full_name"] == f"Plain User {tag}"
        assert (row["state"], row["source"]) == ("ACTIVE", "MANUAL")
        assert row["created_at"] and row["updated_at"]
        # 2: same row, now linked; its own data is kept
        row = p1[f"match.{tag}@bf.example"]
        assert row["id"] == match_pid and row["user_id"] == match
        assert (row["full_name"], row["department"]) == ("HR Record Name", "Ops")
        assert sum(1 for r in p1.values() if r["email"] == f"match.{tag}@bf.example") == 1
        # 3
        row = p1[f"linked.{tag}@bf.example"]
        assert row["id"] == linked_pid and row["user_id"] == linked and row["full_name"] == "Keep Me"
        # 4
        assert f"gone.{tag}@bf.example" not in p1
        # 5: the clash login gets nothing, the other person is untouched
        assert p1[f"clash.{tag}@bf.example"]["user_id"] == other
        assert not any(r["user_id"] == clash for r in p1.values())
        # 6
        assert any(r["user_id"] == both for r in p1.values())
        assert any(r["user_id"] == both for r in p2.values())
        # 7: cross-tenant person left alone, the login got its own person in its own tenant
        assert p2[f"cross.{tag}@bf.example"]["id"] == foreign_pid
        assert p2[f"cross.{tag}@bf.example"]["user_id"] is None
        assert p1[f"cross.{tag}@bf.example"]["user_id"] == cross

        before = (_people(c, t1), _people(c, t2))

    # idempotent: a second run changes nothing (incl. updated_at)
    with owner.begin() as c:
        _run_migration(c)
    with owner.begin() as c:
        assert (_people(c, t1), _people(c, t2)) == before


def test_backfill_every_enabled_membership_ends_with_a_linked_person(owner):
    """After the run, no enabled membership with a valid email is left without a linked person,
    except the deliberate email-clash case. Covers the seeded KIAM admin."""
    with owner.begin() as c:
        _run_migration(c)
    with owner.begin() as c:
        left = c.execute(sqltext(
            "SELECT u.email FROM tenant_members m JOIN users u ON u.id=m.user_id "
            "WHERE u.status <> 'disabled' AND NOT EXISTS (SELECT 1 FROM people p "
            "WHERE p.tenant_id=m.tenant_id AND p.user_id=m.user_id) AND u.email NOT ILIKE 'clash.%'")).all()
        assert left == []
        admin = c.execute(sqltext(
            "SELECT p.full_name, p.state FROM people p JOIN users u ON u.id=p.user_id "
            "WHERE u.email='admin@kiam.example'")).first()
        assert admin is not None and admin.state == "ACTIVE"


def test_backfill_refuses_to_run_as_the_rls_bound_app_role(app_client):
    """As app_rw it would see no rows and silently do nothing, so it must fail loudly."""
    from api.core.database import engine as app_engine, owner_engine
    if app_engine.url == owner_engine.url:
        pytest.skip("app role is the owner in this environment")
    with pytest.raises(Exception, match="run 43-backfill-linked-people.sql as the schema owner"):
        with app_engine.begin() as c:
            _run_migration(c)
