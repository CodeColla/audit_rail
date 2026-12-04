# Issue #25 — Enforce row-level security on tenant tables

Branch `25-row-level-security`. The issue's "based on staging" note: there is no `staging`
branch in this clone, so the work is based on the current HEAD (merge of #21).

## Decisions

1. **Runtime role `app_rw`, non-owner.** RLS policies already exist (`db/schema.sql`, bottom).
   `ENABLE` stays (not `FORCE`): the app role does not own tables, so RLS applies to it. Startup
   refuses to boot if the connected role owns any public table, is superuser, or has BYPASSRLS,
   or if any table with `tenant_id` lacks RLS (`api/main.py` preflight).
2. **Owner URL for DDL and scripts.** New `DATABASE_OWNER_URL` (falls back to `DATABASE_URL`).
   `scripts/_db.py` uses it, so `init_db`, seeds and migrations keep owner rights.
3. **Tenant set per transaction by a hook, not per router.** `api/core/database.py` adds a
   SQLAlchemy `begin` event on the engine that runs
   `SELECT set_config('audit_rail.tenant_id', :t, true)` (bind parameter, transaction-local).
   The tenant comes from a per-request mutable scope (`ContextVar` holding an object), set by
   `get_caller` from the verified JWT `tid`. A missing tenant sets `''`, so `current_tenant()` is
   NULL and no rows match: fail closed.
   The mutable object is needed because sync dependencies and handlers run in worker threads
   with copied contexts.
4. **Pre-tenant lookups use narrow `SECURITY DEFINER` functions** owned by the schema owner (no
   RLS bypass for the app role):
   - `auth_memberships(user_id)` — login, switch-org, `/me`, `_issue`.
   - `signing_token_tenant(token_hash)` — public signing routes.
   - `invite_token_tenant(token_hash)` — accept-invite.
   Each returns one tenant id or one user's memberships, nothing else.
5. **Signup and org creation** open `tenant_scope(new_tid)` before inserting org rows.
6. **Scheduler** (`run_maintenance`) loops tenants and runs each under `tenant_scope(tid)`. There
   is no bypass role for it.
7. **Guest tokens** carry `tid`, so guest requests resolve their tenant. Guest tokens minted
   before this change have no `tid` and will fail closed until they expire (30 days max).
8. **`activity.log`** runs under `tenant_scope(tenant_id)` for its own connection, so a log row
   gets the correct tenant. Its silent `except` becomes a logged error so a broken log is visible.
9. **Role creation is outside `schema.sql`.** Creating a role needs CREATEROLE and a password
   is environment-specific. `db/migrations/25-row-level-security.sql` creates `app_rw` (no
   password) and grants privileges. `init_db --force` runs it, and it is hand-applied on live DBs.
   Operators then run `ALTER ROLE app_rw PASSWORD '...'` and point `DATABASE_URL` at it.

## Schema / migration
- `db/schema.sql`: add the three SECURITY DEFINER functions (no role or grants).
- `db/migrations/25-row-level-security.sql`: role, grants, default privileges, and
  `CREATE OR REPLACE` of the same functions. Idempotent.
- `api/main.py` `_REQUIRED_COLUMNS` / drift check: add the functions. Add the RLS posture check.

## Tests
- `tests/conftest.py`: the schema is built with the owner URL. The app runs with
  `TEST_APP_DATABASE_URL` (role `app_rw`), required. Without it the suite refuses to start.
- `tests/test_rls.py`: raw query with no `WHERE` sees only own tenant; missed tenant scope
  fails closed (no rows, insert rejected); `activity.log` writes the correct tenant; the
  posture guard refuses an owner connection; signing and login still resolve.
- Playwright: existing suites run against the enforced setup via the same env.

## Blockers found while planning (2026-12-04)
- The configured DB role (`sr_auditrail_e2e_app`) owns all 74 tables but has **no CREATEROLE and
  no CREATEDB**. `CREATE ROLE` was denied. An operator with superuser rights must run
  `db/migrations/25-row-level-security.sql` and set the `app_rw` password.
- Without a test database (CREATEDB denied) pytest cannot build its throwaway DB, and the
  browser suite cannot run against a non-owner role. Those runs are blocked until the operator
  provides them.

## Commit plan
1. Config + database hook/scope + middleware.
2. Auth, signing, invite, signup, scheduler, activity, guest token.
3. Schema functions, migration, init_db / _db owner URL, preflight guard, docs.
4. Tests (`tests/test_rls.py`, conftest).
5. Manual test cases (`docs/testcases/25-testcases.md`).
6. Summary at the end of this file.

## Summary (end of sprint)

**What changed**
- `api/core/database.py`: tenant scope (`tenant_scope`, `set_request_tenant`), a `begin` hook that
  runs `set_config('audit_rail.tenant_id', :t, true)` (fail closed when unset), the request
  middleware, and `bind_tenant_in_transaction`.
- `api/core/auth.py`: `get_caller` binds the tenant from the verified token; guest tokens carry
  `tid`; `memberships()` goes through `auth_memberships()`.
- `api/routers/auth.py`: `_issue` binds the membership tenant; org creation binds the new tenant
  inside its transaction; accept-invite resolves the tenant via `invite_token_tenant()`.
- `api/routers/signing.py`: public routes resolve the tenant via `signing_token_tenant()`.
- `api/domain/tasks_engine.py`: scheduler runs each tenant in its own scope (no bypass role).
- `api/core/activity.py`: binds its own tenant; failures are logged, not swallowed.
- `api/main.py`: middleware; posture check (refuses owner / superuser / BYPASSRLS, or tenant
  tables without RLS); drift check covers the new functions.
- `db/schema.sql` + `db/migrations/25-row-level-security.sql`: the three definer functions,
  `app_rw` role (no password), grants, default privileges.
- `scripts/_db.py` + `scripts/init_db.py`: owner URL for scripts; init applies the migration.
- `tests/conftest.py` + `tests/test_rls.py`: app runs as `TEST_APP_DATABASE_URL`; RLS tests.
- `docs/testcases/25-testcases.md`: manual UI cases.

**How to run once the operator has set up the role**
1. `psql "$OWNER_URL" -f db/migrations/25-row-level-security.sql`
2. `ALTER ROLE app_rw PASSWORD '<secret>';`
3. `DATABASE_URL` = app_rw, `DATABASE_OWNER_URL` = owner (in `.env` and `api/.env`).
4. `TEST_APP_DATABASE_URL` = app_rw for pytest; `.venv/bin/python -m pytest -q`.

**Test status**
- RLS semantics checked against `sr_auditrail_test_25` (formerly `sr_auditrail_25`), inside a
  FORCE + revert: no scope returns 0 rows, each tenant returns only its 95 controls, a
  cross-tenant insert is refused, and the definer lookup works with no scope. This is owner +
  FORCE, not the app_rw grants.
- `tests/test_rls.py` compiles but has NOT run: it needs app_rw. The full pytest suite and the
  Playwright suite have not run, and the UI test cases have not been walked through.
- The UI URLs in the test cases are unverified against the web app.

**Blockers (operator action)**
- The configured DB role owns all tables but has no CREATEROLE, so `CREATE ROLE app_rw` was
  denied. Step 1 above needs a superuser or CREATEROLE role.
- Guest tokens minted before this change have no `tid` and fail closed until they expire.
