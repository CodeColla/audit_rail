# #23 — Enforce a non-default JWT_SECRET at startup (1.2.0)

Branch `23-jwt-secret-enforcement`, from `origin/staging` 33f2832. PR into `staging`.
Raw ask: GitHub issue #23. Size S, no schema change, no hand SQL, no UI.

## Problem

`api/main.py`'s lifespan only logged a warning when `settings.jwt_secret` was the public
default `dev-only-insecure-secret-change-me`, then started. Every login, guest-auditor and
magic-link token, and the API-token hash key (`api/core/api_tokens.py`), derive from that secret.
So a forgotten env file on a real server accepts forged tokens for any user in any tenant.

## Decisions

1. **Where:** a `_check_jwt_secret()` in `api/main.py`, called first thing in `lifespan`,
   **before** `_preflight()`. It needs no database, so the error appears even when Postgres is
   also misconfigured, and it is the first thing an operator sees. The old warning is removed.
2. **What is refused:** empty or whitespace-only, plus the public placeholders this repo ships:
   - `dev-only-insecure-secret-change-me` (the default in `api/core/config.py`),
   - `CHANGE_ME` (the literal in `_docker/env/api.env.example`, which an operator copies),
   - `change-me-to-a-real-secret-at-least-32-bytes-long` (the sample in `.env.example`).
   The issue names only "missing, empty, or the default". The two extra placeholders are the same
   failure, an example file copied and never edited, so refusing them is in scope. No length or
   entropy rule: that would break existing deployments with short secrets, and the issue does not
   ask for it (open question for Sumit in the PR).
   The comparison is on the stripped value, so `" CHANGE_ME "` is refused too.
3. **Error text:** a `RuntimeError` that says what is wrong and how to fix it: set `JWT_SECRET`
   in the API env file (`.env` locally, `_docker/env/api.env` in Docker), with
   `openssl rand -hex 32`. It never echoes the value. Uvicorn prints it, logs
   `Application startup failed. Exiting.` and exits with code 3.
4. **Port never bound:** uvicorn runs the lifespan startup before it binds the socket in the
   single-process mode (the Docker default `WEB_CONCURRENCY=1`, and plain `uvicorn`): measured
   exit 3, nothing listening. With `--workers 2` (measured on 18523) the supervisor binds but never
   listens, and it restarts each refusing worker in a loop instead of exiting: no connection is
   ever accepted, and the container stays up and unhealthy. `--reload` (start.sh, dev only) is
   similar: the reloader waits for a file change. No app-level check can stop a supervisor that
   runs before app code, so this is documented in `_docker/README.md`, not worked around.
5. **Config keeps its default.** `api/core/config.py` keeps the default so tests and scripts can
   import `settings` without an env file. It moves into a named constant, `INSECURE_DEV_JWT_SECRET`.
   The refused set is `INSECURE_JWT_SECRETS` next to it.
6. **No escape hatch.** No "allow insecure" flag. Local developers set any other value in `.env`.
7. **Tests keep working with no new ritual:** `tests/conftest.py` and `webui/playwright.config.ts`
   already set non-default secrets. Nothing changes there.

## Earlier work

Local branch `old-1.1-local-23` (based on old main; never pushed). From it, these still apply:
the 2640430 helper and lifespan hunk, the unit tests, and the doc wording in 1562981. Re-applied by
hand on current staging, whose lifespan now also does the RLS posture check and the mailer notice.
What changed from the old attempt: the CHANGE_ME and `.env.example` placeholders are now refused,
and the check moved from a helper argument to the constant set.

## Files

- `api/core/config.py`: `INSECURE_DEV_JWT_SECRET`, `INSECURE_JWT_SECRETS`.
- `api/main.py`: `_check_jwt_secret()`, called first in `lifespan`. Old warning removed.
- `tests/test_jwt_secret.py`: helper refuses and accepts as expected, and the error never echoes
  the secret. Lifespan refuses before touching the DB. A subprocess `uvicorn` with the default
  exits non-zero, prints the fix, and never binds its port.
- `README.md`, `_docker/README.md`, `_docker/env/api.env.example`, `.env.example`: "refuses to
  start", not "only warns".
- `webui/e2e/23-jwt-secret.standalone.spec.ts`: signup + login + reload through the browser on a
  stack running a non-default secret. The guest/magic-link path is exercised by issuing an
  auditor link and opening it.
- `docs/testcases/23.md`: manual test cases and their results.

## Test plan

- `tests/test_jwt_secret.py`, then the full pytest suite against `sr_auditrail_test_v120_23`.
- `npx tsc --noEmit` in `webui/`.
- Playwright standalone project on the spare ports 18522/18523 against my DB.
- Each TC in `docs/testcases/23.md` against my stack on 18520/18521, with results recorded.
