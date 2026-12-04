# Issue #27 — Scoped API tokens: manual UI test cases

Written so a browser agent can follow them. Each case lists exact URLs, clicks, inputs and the
expected result. Automated coverage: `tests/test_api_tokens.py` (pytest) and
`webui/e2e/72-api-tokens.spec.ts` (Playwright). These cases cover the same flows by hand, plus
what a person sees.

## 0. Setup

### 0.1 Start the stack (this clone's own ports and database)

Database: `sr_auditrail_test_27`. Ports: UI **18270**, API **18271**. Use only these.

Terminal 1 (API):

```bash
cd /workspace/SR/AUDITRAIL/audit_rail-27
set -a && . ./api/.env && set +a
SCHEDULER_ENABLED=false .venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 18271
```

Terminal 2 (UI):

```bash
cd /workspace/SR/AUDITRAIL/audit_rail-27/webui
VITE_PORT=18270 VITE_API_TARGET=http://127.0.0.1:18271 npm run dev -- --host 127.0.0.1
```

Check: `http://127.0.0.1:18271/` returns `{"status":"ok", ...}`. The UI loads at
`http://127.0.0.1:18270/`.

If the API refuses to start with "missing columns" or "missing tables", apply the hand SQL:

```bash
set -a && . ./api/.env && set +a
psql "$DATABASE_URL" -f db/migrations/27-api-tokens.sql
```

### 0.2 Accounts used in these cases

Each run creates a NEW organisation through the signup page. Do not reuse an organisation
across runs. The GSTIN must be unique per organisation: the examples below are valid, but once
one has been used, change the 4 digits after `27AAKTK` (keeping the check letter correct), or
generate a new one with `api/domain/gstin.py` `checksum()`.

| Use | Value |
|---|---|
| Organisation A, owner | Name `Token Owner`, email `owner-a@example.com`, password `Passw0rdOne`, organisation `Token Org A`, GSTIN `27AAKTK0001F1Z4` |
| Organisation B, owner (for cross-org checks) | Name `Other Owner`, email `owner-b@example.com`, password `Passw0rdOne`, organisation `Token Org B`, GSTIN `27AAKTK0002F1Z3` |

If a signup returns "already exists", the email or GSTIN has been used; choose new values.

### 0.3 Sign in as the owner

1. Open `http://127.0.0.1:18270/signup`.
2. Fill the form with the Organisation A values from 0.2 and submit.
   Expected: you land in the app (not on `/signup`); the left navigation is visible.
3. If you are not signed in, open `http://127.0.0.1:18270/login`, enter the email and
   password, and click **Sign in**.

The owner is the Super Admin, so it holds every permission.

---

## 1. Navigation and access

### TC-1.1 The API tokens page is in the navigation for an admin

1. Sign in as the Organisation A owner (0.3).
2. Look at the bottom of the left navigation, above the user block.
   Expected: a link labelled **API tokens** with a key icon is visible, under **Roles**.
3. Click **API tokens**.
   Expected: the URL is `http://127.0.0.1:18270/admin/api-tokens`. The page heading is
   **API tokens**. The eyebrow above it reads **Administration**. A **New token** button is in the
   top right. A table has the columns: Name, Token, Permissions, Linked login, Last used, Expires,
   Status. The table is empty, or shows only tokens from earlier runs.

### TC-1.2 A member without Organisation access does not see the page

Precondition: a second login in Organisation A with the **Viewer** role. If none exists, have
the owner invite one from `/people` (add a person, grant a login, role Viewer), then sign in as
that person in a private window.

1. Sign in as the Viewer.
2. Look at the left navigation.
   Expected: no **API tokens** link.
3. Open `http://127.0.0.1:18270/admin/api-tokens` directly.
   Expected: the page shows **You need Organisation access to manage API tokens.** and no table.

---

## 2. Create a token (copy-once)

### TC-2.1 Create a read-only token and copy it once

Signed in as the Organisation A owner, on `http://127.0.0.1:18270/admin/api-tokens`:

1. Click **New token**.
   Expected: a dialog titled **New API token** opens.
2. In **Name**, type `GitHub evidence sync`.
3. Leave **Expires (optional)** empty.
4. In the permissions matrix, tick the checkbox in the row **Risks**, column **View**.
   Expected: the heading above the matrix reads **Permissions · 1 selected**.
5. Leave **Linked login** at **None (read-only token)**.
   Expected: the **Create token** button is enabled.
6. Click **Create token**.
   Expected: the dialog changes to **Token created**. A notice says the token is shown only
   once. A read-only box holds a value that starts with `ar_live_`.
7. Click in the read-only box, then click **Copy**.
   Expected: the button text changes to **Copied**.
8. Click **Done**.
   Expected: the dialog closes. The table has a row named **GitHub evidence sync** with status
   **active**, the token column shows the first 16 characters of the token followed by `…`, and
   Permissions shows `1`. Linked login shows **None**. Expires shows **Never**.
9. Search the page for the full token value you copied (Ctrl+F, paste).
   Expected: no match. Only the prefix is shown.

### TC-2.2 The raw value cannot be retrieved after the dialog closes

Continuing from TC-2.1:

1. Reload the page (F5).
2. Look at the **GitHub evidence sync** row.
   Expected: no button or link reveals the token. The only action in the row is **Revoke**.

### TC-2.3 Create is refused until a name and a permission are chosen

1. Click **New token**.
   Expected: **Create token** is disabled.
2. In **Name**, type `Only a name`.
   Expected: **Create token** is still disabled.
3. Tick any one permission box.
   Expected: **Create token** is enabled.
4. Click **Cancel** or press Escape to close the dialog without saving.
   Expected: the dialog closes; no new row is added.

### TC-2.4 A write permission needs a linked login

1. Click **New token**.
2. In **Name**, type `Writer without login`.
3. Tick the **Risks** row, column **Add**.
   Expected: the hint under **Linked login** reads **Required: this token can change records,
   and every change needs an author in the audit trail.**
4. Leave **Linked login** at **None (read-only token)** and click **Create token**.
   Expected: a red message appears in the dialog: "a token that can write must be linked to a
   login, so its changes have an author in the audit trail". No row is added.

### TC-2.5 Create a writer token linked to a login

1. In the same dialog (or open **New token** again), set **Name** to `Writer for Risks`.
2. Tick **Risks** / **View** and **Risks** / **Add**.
3. Open **Linked login**.
   Expected: the list includes the signup owner, shown as `Token Owner (owner-a@example.com)`
   (the name and email used at signup in 0.2). A newly signed-up owner is listed without any
   manual step, because signup creates a People record linked to the login. Choose that entry.
4. Click **Create token**, then **Done**.
   Expected: a row **Writer for Risks** appears, status **active**, Permissions `2`, and
   Linked login shows the owner's email.

### TC-2.6 An expiry date in the past is refused

1. Click **New token**. Name `Old one`. Tick **Risks** / **View**.
2. In **Expires (optional)**, enter a date before today (for example `2020-01-01`).
3. Click **Create token**.
   Expected: a red message appears: "the expiry date has already passed". No row is added.

### TC-2.7 A token can only grant permissions its creator holds

This needs a role that holds `org.view` and `org.edit` and nothing else.

1. As the owner, open `http://127.0.0.1:18270/roles`.
2. Click **New role**. Name `Token manager only`. Tick **Organisation** / **View** and
   **Organisation** / **Edit** only. Click **Create role**.
3. Open `/people`. Find a person with a login (or create one with a login, role
   **Token manager only**, password `Passw0rdOne`).
4. Sign in as that person in a private window. Open `http://127.0.0.1:18270/admin/api-tokens`.
   Expected: the page loads, and **New token** is visible.
5. Click **New token**. Name `Escalation attempt`. Tick **Risks** / **View** (a permission this
   role does not hold). Click **Create token**.
   Expected: a red message reads "a token cannot grant permissions you do not hold: risks.view".
   No row is added.

---

## 3. Use a token (API)

Use the raw token copied in TC-2.1. Save it in the shell as `RAW` (do not paste it in chat or
logs). The API address is `http://127.0.0.1:18271`.

### TC-3.1 A read-only token reads its granted module

```bash
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $RAW" http://127.0.0.1:18271/api/risks
```

Expected output: `200`.

### TC-3.2 The same token is refused on a write and on an ungranted module

```bash
curl -s -w "\n%{http_code}\n" -H "Authorization: Bearer $RAW" -H "Content-Type: application/json" \
  -d '{"title":"should not be created"}' http://127.0.0.1:18271/api/risks
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $RAW" http://127.0.0.1:18271/api/assets
```

Expected: the first returns a body containing `You do not have permission to add Risks`, status
`403`. The second prints `403`.

### TC-3.3 A token cannot manage tokens

```bash
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $RAW" http://127.0.0.1:18271/api/api-tokens
```

Expected: `403`.

### TC-3.4 A writer token creates a record, attributed to its linked login

Use the **Writer for Risks** token from TC-2.5 as `WRITER`:

```bash
curl -s -w "\n%{http_code}\n" -H "Authorization: Bearer $WRITER" -H "Content-Type: application/json" \
  -d '{"title":"Created by a machine token"}' http://127.0.0.1:18271/api/risks
```

Expected: status `201`.

Then, in the browser, open `http://127.0.0.1:18270/admin/api-tokens`. The **Writer for Risks** row
shows a **Last used** time within the last few minutes, and is still **active**.

---

## 4. Revoke

### TC-4.1 Revoke a token, then it is refused

1. On `http://127.0.0.1:18270/admin/api-tokens`, find the **GitHub evidence sync** row and click
   **Revoke**.
   Expected: a browser confirm box reads `Revoke the token "GitHub evidence sync"? Anything using
   it will stop working.`
2. Click **OK**.
   Expected: the row's status changes to **revoked**. The **Revoke** button is gone from that row.
3. Run:

```bash
curl -s -w "\n%{http_code}\n" -H "Authorization: Bearer $RAW" http://127.0.0.1:18271/api/risks
```

Expected: the body contains `API token revoked`, status `401`.

### TC-4.2 Cancel leaves the token working

1. Create a new token **Keep me** (permission **Risks** / **View**).
2. Click its **Revoke**, then click **Cancel** in the confirm box.
   Expected: the row still shows **active**.

### TC-4.3 Revoke is idempotent

Run the revoke call twice with the owner's session token (from the browser: open the developer
console and run `localStorage.getItem("ar_token")`, and keep the value out of any shared log):

```bash
OWNER=<paste the ar_token value>
curl -s -X POST -H "Authorization: Bearer $OWNER" http://127.0.0.1:18271/api/api-tokens/<ID>/revoke
curl -s -X POST -H "Authorization: Bearer $OWNER" http://127.0.0.1:18271/api/api-tokens/<ID>/revoke
```

Expected: the first returns `{"ok":true,"already_revoked":false}` (or `true` if it was already
revoked), the second returns `{"ok":true,"already_revoked":true}`. Both `200`.

---

## 5. Isolation between organisations

### TC-5.1 A token from Organisation A cannot revoke Organisation B's tokens

1. Sign out. Sign up Organisation B using the values in 0.2.
2. Open `http://127.0.0.1:18270/admin/api-tokens`.
   Expected: an empty list (no tokens from Organisation A are shown).
3. Using Organisation B's `ar_token` as `OTHER`, call revoke with an ID of an Organisation A token:

```bash
curl -s -w "\n%{http_code}\n" -X POST -H "Authorization: Bearer $OTHER" \
  http://127.0.0.1:18271/api/api-tokens/<ORG_A_TOKEN_ID>/revoke
```

Expected: `404`, body `API token not found`.

### TC-5.2 An Organisation A token reads only Organisation A's data

With the **GitHub evidence sync** token in TC-2.1 still active (create a new one if it was revoked),
call `GET /api/risks` as in TC-3.1. Expected: `200`, and the returned list contains only risks of
Organisation A (create a risk in Organisation A first to check it appears and a risk made in
Organisation B does not).

---

## 6. Audit trail

### TC-6.1 Token use appears in the activity log under the token's label

1. Make one successful call with the **Writer for Risks** token (TC-3.4).
2. Sign in as the owner, open `http://127.0.0.1:18270/` and find the activity or audit log
   view. (If no activity page is present, check the table `activity_log` with
   `SELECT action, entity_type, detail FROM activity_log ORDER BY seq DESC LIMIT 5;`.)
   Expected: a row with action `api_token.used`, entity type `api_token`, and a detail containing
   `"label": "Writer for Risks"`, `"method": "POST"`, `"path": "/api/risks"`. The detail does not
   contain the token value.

### TC-6.2 Creating and revoking are logged

Expected rows in `activity_log` for Organisation A: `api_token.created` (detail with the label
and permissions) and `api_token.revoked` (detail with the label). Neither contains the token
value.

---

## 7. Layout

### TC-7.1 The table and dialogs are readable at a laptop width

1. Set the browser window to 1280 × 800.
2. Open `http://127.0.0.1:18270/admin/api-tokens` with at least two tokens in the list.
   Expected: the table fits without a sideways scroll of the page body, the status pill and the
   **Revoke** button are visible in each row.
3. Open **New token**. Expected: the permission matrix fits within the dialog; the **Create token**
   button is visible without scrolling the page body (the dialog itself may scroll).
