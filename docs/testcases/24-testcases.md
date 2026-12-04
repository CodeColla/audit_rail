# #24 — Audit log CSV export: manual test cases

Written so a browser agent can follow them. Run against the local stack for this branch.

## Setup (once)

1. Start the API on port **18241** and the UI on port **18240** from the repo root
   (`/workspace/SR/AUDITRAIL/audit_rail-24`). The env files already set both ports and the
   database `sr_auditrail_test_24`:
   ```bash
   cd /workspace/SR/AUDITRAIL/audit_rail-24
   .venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 18241 &
   cd webui && npm run dev -- --port 18240 --strictPort &
   ```
   The API must start without a schema-drift error. If it prints one, stop and report it.
2. Open **http://127.0.0.1:18240/** in a browser. Use a fresh browser profile or a private
   window for each organisation in the steps below.

## Test accounts created by the steps

Every organisation is created in the UI, so no password is needed from anyone else.
Use these values, and replace `XX` with two random letters each time to keep emails unique:

- Organisation A
  - Name: `Test Bank Alpha XX`
  - Work email: `alpha-XX@example.com`
  - Password: `Passw0rdOne`
  - GST number: leave the GST field at the value it suggests, or use `27AAPFU0939F1ZV`.
    If that is rejected as already used, change the last character.
- Organisation B
  - Name: `Test Bank Beta XX`
  - Work email: `beta-XX@example.com`
  - Password: `Passw0rdOne`
  - GST number: a different valid value, for example `29AABCU9603R1ZX`.

The signer of each organisation is its Super Admin, so it can see Reports.

## TC-1 — Sign up organisation A

1. Go to **http://127.0.0.1:18240/signup**.
2. Click the **Your name** field and type `Alpha Admin`.
3. Click **Work email** and type `alpha-XX@example.com`, using your two letters for `XX`.
4. Click **Password** and type `Passw0rdOne`.
5. Click **Organisation name** and type `Test Bank Alpha XX`.
6. Click **GST number** and type the GST value from the setup above.
7. Click the button that creates the organisation.
   - **Expected:** you land on the dashboard. The left navigation shows **Reports**.

## TC-1A — Sign out and sign back in (writes the auth.login row)

Signup only writes an `org.created` row. The `auth.login` rows that TC-2, TC-3 and TC-6 rely on
are written by a sign-in, so do this before TC-2. TC-2 and TC-3 then run in this same session.

1. Open the account menu: click the user's name or avatar in the app shell.
2. Click **Sign out**.
   - **Expected:** the browser returns to **http://127.0.0.1:18240/login** and shows the
     **Sign in** heading.
3. Click **Email** and type `alpha-XX@example.com`, using your two letters for `XX`.
4. Click **Password** and type `Passw0rdOne`.
5. Click the **Sign in** button.
   - **Expected:** you land on the dashboard, and the left navigation shows **Reports**.
   - **Expected:** the sign-in has written an `auth.login` row for `Alpha Admin`. You will see it
     in TC-2.

## TC-2 — Reports shows the Activity log section


1. From the dashboard, click **Reports** in the left navigation.
   - **Expected:** the URL is **http://127.0.0.1:18240/reports**.
2. Scroll to the bottom of the page.
   - **Expected:** a heading reads **Activity log**. Below it is a **Download CSV** button,
     enabled, and a filter bar with the labels **From**, **To**, **Actor**, **Action**,
     **Entity type**, **Entity id**, a button **Apply filters**, and a button **Clear**.
3. Look at the table under the filters.
   - **Expected:** rows are present. The newest rows are at the top. Each row has a **When (UTC)**
     value, a **Who** value of `Alpha Admin`, and an **Action** value.
   - **Expected:** the rows include `auth.login` (from the sign-in in TC-1A, the newest) and
     `org.created` (from the signup in TC-1).
   - **Expected:** the line above the table reads "Showing the newest … of … matching rows."

## TC-3 — Filter the preview by action

Runs in the same session as TC-1A and TC-2, so `auth.login` rows exist.

1. On the Reports page, click the **Action** field and type `auth.login`.
2. Click **Apply filters**.
   - **Expected:** every row in the table shows the action `auth.login`. No row shows `org.created`.
3. Click **Clear**.
   - **Expected:** the **Action** field is empty, and the table again shows more than one kind of action.

## TC-4 — Filter by date range

1. Click the **From** field and enter today's date in the format the browser shows.
2. Click the **To** field and enter yesterday's date.
3. Click **Apply filters**.
   - **Expected:** the table shows **No activity matches these filters.**
4. Click **Clear**.
   - **Expected:** rows reappear.
5. Click **From**, type a date more than ten years ago, and click **To** and type the same date
   as **From**, then click **Apply filters**.
   - **Expected:** still **No activity matches these filters.**

## TC-5 — Download the CSV and check its contents

1. Click **Clear** so no filter is applied.
2. Click **Download CSV**.
   - **Expected:** the browser saves a file whose name starts with `activity-log-` and ends with `.csv`.
3. Open the file in a text editor.
   - **Expected:** the file is UTF-8 with a byte-order mark (BOM) at the very start. The BOM is
     three invisible bytes (`EF BB BF`) that tell Excel the file is UTF-8. It is **not** a
     corruption and is **not** part of the header. Some editors show it as a stray `ï»¿` or a
     zero-width character before `created_at`. Ignore it.
   - **Expected:** the first line, after the BOM, is exactly:
     `created_at,seq,actor_kind,actor_user_id,actor_name,actor_email,actor_label,action,entity_type,entity_id,detail,prev_hash,entry_hash`
   - **Expected:** the following lines are rows. The `actor_name` column of the rows you made
     reads `Alpha Admin`, and `actor_email` reads `alpha-XX@example.com`.
4. Open the file in a spreadsheet application (Excel or LibreOffice).
   - **Expected:** the column headers are in the first row, with `created_at` in cell A1. The
     BOM does not appear as a separate character or column.
   - **Expected:** a name with an accent or other non-ASCII character, if present, shows
     correctly. This is why the file has the BOM: the file is encoded as UTF-8 with a BOM
     (`utf-8-sig`), so Excel reads non-ASCII correctly.

## TC-6 — The CSV honours the filters

1. On Reports, click **Action**, type `auth.login`, and click **Apply filters**.
2. Click **Download CSV**.
3. Open the file.
   - **Expected:** every data row has `auth.login` in the `action` column. No other action appears.

## TC-7 — The export is recorded in the log

1. On Reports, click **Clear**.
2. Click **Download CSV** and wait for the download to finish.
3. Click **Action**, type `activity.exported`, and click **Apply filters**.
   - **Expected:** at least one row shows the action `activity.exported`, with **Who** set to
     `Alpha Admin`. Its detail includes `"row_count"`.

## TC-8 — Organisation B cannot see organisation A's rows

1. Open a **new private window**. Go to **http://127.0.0.1:18240/signup**. Fill in
   **Your name** as `Beta Admin`, the email `beta-XX@example.com`, the password, organisation
   name `Test Bank Beta XX`, and the second GST value from the setup section. Click the button that
   creates the organisation.
2. Go to **http://127.0.0.1:18240/reports** and scroll to **Activity log**.
   - **Expected:** the table shows rows whose **Who** value is `Beta Admin`. It shows no row
     whose **Who** is `Alpha Admin`.
3. Click **Download CSV** and open the file.
   - **Expected:** the file does not contain the text `alpha-XX@example.com`.
     (Use your own two letters for `XX`.)

## TC-9 — Invalid date is refused with a readable message

The date fields in the browser only accept real dates, so check the API's message directly.

1. In the organisation B window, go to **http://127.0.0.1:18240/reports**.
2. Open the browser developer tools and go to the **Console** tab.
3. Paste this line and press Enter:
   `fetch('/api/activity?date_from=not-a-date', {headers:{Authorization:'Bearer '+localStorage.getItem('ar_token')}}).then(r=>r.status+' '+JSON.stringify(r.headers.get('content-type')) + ' ' + r.text()).then(console.log)`
   - **Expected:** the logged text starts with `400` and contains
     `date_from must be a date in YYYY-MM-DD form`.
4. Go to **http://127.0.0.1:18241/api/activity** in a new tab with no session.
   - **Expected:** the page shows `Not authenticated` (HTTP 401). The route requires a login.

## TC-10 — Reports is still reachable without the Activity log breaking it

1. Go to **http://127.0.0.1:18240/reports**.
   - **Expected:** the existing **Verdict history** heading and its three summary cards still
     appear above the Activity log section.

## What is not covered by these manual steps

- The 50,000-row cap. It is covered by `tests/test_activity_export.py::test_export_is_refused_over_the_cap_not_truncated`.
- Viewer and no-role permissions. Covered by `tests/test_activity_export.py::test_viewer_can_export_and_roleless_caller_cannot`.
- Automated runs: `webui/e2e/72-activity-log.spec.ts` and `tests/test_activity_export.py`.
