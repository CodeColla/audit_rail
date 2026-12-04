# Manual test cases — #30 Outbound webhooks

Written so a browser agent can follow them. Each case lists its preconditions, numbered steps,
and the expected result after each step. Run them in order: TC-01 creates the organisation the
later cases use.

## Setup

1. Start the stack for this branch (developer machine, branch `30-outbound-webhooks`):
   - API on **http://127.0.0.1:18301**, UI on **http://127.0.0.1:18300**.
   - Database: `sr_auditrail_test_30` (set in `api/.env` and `.env`; never use any other database).
   - Start the API from the repo root: `.venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 18301`.
   - Start the UI from `webui/`: `VITE_PORT=18300 VITE_API_TARGET=http://127.0.0.1:18301 npm run dev -- --host 127.0.0.1`.
   - Expected: `http://127.0.0.1:18301/` returns `{"status":"ok", ...}`; `http://127.0.0.1:18300/` shows the sign-in page.
2. Start a receiver for the webhook calls. Save this as a file outside the repo, for example
   `/tmp/receiver.py`, and run `python3 /tmp/receiver.py`. It listens on **http://127.0.0.1:18399/hook**,
   answers `200` to every POST, and appends each request (headers and body) to `/tmp/receiver.log`:

   ```python
   from http.server import BaseHTTPRequestHandler, HTTPServer
   class H(BaseHTTPRequestHandler):
       def do_POST(self):
           body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
           with open("/tmp/receiver.log", "a") as f:
               f.write(f"--- {self.path}\n{dict(self.headers)}\n{body.decode()}\n")
           self.send_response(200); self.end_headers()
       def log_message(self, *a): pass
   HTTPServer(("127.0.0.1", 18399), H).serve_forever()
   ```

3. Use a fresh browser profile (or a private window) for each case that says "log in".

---

## TC-01 Create an organisation and sign in

**Preconditions:** Setup done. The organisation name below is new.

1. Open **http://127.0.0.1:18300/signup**.
2. In **Your name**, type `Webhook Tester`.
3. In **Work email**, type `webhook-tester@example.com`.
4. In **Password**, type `Passw0rdOne`.
5. In **Organisation name**, type `Webhook Test Org`.
6. Click **Create organisation** (or the signup submit button).
   - Expected: you land in the app; the left navigation shows **Admin**.
7. If you are not signed in, open **http://127.0.0.1:18300/login**, type the same email and password, and click **Sign in**.
   - Expected: the URL no longer contains `/login`.

## TC-02 The Webhooks section appears on the Admin page

**Preconditions:** TC-01 done, signed in.

1. Click **Admin** in the left navigation, or open **http://127.0.0.1:18300/admin**.
2. Scroll to the bottom of the page.
   - Expected: below the Masters cards there is a heading **Webhooks** and the text "AuditRail sends a signed JSON POST to these URLs ...".
   - Expected: an **Add endpoint** button is visible on the right of the heading.
   - Expected: the text **No endpoints yet.** is shown.

## TC-03 Validation: at least one event, and a valid URL

**Preconditions:** TC-02 done, on **http://127.0.0.1:18300/admin**.

1. Click **Add endpoint**.
   - Expected: a dialog titled **Add a webhook endpoint** opens.
2. In **URL**, type `http://127.0.0.1:18399/hook`.
3. Leave every **Events** checkbox unticked, then click **Create endpoint**.
   - Expected: red text **Pick at least one event.** appears in the dialog. No endpoint is created.
   - Wording note: the dialog shows "Pick at least one event." (with a full stop). The API's own message for the same rule is "pick at least one event type", and it appears only if the API is called directly, not through the dialog. A wording difference between the dialog and the API is expected and is not a failure.
4. Tick **task.completed**.
5. Clear **URL** and type `ftp://example.com/hook`, then click **Create endpoint**.
   - Expected: red text reading "the URL must start with https:// (or http:// for a local test)" appears. The dialog stays open.
6. Click **Cancel**.
   - Expected: the dialog closes and **No endpoints yet.** is still shown.

## TC-04 Create an endpoint and copy the secret once

**Preconditions:** TC-03 done, **Admin** page open, no endpoints.

1. Click **Add endpoint**.
2. In **URL**, type `http://127.0.0.1:18399/hook`.
3. In **Description (optional)**, type `QA receiver`.
4. Tick **task.completed** and **evidence.uploaded**.
5. Click **Create endpoint**.
   - Expected: the dialog closes. A panel titled **Copy this signing secret now** appears above the table. It shows a long random string and says it is shown only once.
   - Expected: the table has one row. Its URL is `http://127.0.0.1:18399/hook`, the description is `QA receiver`, the events are `task.completed` and `evidence.uploaded`, the status pill reads **ACTIVE**, and **Failures in a row** shows `0`.
6. Click **Copy**.
   - Expected: the button text changes to **Copied**.
7. Click **I have copied it**.
   - Expected: the secret panel disappears.

## TC-05 The secret is not shown again

**Preconditions:** TC-04 done.

1. Reload **http://127.0.0.1:18300/admin** (F5).
2. Scroll to **Webhooks**.
   - Expected: the endpoint row is still there.
   - Expected: no **Copy this signing secret now** panel, and no long random string in the table.

## TC-06 Send a test ping and check the signature

**Preconditions:** TC-05 done. The receiver from Setup step 2 is running. `/tmp/receiver.log` is empty or deleted.

1. In the endpoint row, click **Send test ping**.
   - Expected: a notice line below the heading reads **Test ping accepted (HTTP 200).**
   - Expected: the **Deliveries** section opens under the row, with one entry showing **webhook.test** and the status **DELIVERED**, and "Attempt 1 at ... : 200".
2. Open `/tmp/receiver.log` in a text viewer.
   - Expected: it contains one request to `/hook`. The headers include an event header with value `webhook.test`, a delivery-id header, and a signature header whose value starts with `sha256=`. The body is JSON with `"type":"webhook.test"`.
   - Header names are case-insensitive (HTTP), and the receiver logs them in lowercase-first form such as `X-Auditrail-Event`. Search the log case-insensitively for `x-auditrail-event`, `x-auditrail-delivery` and `x-auditrail-signature`. Do not search for the exact spelling `X-AuditRail-Event`; a miss on that spelling is not a failure.
3. Optional check: copy the secret from TC-04 step 5 (you have to note it then, since it is not shown again) and compute `sha256=` followed by the HMAC-SHA256 hex digest of the exact body bytes with that secret. It must equal the signature header.

## TC-07 A dead URL shows the failure and the attempt

**Preconditions:** TC-06 done.

1. Click **Add endpoint**. In **URL**, type `http://127.0.0.1:18398/dead`. Tick **task.overdue**. Type `Dead URL` in **Description**. Click **Create endpoint**. Click **I have copied it** when the secret panel appears.
2. In the new row, click **Send test ping**.
   - Expected: the notice reads **Test ping failed: ...** with a connection error (for example `URLError` or `Connection refused`).
   - Expected: the **Deliveries** section shows a **webhook.test** entry with status **FAILED**, and an attempt line with **no response** and the error text.
   - Expected: the **Failures in a row** column for this row still shows `0`. A test ping does not count toward auto-disable.

## TC-08 Disable and enable an endpoint

**Preconditions:** TC-04 done (the row for `http://127.0.0.1:18399/hook` is ACTIVE).

1. In that row, click **Disable**.
   - Expected: the status pill reads **DISABLED**. The button now reads **Enable**. No "Disabled automatically" text appears, because this was switched off by hand.
2. Click **Enable**.
   - Expected: the status pill reads **ACTIVE** again, and **Failures in a row** is `0`.

## TC-09 Receive a real event from a task

**Preconditions:** TC-04 done. The endpoint `http://127.0.0.1:18399/hook` is subscribed to **task.completed** and ACTIVE. `/tmp/receiver.log` is cleared.

1. Create a task that has a run. The easiest way is through the API from a terminal, using the token from the browser (DevTools → Local Storage → `ar_token`):
   `curl -s -X POST http://127.0.0.1:18301/api/tasks -H "Authorization: Bearer <ar_token>" -H "Content-Type: application/json" -d '{"title":"QA task","frequency":"MONTHLY","interval_count":1,"next_due_at":"2026-12-01"}'`
   - Expected: HTTP 201 with an `id`.
2. Complete its run: `GET http://127.0.0.1:18301/api/tasks/<id>` shows `runs[0].id`. Then `curl -s -X POST http://127.0.0.1:18301/api/tasks/<id>/runs/<run_id>/complete -H "Authorization: Bearer <ar_token>" -H "Content-Type: application/json" -d '{}'`.
   - Expected: `{"completed": true, ...}`.
3. Wait up to **30 seconds**. The delivery worker runs on the scheduler. In the development configuration, `SCHEDULER_ENABLED` is `false`, so the worker does not run automatically. In that case, skip to step 4 and note it.
4. If the scheduler is off: from the repo root run the command below. Run it from the repo root so `api/.env` is loaded. Do not paste raw `.env` values into the shell; `CORS_ORIGINS` is not plain JSON and makes the settings fail to load. `reflect_schema()` must run first because the schema is only reflected at API startup.
   `.venv/bin/python -c "from api.core.database import reflect_schema; from api.core.webhooks import flush_due_deliveries; reflect_schema(); print(flush_due_deliveries())"`
   - Expected: it prints `1` (or more).
5. Open `/tmp/receiver.log`.
   - Expected: a new request whose event header (search case-insensitively for `x-auditrail-event`) has the value `task.completed`, and a JSON body whose `data.task_id` equals the task id.
6. In the **Admin → Webhooks** row, click **Deliveries**.
   - Expected: a **task.completed** entry with status **DELIVERED**.

## TC-10 Delete an endpoint

**Preconditions:** TC-07 done (the "Dead URL" row exists).

1. In the **Dead URL** row, click **Delete**.
   - Expected: a browser confirm dialog asks "Delete this endpoint and its queued deliveries?".
2. Click **Cancel**.
   - Expected: the row remains.
3. Click **Delete** again, then **OK**.
   - Expected: the row disappears. The other endpoint is still in the table.

## TC-11 Auto-disable after repeated failures (optional, slow)

**Preconditions:** A task and an endpoint pointing at `http://127.0.0.1:18398/dead` subscribed to **task.overdue**.

1. Five tasks are needed, each with one overdue run. This is automated in pytest (`test_endpoint_is_disabled_after_five_failed_deliveries_and_says_why`). Mark this case as covered by the automated suite unless a manual run is required.
2. If run manually: after the fifth failed delivery in a row, the row shows the status pill **DISABLED** and the red text **Disabled automatically after 5 failed deliveries in a row. Fix the URL, then re-enable it.**

## TC-12 A member without organisation rights cannot manage webhooks

**Preconditions:** A second user with the **Member** role in the organisation (create one from **Admin → Users**, or use an existing non-admin account).

1. Sign in as that user and open **http://127.0.0.1:18300/admin**.
   - Expected: the Webhooks section shows the existing endpoints in read-only form, and there is **no** **Add endpoint** button, **no** **Send test ping**, **no** **Disable**, and **no** **Delete**.
   - Expected: a direct request `POST http://127.0.0.1:18301/api/webhooks` with that user's token returns HTTP 403.
   - Note: this case is covered by `test_members_without_org_rights_cannot_manage_webhooks`. If the Member role does not show the Admin page at all, record that and count the case as passed.

---

## Results log

| Case | Result | Date | Notes |
|------|--------|------|-------|
| TC-01 to TC-08 | | | |
| TC-09 | | | |
| TC-10 | | | |
| TC-11 | | | covered by pytest |
| TC-12 | | | covered by pytest |
