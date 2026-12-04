# #26 — Manual UI test cases: email reminders and approval requests

Covers: approval-request email when a document version is submitted for approval, and task
reminder email (due within three days, and overdue). No new UI was added; each case uses an
existing screen.

## Blockers to fix before running (read first)

- Ports: the UI runs on **18260** and the API on **18261**. `<UI>` below means `http://127.0.0.1:18260`
  and `<API>` means `http://127.0.0.1:18261`.
- The web UI has no button that runs the maintenance pass. Reminders are produced by the API
  scheduler, which runs once when the API starts (catch-up) and then every 60 minutes. Each
  reminder case therefore ends with a restart of the API.
- The scheduler is off in the local env (`SCHEDULER_ENABLED=false`). Set it to `true` for these cases.
- The database is `sr_auditrail_test_26`. It must answer before the stack is started.

## Reading the log and the SMTP sink

- **Startup log.** The file keeps every earlier start. Judge only the latest startup window: from the
  last `Waiting for application startup.` line to the next `Application startup complete.` line after it.
  Lines from earlier starts (for example `Outbound email is disabled` from before S2 was set) do not count.
- **Quoted-printable mail.** The sink stores bodies as quoted-printable. A line ending in `=` is a soft
  line break, not the end of the line. Before checking text in a mail body, join each line that ends in
  `=` with the line after it, and drop the `=`. A sink line such as `Review and decide here: <UI>/docu=`
  followed by `ments/<id>` is the link `<UI>/documents/<id>`, not a truncated link.

## Setup (once)

S1. Start a local SMTP sink that captures mail without sending it anywhere. For example, with
    `aiosmtpd` installed: `python -m aiosmtpd -n -l 127.0.0.1 -p 1025`. Leave it running. It prints
    each message it receives.

S2. In `api/.env` (never commit this file), set:
    - `SMTP_HOST=127.0.0.1`
    - `SMTP_PORT=1025`
    - `SMTP_STARTTLS=false`
    - `MAIL_FROM=hello@srassociates.co`
    - `PUBLIC_BASE_URL=<UI>`
    - `SCHEDULER_ENABLED=true`

    Start the API. In the latest startup window of the log (see "Reading the startup log" below),
    there must be no line containing `Outbound email is disabled`.

S3. In the tenant, make sure these people records exist, each with a real email address:
    **Approver A** (`approver-a@example.test`), **Approver B** (`approver-b@example.test`), and
    **Doc Owner** (any address). Create them under People in the web UI if they are missing.

S4. Sign in to `<UI>/login` as an administrator of the tenant, using the credentials your
    environment provides. Credentials are not written in this file.

## Case 1 — Submitting a version for approval emails each approver once

1. Open `<UI>/documents`. Click **New document**.
2. In **Title**, type `Information Security Policy`. In **Owner**, choose **Doc Owner**. Leave
   **Type** as `Policy`. Click the save button in the form.
   Expected: the page moves to `<UI>/documents/<id>`. The open version shows `1.0` and status `DRAFT`.
3. Click **Request approval**. In the dialog, tick **Approver A** and **Approver B**. Click the
   **Threshold** `+` button once so it reads `1`. Click **Request 1 of 2 approval**.
   Expected: the dialog closes. The approval panel shows `0 of 1 required`. No error message.
4. Look at the SMTP sink console.
   Expected: exactly two messages.
   - To `approver-a@example.test`, subject `Approval requested: Information Security Policy v1.0`.
   - To `approver-b@example.test`, the same subject.
   Each body contains the line `Review and decide here: <UI>/documents/<id>`, with the same `<id>` as step 2.
   Check this after unfolding the quoted-printable soft line breaks (see "Reading the log and the SMTP sink").
5. Open one of those links in a new tab.
   Expected: `<UI>/documents/<id>` opens showing the same document. If you are signed out, you are
   sent to the login page first.

## Case 2 — Submitting still works, and sends no mail, when mail is off

1. Stop the API. In `api/.env`, set `SMTP_HOST=` (empty). Start the API.
2. Check the API startup log, in the latest startup window only (see "Reading the startup log").
   Expected: that window contains `Outbound email is disabled (SMTP_HOST not set)`.
3. Repeat Case 1 steps 1–3 with the title `Access Policy`.
   Expected: the submit succeeds and the approval panel shows `0 of 1 required`.
4. Look at the SMTP sink console.
   Expected: no message from step 3.
5. Restore `SMTP_HOST=127.0.0.1` and restart the API before the next case.

## Case 3 — Due-soon reminder is sent once

1. Open `<UI>/tasks`. Click **New task**. In **Title \***, type `Quarterly access review`.
   In **Assignee**, choose **Approver A**. Set the due-date input to a date two days after today.
   Click **Create task**.
   Expected: the task appears in the list with that next-due date.
2. Restart the API (stop it, then start it again). Startup runs the maintenance pass once.
3. Look at the SMTP sink console.
   Expected: one message to `approver-a@example.test` with subject
   `Due <the date two days from today>: Quarterly access review`. The body contains `<UI>/tasks`.
4. Restart the API a second time.
   Expected: no second message to `approver-a@example.test` for this task.

## Case 4 — No reminder for a task due more than three days out

1. Open `<UI>/tasks`. Click **New task**. Title `Far away review`, assignee **Approver B**, due
   date ten days after today. Click **Create task**.
2. Restart the API.
3. Look at the SMTP sink console.
   Expected: no message whose subject contains `Far away review`.

## Case 5 — Overdue task emails the assignee

1. Open `<UI>/tasks`. Click **New task**. Title `Overdue check`, assignee **Approver B**, due date
   yesterday. Click **Create task**.
2. Restart the API.
3. Look at the SMTP sink console.
   Expected: a message to `approver-b@example.test` with subject `Overdue: Overdue check`.
   Expected in `<UI>/tasks`: the task's run is now shown as overdue.
4. Restart the API again.
   Expected: no second `Overdue: Overdue check` message.

## Case 6 — A mail failure does not undo the action

1. In `api/.env`, set `SMTP_PORT=1026`, a port where nothing listens. Start the API.
2. Repeat Case 1 steps 1–3 with the title `Failure check`.
   Expected: the submit succeeds. The approval panel shows `0 of 1 required`. No error in the UI.
3. Check the API log.
   Expected: a warning `email ... not sent:` naming the connection error.
4. Restore `SMTP_PORT=1025` and restart the API.

## Pass criteria

Cases 1–6 match their expected results. A mismatch is a bug in this change, unless it comes from
one of the blockers at the top of this file.
