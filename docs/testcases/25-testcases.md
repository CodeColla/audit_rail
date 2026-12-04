# Issue #25 — manual UI test cases (row-level security)

Written so a browser agent can follow them. Ports: UI `http://localhost:18250`, API
`http://127.0.0.1:18251`.

## Setup (once, by an operator with superuser rights)
1. Apply the migration as the owner: `psql "$OWNER_URL" -f db/migrations/25-row-level-security.sql`.
2. Set the app role's password out of band: `ALTER ROLE app_rw PASSWORD '<secret>';`.
3. In `api/.env` and `.env`, set `DATABASE_URL` to the `app_rw` URL and `DATABASE_OWNER_URL`
   to the owner URL. Never write the password into git.
4. Start the stack: `./start.sh`. The API must boot. If it refuses with "connected as ...
   owns N public table(s)", step 3 is wrong.
5. Seeded login for the walkthrough: use the admin account from `scripts/set_dev_password.py`
   (email `<ADMIN_EMAIL>`, password `<ADMIN_PASSWORD>`, supplied by the operator, not stored here).

## TC-1 · API boots as the non-owner role
1. Open a terminal in the repo root.
2. Run `curl -s http://127.0.0.1:18251/` .
   **Expected:** JSON `{"status":"ok","service":"Auditrail API","version":"0.1.0"}`.
3. Check the log of the API process.
   **Expected:** no `The API is connected as` error; startup completes.

## TC-2 · Login and organisation list
1. Open `http://localhost:18250/`.
2. Enter `<ADMIN_EMAIL>` in the email field and `<ADMIN_PASSWORD>` in the password field, then click **Sign in**.
   **Expected:** the dashboard loads and the organisation name appears in the header.
3. Click the user menu, then **Switch organisation** if it is shown.
   **Expected:** only organisations this login belongs to are listed.

## TC-3 · Data is shown for the signed-in organisation only
1. Signed in as in TC-2, open `http://localhost:18250/controls`.
   **Expected:** the control list loads with rows (the library is seeded per organisation).
2. Note the number of rows shown in the header (for example "95 controls").
3. Sign out. Sign up a second organisation (TC-5), then open `/controls` again.
   **Expected:** the new organisation sees its own library only, and the count is independent of step 2's count.

## TC-4 · Signup creates a fully seeded organisation
1. Open `http://localhost:18250/signup`.
2. Fill **Full name** `RLS Tester`, **Email** `rls-tester+<random>@example.com`, **Password** `Strong-pass-2026!`,
   **Organisation name** `RLS Test Org`, then click **Create account**.
   **Expected:** you land on the dashboard inside `RLS Test Org`. No error toast.
3. Open `http://localhost:18250/controls`.
   **Expected:** a populated control list (not empty, no "could not load" message).

## TC-5 · Cross-organisation isolation through the UI
1. Signed in as the TC-4 user, note the first control's ID in the URL when you open it (for example `/controls/<id>`).
2. Sign out. Sign in as `<ADMIN_EMAIL>` (the original org).
3. Open `http://localhost:18250/controls/<id-from-step-1>`.
   **Expected:** the page shows "not found" (HTTP 404 in the network tab). It must not show the other organisation's control.

## TC-6 · Public signing link still works
1. Using an attestation link the operator has generated (`/sign/<token>`), open `http://localhost:18250/sign/<token>`.
   **Expected:** the document preview loads, and the page does not ask for a login.
2. Reload the page.
   **Expected:** the same content loads again (viewing does not consume the link).

## TC-7 · Accept-invite still works
1. Using an invite link the operator has issued (`/accept-invite?token=<token>`), open it.
2. Set a password and submit.
   **Expected:** you are signed in and land on the dashboard of the inviting organisation.
3. Open the same link again.
   **Expected:** "This invitation link is no longer valid." The link is single-use.

## TC-8 · Guest auditor access
1. Signed in as `<ADMIN_EMAIL>`, open an assessment and invite an auditor guest (**Invite guest**), then copy the guest link.
2. Open the guest link in a private window.
   **Expected:** the assessment page loads for the guest, with the same content the admin sees for that assessment.

## TC-9 · Scheduler does not leak across organisations
This needs the API log.
1. Set `SCHEDULER_ENABLED=true` in `api/.env` and restart the API.
2. Watch the API log for a maintenance pass.
   **Expected:** one pass per organisation and no error lines naming another organisation's ID.

## Pass / fail record
Record each TC as PASS or FAIL with the step number and the observed text. A FAIL on TC-3 to TC-5 means RLS or the scope binding is broken; stop and report.
