# GitHub connector (#36)

Collects read-only evidence about a GitHub organisation on a schedule (default: daily) and
files it in the evidence vault, tagged "Collected automatically by GitHub". Works with
github.com and GitHub Enterprise Server. Nothing is ever written to GitHub.

## What it collects

| Evidence | Suggested controls | Needs |
|---|---|---|
| Organisation security settings (2FA requirement, SAML SSO, repository defaults) | AM 3.a | Owner token for 2FA; SSO only on Enterprise Cloud |
| Members without 2FA | AM 3.a | Owner token |
| Organisation members (with roles) and outside collaborators | AM 8.a, AM 6.a | Members: read (outside collaborators: owner) |
| Organisation owners | AM 5.a | Members: read |
| Default-branch protection (classic protection and rulesets) on every repository | VP 5.a, AS 1.a | Repository Administration: read |

It also keeps an inventory of members (`github.member`) and repositories (`github.repo`),
visible on the connection's **Objects** tab.

Suggested controls are only suggestions: nothing is linked to a control until someone clicks
**Link** on the connection's Evidence tab (or links it from the evidence page).

## Option A: fine-grained personal access token

1. Signed in as an **organisation owner**, open *Settings → Developer settings → Personal
   access tokens → Fine-grained tokens → Generate new token*.
2. *Resource owner*: the organisation. *Repository access*: All repositories.
3. Permissions, all **Read-only**:
   - Organisation: **Members**, **Administration**
   - Repository: **Administration**, **Metadata**
4. If the organisation requires approval for fine-grained tokens, approve it under
   *Organisation settings → Personal access tokens → Pending requests*.
5. In AuditRail: *Integrations → GitHub → Connect*. Enter the organisation login, choose
   "Personal access token", paste the token, **Save & test**.

A token owned by a non-owner still works, but the 2FA requirement, the list of members without
2FA and outside collaborators are recorded as "not visible to this token" rather than guessed.

## Option B: GitHub App

1. *Organisation settings → Developer settings → GitHub Apps → New GitHub App*. No callback or
   webhook is needed (untick *Webhook → Active*).
2. Permissions (read-only): Organisation **Members**, **Administration**; Repository
   **Administration**, **Metadata**.
3. Generate a private key (a `.pem` download), then *Install App* on the organisation, for all
   repositories. The installation ID is the number at the end of the installation's URL.
4. In AuditRail choose "GitHub App" and enter the App ID, the installation ID and the full
   contents of the `.pem` file.

## GitHub Enterprise Server

Set **Base URL** to `https://<your-ghes-host>/api/v3`. If GHES uses an internal CA, paste its
CA certificate (PEM) under *TLS options*. Turning verification off is possible but shown as a
warning on the connection.

## Network

The AuditRail API container needs outbound HTTPS to `api.github.com` (or to your GHES host).
On a shared/cloud install (`INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false`) URLs that resolve to
private, loopback or link-local addresses are refused.

## Credentials

Tokens and keys are encrypted at rest with `INTEGRATIONS_SECRET_KEY` (AES-256-GCM) and are
never shown again after saving: the connection shows only its last four characters. Editing a
connection with the secret field left blank keeps the stored one. *Disconnect* deletes the
stored credentials and keeps every piece of evidence and history already collected.

## Errors you may see

| Kind | Usual cause |
|---|---|
| AUTH (401) | Token expired or revoked |
| AUTH (403) | Token lacks one of the permissions above (the sync finishes as *Partial*) |
| RATE_LIMIT | GitHub's API limit; the next scheduled sync retries |
| CONFIG | Wrong organisation login, a bad App private key, or a blocked URL |
| TLS | GHES certificate not trusted; add its CA under TLS options |
