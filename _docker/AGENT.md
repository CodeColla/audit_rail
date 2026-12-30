# The auditrail-agent and the bundled Fleet (1.4.0, #56)

Security → **Servers** in AuditRail lists your servers, their CIS-lite hardening checks, patch
state, admins, listening ports, antivirus status, file hashes and host CVEs. The data comes from
**osquery**, managed by a **Fleet** server that AuditRail runs for you, headless, next to the API.
Your users only ever see AuditRail's screens. Nothing in this stack calls the internet.

Since 1.6.0 (#96) agents report in **through the main site on 443 by default**: the customer's
nginx already sends every `/api/*` request to `audit-rail-api`, and every agent path starts with
`/api`, so the API relays agent traffic to Fleet itself. No nginx change, no firewall change.

```mermaid
flowchart LR
  A["Fleet agent (orbit + osqueryd)"] -- "HTTPS :443, site's normal cert" --> NX["Customer nginx (unchanged)"]
  NX -- "/api/* (existing route)" --> API["audit-rail-api"]
  API -- "agent relay: /api/osquery/*, /api/v1/osquery/*, /api/fleet/orbit/*, HEAD device ping" --> F["audit-rail-fleet :8080 (internal)"]
  API -- "Fleet REST sync" --> F
```

The dedicated gateway stays available for air-gapped or LAN-only installs ("Dedicated agent
port" in Add server):

```
your servers                          the AuditRail host
────────────                          ──────────────────────────────────────────────────────
auditrail-agent  ── TLS :8443 ──▶  audit-rail-agent-gateway (nginx)   ← the profile's ONLY published port
(orbit+osqueryd)                       │  forwards /api/osquery/*, /api/v1/osquery/*,
                                       │  /api/fleet/orbit/*, HEAD device ping — 403 for the rest
                                       ▼
                                    audit-rail-fleet ── audit-rail-fleet-mysql, -redis
                                       ▲   (no ports; internal networks only)
                                       │ Fleet REST API, token in AuditRail (encrypted)
                                    audit-rail-api ── audit-rail-agent-builder (no ports)
                                                        internal CA · fleetctl package
```

Both transports let through exactly the same requests, from one list
(`api/domain/agent_paths.py`, mirrored in `_docker/agent/gateway.nginx.conf`; a test compares
the two): the three agent prefixes above with GET, POST or HEAD, plus fleetd's device ping
`HEAD /api/latest/fleet/device/<token>/ping`.

* **Off by default.** Every service is in the Compose profile `agent`. Without it nothing here
  starts and AuditRail behaves exactly as before.
* **No Fleet UI.** Fleet cannot switch its web UI off, so it is made unreachable instead: Fleet
  publishes no port, and neither the relay nor the gateway passes `/`, `/api/v1/fleet/*`, the
  rest of `/api/latest/*`, `/assets`, `/device`, Fleet Desktop paths or anything else that is
  not an agent endpoint (the gateway answers 403; the relay has no route for them, so 404).
  Requests whose raw path or query contains `..`, `//`, a backslash or `%2e`/`%2f`/`%5c` are
  refused (403) before routing.
* **The relay** (`AGENT_RELAY_ENABLED`, on whenever `FLEET_INTERNAL_URL` is set) needs no
  AuditRail login: Fleet authenticates agents by the enrol secret and node key, and an
  AuditRail token or cookie is stripped before anything reaches Fleet. It streams bodies both
  ways (16 MiB limit, like the gateway), allows 64 relayed requests at once (then 503 with
  `Retry-After: 5`, which agents retry), never touches the AuditRail database, and logs one
  DEBUG line per request with no body, query string or device token. uvicorn's access log
  skips these paths. `AGENT_RELAY_ENABLED=false` turns it off: every relay path then answers 404.
* **Offline.** Packages are built by `fleetctl package --disable-updates` from orbit/osqueryd
  copies baked into the builder image, so a target server never auto-updates and never calls
  `updates.fleetdm.com`. Fleet's vulnerability-feed download is disabled; analytics are turned
  off when AuditRail pairs with it. Install scripts download only from your AuditRail server.
* **One organisation.** Free Fleet has no teams, so one bundled Fleet serves one AuditRail
  organisation (`AGENT_BOUND_TENANT_ID`, defaulting to the only one). Other organisations can
  still connect an **external** Fleet in Integrations.

## 1. Turn it on

Requirements: Docker Compose ≥ 2.20, about 1–1.5 GB RAM free (MySQL ~500 MB, Fleet ~200 MB;
an `.msi` build briefly needs ~1 GB more), a few GB of disk.

```bash
./_docker/scripts/service_ctl.sh build 5     # the package builder image (needs internet, once)
./_docker/scripts/service_ctl.sh up 5        # creates _docker/env/agent.env with random secrets
```

`up 5` copies `_docker/env/agent.env.example` to `_docker/env/agent.env` on first use and fills
every empty secret (`FLEET_MYSQL_PASSWORD`, `FLEET_MYSQL_ROOT_PASSWORD`,
`FLEET_SERVER_PRIVATE_KEY`) with `openssl rand -hex 32`. It never overwrites a value that is
already set. Keep that file with your backups.

Everything on one host instead:

```bash
docker compose -f _docker/compose/audit-rail-onprem.compose.yml \
  --env-file _docker/env/agent.env --profile agent up -d
```

Then tell the API about it in `_docker/env/api.env` and restart the API:

```ini
FLEET_INTERNAL_URL=http://audit-rail-fleet:8080
AGENT_BUILDER_URL=http://audit-rail-agent-builder:8090
AGENT_PUBLIC_URL=https://auditrail.corp.lan     # how your servers reach AuditRail, over HTTPS
AGENT_PORT=8443                                 # same as AGENT_PORT in agent.env
# AGENT_RELAY_ENABLED=true                      # the 443 relay (default); false = 8443 only
```

For the main-site (443) transport, `AGENT_PUBLIC_URL` (else `PUBLIC_BASE_URL`) must be the site
at the **root** of its host, `https://audit.example.com` with no path: agents add `/api/...` to
it. Add server says what to change if it is not.

Finally, in AuditRail: **Integrations → Fleet (osquery) → Enable bundled Fleet**. Enter the LAN
hostname(s) or IP(s) your servers will use to reach this host (for example
`auditrail.corp.lan, 10.0.0.5`). AuditRail then:

1. pairs with the builder (accepted once; the builder refuses any second pairing),
2. has the builder issue the gateway's TLS certificate for those names from its internal CA,
3. sets Fleet up with a generated admin password and analytics off,
4. creates an API-only Fleet user and stores its token encrypted,
5. creates the enrol secret and applies AuditRail's policy and query packs.

If a step fails, fix the cause and press **Enable** again: it resumes where it stopped.

## 2. Firewall

| From | To | Port | Why |
|---|---|---|---|
| each server | the AuditRail site | 443/tcp (your UI) | the agent reporting in through the main site (default), and the install one-liner |
| each server | the AuditRail host | `AGENT_PORT` (8443/tcp) | **only** for packages built with "Dedicated agent port (8443)" |

Nothing else, in either direction. The agent needs no inbound port on the server and no
internet access. With the default you open nothing new: servers reach the same HTTPS address
people do. Open inbound `AGENT_PORT` on the AuditRail host (from your server subnets only) only
if you use the dedicated-port option.

**Existing hosts keep their 8443 URL.** The address is baked into each package, so agents
installed from a 1.4.0–1.5.0 package keep reporting to 8443 until they are reinstalled. To move
a host to 443, build a new "Through the main site" package and install it on that host.

**Scale.** Every check-in passes through the API. That is fine for dozens to low hundreds of
devices; revisit at ~100+ devices (separate path/domain or the dedicated gateway).

**What a package trusts.**

| Option | `--fleet-certificate` | Use when |
|---|---|---|
| Through the main site (default) | none: the CA bundle **shipped inside the agent** | the site's certificate comes from a public CA |
| Through the main site + custom CA | the uploaded company CA | the site's certificate comes from an internal company CA |
| Dedicated agent port | AuditRail's internal agent CA | the 8443 gateway (its certificate is from that CA) |

The agent does **not** use the Windows or macOS certificate store, so a company CA that
Windows trusts through group policy still has to be uploaded ("Use a custom CA certificate…" in
Add server, PEM, CA certificates only, ≤ 32 KB; shown by its SHA-256 fingerprint). Packages
already built keep the CA they were built with.

## 3. Install the agent

Security → **Servers → Add server** builds a package for the OS you pick (`.deb`, `.rpm`, `.msi`
or `.pkg`) and gives you two ways to install it:

**LAN one-liner** (the link works for 24 hours and 10 downloads by default; the token is shown
once — copy it then):

```bash
# Linux / macOS, as root. TLS is pinned to your AuditRail server's public key.
curl -k --pinnedpubkey 'sha256//<pin>' --proto '=https' -fsSL \
  'https://auditrail.corp.lan/api/agent/i/<tenant>.<token>/install.sh' | sudo bash
```

```powershell
# Windows PowerShell 5.1, as Administrator. TLS is pinned to the certificate's SHA-256.
[Net.ServicePointManager]::ServerCertificateValidationCallback={...}; iex (irm '.../install.ps1')
```

`-k` skips the CA chain because your AuditRail certificate may be internal; the pin is still
enforced and is stricter than a CA check. The script checks the package's SHA-256 before
installing it, and every URL in it points at your AuditRail server.

**Download the package** and copy it over (SCP, USB), then:

| OS | Install |
|---|---|
| Ubuntu / Debian | `sudo dpkg -i auditrail-agent-deb-<ver>.deb` |
| RHEL / Rocky / Alma | `sudo rpm -Uvh auditrail-agent-rpm-<ver>.rpm` |
| Windows | `msiexec /i auditrail-agent-msi-<ver>.msi /qn /norestart` (Administrator) |
| macOS | `sudo installer -pkg auditrail-agent-pkg-<ver>.pkg -target /` |

The server appears in Security → Servers within a few minutes. Policies are evaluated about once
an hour; inventories (users, ports, file hashes, ...) are collected daily. AuditRail syncs with
the bundled Fleet **every 15 minutes** (since 1.6.0, #97; it was daily), which refreshes online
status and the latest policy and report results. It does not make the checks themselves run
every 15 minutes: Fleet still evaluates policies about hourly and report queries daily. An
external Fleet syncs daily by default and can be set to as often as every 15 minutes. Evidence
snapshots are only written when the data changed, so the shorter interval does not multiply them.

Servers are tagged **Server** or **Workstation** from what Fleet reports: macOS is a workstation,
Windows is a server only when its OS name says "Server", and Linux is a server unless a laptop or
desktop chassis is known. Correct a host in its drawer (**Type**); the tag survives every sync,
and "(auto: …)" puts it back. **Create & link asset** in the drawer, or in the table's Asset
column, files the host in the asset register (virtual asset, hostname, first IPv4, OS and
hardware serial in the description) and links it; when an asset with that hostname already
exists, AuditRail offers to link that one instead.

Good to know:

* The installed product and service are Fleet's: package **`fleet-osquery`**, service
  **`orbit`** (Windows: "Fleet osquery"). Only the file names say auditrail-agent.
* `.msi` and `.pkg` are **unsigned** (they are built offline): Windows SmartScreen and macOS
  Gatekeeper will warn. Install from the command line as above.
* Packages are amd64 / x86_64 (macOS packages are universal).
* Fleet Desktop is not included, so nothing appears in the user's tray or menu bar.

## 4. Uninstall

| OS | Uninstall |
|---|---|
| Ubuntu / Debian | `sudo apt remove --purge fleet-osquery` (or `sudo dpkg --purge fleet-osquery`) |
| RHEL / Rocky / Alma | `sudo rpm -e fleet-osquery` |
| Windows | Settings → Apps → **Fleet osquery** → Uninstall, or `msiexec /x {product-code} /qn` |
| macOS | `sudo launchctl bootout system/com.fleetdm.orbit; sudo rm -rf /opt/orbit /usr/local/bin/orbit /Library/LaunchDaemons/com.fleetdm.orbit.plist; sudo pkgutil --forget com.fleetdm.orbit.base.pkg` |

Then remove the server in AuditRail (Servers → the server → **Remove**). Remove it in AuditRail
*after* uninstalling: an agent that is still installed enrols again and reappears.

## 5. Certificates and secrets

**The internal CA** lives in the `agent_pki` volume and is baked into every package (agents
trust the CA, not the gateway's certificate). Back it up. If it is lost, every agent must be
reinstalled.

**A new LAN hostname or IP** for the AuditRail host: Integrations → Fleet → **Re-issue gateway
certificate** with the new list. The gateway reloads within ten seconds; installed agents keep
working because the CA did not change. Packages built before the change still call the old
name, so build new ones for new servers.

**Rotating the CA** (compromise, or the 10-year lifetime ending): this re-enrols everything.

1. Build nothing new for now. Stop the builder: `docker stop audit-rail-agent-builder`.
2. Move the old CA aside: `docker run --rm -v <project>_agent_pki:/pki alpine sh -c 'mkdir -p /pki/old && mv /pki/ca.* /pki/old/'`
   (keep `pairing.sha256` so the builder stays paired).
3. Start the builder (`service_ctl.sh up 5`); it creates a new CA. Re-issue the gateway
   certificate (above) — from that moment old agents can no longer connect.
4. Build new packages and reinstall them on every server.

**The enrol secret**: Servers → Enrolment packages → revoke a package with **"also rotate the
enrol secret"**. Every package built before that can no longer enrol a *new* server; servers
already enrolled keep reporting.

**Re-pairing from scratch** (moving AuditRail to a new database, or "already paired" /
"already set up" errors): `service_ctl.sh down 5`, remove the `agent_pki`, `agent_gateway_tls`
and `fleet_mysql` volumes, `up 5`, and enable again. Every agent must be reinstalled.

## 6. Host CVEs offline

Fleet matches installed software against NVD/CPE/OVAL/MSRC feeds, which it normally downloads.
Here that download is off (`FLEET_VULNERABILITIES_DISABLE_DATA_SYNC=true`), so CVE results are
only as fresh as the feed files in the `fleet_vulndb` volume. Copy a feed bundle into it with
each AuditRail release (or from any machine with internet that runs the same Fleet version),
then restart `audit-rail-fleet`. Security → Servers shows "CVE data as of …" so nobody mistakes
stale data for a clean bill of health.

## 7. Offline images

Build where there is internet, ship the images, load them on the air-gapped host:

```bash
./_docker/scripts/service_ctl.sh build 5
docker pull fleetdm/fleet:v4.75.0 mysql:8.0.40 redis:7.4-alpine nginx:1.27-alpine
docker save audit-rail-agent-builder fleetdm/fleet:v4.75.0 mysql:8.0.40 redis:7.4-alpine \
  nginx:1.27-alpine | gzip > auditrail-agent-images.tar.gz
sha256sum auditrail-agent-images.tar.gz > auditrail-agent-images.tar.gz.sha256
# on the target:
sha256sum -c auditrail-agent-images.tar.gz.sha256 && docker load < auditrail-agent-images.tar.gz
```

The builder image carries orbit and osqueryd for Linux, Windows and macOS (verified through
Fleet's TUF signatures when the image is built). At runtime it signs a small update repository
of its own over exactly those files and serves it on `127.0.0.1` inside the container, because
`fleetctl package` insists on reading one; packages built from it carry `--disable-updates`, so
no installed agent ever contacts it. To move agents to a newer orbit/osquery, rebuild the image.

## 8. Backups

Back up with the AuditRail database: `fleet_mysql` (hosts and their history), `agent_pki` (the
CA), `fleet_vulndb` (the feed) and `_docker/env/agent.env` (the MySQL password). `agent_builds`
and `agent_tuf` are caches and can be dropped.

## 9. Troubleshooting

| Symptom | Look at |
|---|---|
| "Enable bundled Fleet" is missing in Integrations | `FLEET_INTERNAL_URL` / `AGENT_BUILDER_URL` set in api.env? More than one organisation and `AGENT_BOUND_TENANT_ID` unset? |
| A package stays "Building" | `docker logs audit-rail-agent-builder`; an `.msi` takes a few minutes |
| "One-liner unavailable" | `AGENT_PUBLIC_URL` must be an `https://` URL the API can reach |
| An agent never appears (main site) | from the server: `curl -I https://<site>/api/fleet/orbit/ping` should say 200 (404 = relay off or `FLEET_INTERNAL_URL` unset; 502/504 = the API cannot reach Fleet); certificate errors = the site's CA is not public, upload it as a custom CA; on Linux `journalctl -u orbit` |
| An agent never appears (8443) | from the server: `curl -k https://<host>:8443/api/fleet/orbit/ping -I` should say 200; on Linux `journalctl -u orbit` |
| Large `log` posts get 413 through the main site | the customer nginx's `client_max_body_size` is below osquery's batch; raise it there, or lower `logger_tls_max_lines` in Fleet's agent options |
| Relay answers 503 | more than 64 agent requests at once; agents retry after 5 s. Sustained, see the scale note in §2 |
| 403s from the gateway or the relay | expected for anything that is not an agent endpoint. The device ping is let through as `HEAD /api/latest/fleet/device/<token>/ping` only; a GET to it, or any other device/desktop path, is still 403 |

## 10. Custom checks (1.6.0, #92)

An Admin can add their own host checks under **Compliance → Control tests → New custom check**,
either from a template (Windows lockout threshold, Linux faillock, a service running, a registry
value, a file not world-writable, a package installed or absent, a kernel parameter) or as their
own osquery SQL. Each one is a control test like the built-in ones: linked controls, an owner,
exceptions, a finding when it fails and evidence when it passes.

**What runs on the hosts.** AuditRail pushes each enabled check to the **bundled** Fleet as one
global policy named `AuditRail custom · <slug>`, limited to the operating systems ticked for it.
Fleet then has every matching agent run that SQL with osquery, about hourly, exactly like the
built-in `AuditRail · …` policies. **A host passes when the query returns at least one row**;
zero rows is a fail. Results come back with the normal sync (every 15 minutes) as hardening
checks `custom.<slug>`, shown in the server drawer under **Custom** with the check's severity.

* Only the bundled Fleet. An external Fleet is read-only to AuditRail and never gets a custom
  policy; with no bundled Fleet a custom check is Skipped.
* A change to the SQL or the systems is pushed with the next sync, or at once with **Push now**
  on the test's page. The old results are cleared, because they belong to the old SQL.
* Disabling or deleting a check removes its policy from Fleet and clears its host results.
  Delete keeps the control test (disabled) with its runs, its evidence and the query history.
* Every version of the SQL that ever went to hosts is kept, read-only, under **History**. The
  activity log records the query's SHA-256, never the query text.
* The pack sync and the custom sync never touch each other's policies: the pack clean-up only
  retires `AuditRail · …` names and the custom one only `AuditRail custom · …` names. A policy
  of your own in Fleet, under any other name, is left alone by both.

**Guardrails** (checked when the check is saved, and again on every change):

* Authoring or changing the SQL or the systems needs **Control tests → Add**, which only the
  Admin role has by default. An Editor can rename, re-link, enable/disable and push, but not
  change what runs. Deleting needs **Control tests → Delete** (Admin).
* One read-only statement: it must start with `SELECT` or `WITH`; one trailing `;` at most; at
  most 8 KB. `INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `CREATE`, `DROP`, `ALTER`, `ATTACH`,
  `DETACH`, `PRAGMA` and `VACUUM` are refused anywhere outside a string or a comment, as are
  `load_extension()`, `readfile()`, `writefile()` and `fts3_tokenizer()`.
* Only osquery's **core tables**. Extension and ATC tables are refused, and so are the tables
  that reach the network or pull files off the host: `curl`, `curl_certificate`, `carves`, the
  cloud-metadata tables and `prometheus_metrics`. `yara` with `sigurl` is refused (rules must be
  local). `file` and `hash` with a whole-drive glob (`/%`, `C:\%`) are refused: they would walk
  every file on every host.
* A heavy query can still load every host. Keep queries narrow (an exact `path`, a `name =`),
  and rely on Fleet's own per-query timeout as the last line.

If a core table you need is refused, it is missing from the allow-list in
`api/domain/osquery_guard.py`; that list follows osquery 5.x.
