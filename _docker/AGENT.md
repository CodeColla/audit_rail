# The auditrail-agent and the bundled Fleet (1.4.0, #56)

Security → **Servers** in AuditRail lists your servers, their CIS-lite hardening checks, patch
state, admins, listening ports, antivirus status, file hashes and host CVEs. The data comes from
**osquery**, managed by a **Fleet** server that AuditRail runs for you, headless, next to the API.
Your users only ever see AuditRail's screens. Nothing in this stack calls the internet.

```
your servers                          the AuditRail host
────────────                          ──────────────────────────────────────────────────────
auditrail-agent  ── TLS :8443 ──▶  audit-rail-agent-gateway (nginx)   ← the ONLY published port
(orbit+osqueryd)                       │  forwards /api/osquery/*, /api/v1/osquery/*,
                                       │  /api/fleet/orbit/* — 403 for everything else
                                       ▼
                                    audit-rail-fleet ── audit-rail-fleet-mysql, -redis
                                       ▲   (no ports; internal networks only)
                                       │ Fleet REST API, token in AuditRail (encrypted)
                                    audit-rail-api ── audit-rail-agent-builder (no ports)
                                                        internal CA · fleetctl package
```

* **Off by default.** Every service is in the Compose profile `agent`. Without it nothing here
  starts and AuditRail behaves exactly as before.
* **No Fleet UI.** Fleet cannot switch its web UI off, so it is made unreachable instead: Fleet
  publishes no port, and the gateway answers 403 to `/`, `/api/v1/fleet/*`, `/api/latest/*`,
  `/assets`, `/device`, Fleet Desktop paths and anything else that is not an agent endpoint.
  Requests whose raw path contains `..`, `//`, a backslash or `%2e`/`%2f`/`%5c` are refused
  before routing.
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
```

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
| each server | the AuditRail host | `AGENT_PORT` (8443/tcp) | the agent reporting in |
| each server | the AuditRail host | 443/tcp (your UI) | only while installing, for the one-liner |

Nothing else, in either direction. The agent needs no inbound port on the server and no
internet access. On the AuditRail host allow inbound `AGENT_PORT` from your server subnets only.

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
an hour; inventories (users, ports, file hashes, ...) are collected daily, and AuditRail takes
its end-of-day snapshot on the connection's sync schedule (daily by default, minimum one hour).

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
| An agent never appears | from the server: `curl -k https://<host>:8443/api/fleet/orbit/ping -I` should say 200; on Linux `journalctl -u orbit` |
| Gateway logs show 403s | expected for anything that is not an agent endpoint — including Fleet Desktop's device ping |
