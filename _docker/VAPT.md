# Bundled vulnerability scanning (VAPT) — optional

AuditRail can run light, authorised vulnerability scans of an organisation's own estate and
put the results straight into **Security → Vulnerabilities**. The scanner is a separate,
optional container, `audit-rail-vapt`. It is **off by default**; an install that never starts
it (CloudPay and any shared or cloud deployment) carries no scanner at all, and report
**imports** (Nessus, OpenVAS, Burp, Nmap XML, Nuclei, naabu, Trivy, SARIF, CSV, JSON) work
either way.

Customers only ever see AuditRail's own screens. The scanner has no UI and no published port.

## What is in the image

| Tool   | Licence    | Used for                                  |
|--------|------------|-------------------------------------------|
| naabu  | MIT        | TCP connect port discovery                |
| Nuclei | MIT        | TLS, HTTP and misconfiguration templates  |
| Trivy  | Apache-2.0 | container image CVEs and misconfigurations |

Plus `_docker/vapt/runner.py` — a standard-library Python job API (no third-party packages).

## Licensing

Every bundled tool is permissively licensed, which is what allows AuditRail to ship it.

**Nmap is import-only.** Its NPSL licence does not permit bundling it in a commercial product,
so the `nmap` binary is never installed, downloaded or executed by any AuditRail image or
script. Customers who use Nmap run their own copy and upload the XML (`-oX`) on
Vulnerabilities → Imports. Do not add Nmap, Ncat, Zenmap, or any package or base image that
pulls them in, to `audit-rail-vapt.Dockerfile` or anywhere else. A quick check before
releasing:

```bash
grep -rin nmap _docker/dockerfile/ _docker/vapt/ _docker/compose/   # must print nothing
```

## Setting it up

1. Generate a pairing key (shared secret between the API and the runner):

   ```bash
   openssl rand -hex 32
   ```

2. Build and start the runner on the API host (same `audit-rail` Docker network):

   ```bash
   export VAPT_PAIRING_KEY=<the key>
   ./_docker/scripts/service_ctl.sh build 6
   ./_docker/scripts/service_ctl.sh up 6
   ```

   `service_ctl.sh` passes `--profile vapt`; without it `docker compose` ignores the service.
   Id `0` (all) never includes the scanner.

3. In the API's env file (`_docker/compose/env/api.env`) set:

   ```
   VAPT_RUNNER_URL=http://audit-rail-vapt:8000
   VAPT_PAIRING_KEY=<the same key>
   ```

   `INTEGRATIONS_SECRET_KEY` must also be set — each organisation's runner token is stored
   encrypted like any other connector credential. Restart the API.

4. In AuditRail, an Admin opens **Vulnerabilities → Scans → Enable bundled scanning**. That
   pairs this organisation with the runner (a per-organisation token, shown in Integrations as
   the "Bundled vulnerability scanner" connection).

5. Add **targets** (Vulnerabilities → Targets): hosts, CIDRs (at most /20), URLs or container
   images. Adding one requires ticking *"I am authorised to scan this target"*, and the
   approval is recorded against the Admin who ticked it. Scans can only reach targets on this
   allow-list.

## Scan profiles

| Profile           | Tools         | What it does                                              |
|-------------------|---------------|-----------------------------------------------------------|
| `PORTS`           | naabu         | top 1000 TCP ports, open ports recorded as INFO           |
| `TLS_WEB`         | naabu, Nuclei | web ports, then TLS / HTTP header / misconfig templates   |
| `FULL`            | naabu, Nuclei | top 1000 ports, then every non-intrusive template         |
| `CONTAINER_IMAGE` | Trivy         | image OS-package and library CVEs, misconfigurations      |
| `CUSTOM`          | (naabu), Nuclei | the Nuclei templates you handpick (see below); naabu's top 1000 ports first only if a picked template is network/tcp |

Intrusive, DoS, fuzzing and brute-force templates are always excluded. Scans run one at a time.

### Custom scope (`CUSTOM`, #93)

**Vulnerabilities → Scans → Start scan → Custom / handpick templates** opens a searchable picker
(keyword, category, tag, severity) over the templates baked into the image. A selection is:
templates carrying any chosen **tag** or in any chosen **category** (`http/cves`, `ssl`,
`network/detection`, …), limited to the chosen **severities** if any (severities alone select
every template of those severities), plus each template ticked **by id** (at most 2,000). The
picker shows how many templates that resolves to, warns above 500 ("close to FULL"), and the
selection is stored on the scan (`vuln_scans.scope`, `scope_digest`) and on its schedule, and
printed in the report PDF under **Scope tested** together with the template index version and the
resolved count. Each distinct selection is its own scope for the re-scan auto-close rule
(`scope_key = vapt:CUSTOM:<digest>`), so one selection never closes what another did not test.

**Never selectable, with no override:** templates tagged `intrusive`, `dos`, `fuzz`, `fuzzing`,
`bruteforce` or `brute-force`; `code/` and `headless/` templates (they need `-code` /
`-headless`, which the runner never passes); `workflows/` (they load further templates by
reference), `dast/` (needs `-dast`) and `file/` (reads the scanner's own disk); templates with no
known severity; and any id that appears twice.

**How the index is built.** At image build time, the fetch stage runs
`_docker/vapt/build_index.py` (PyYAML, build stage only) over the pinned templates snapshot and
writes `/opt/nuclei-templates/.auditrail-index.json` next to `.version`: id, name, severity, tags,
category, protocol, relative path, a short description and an `excluded` reason per template. The
runner reads only that JSON (its runtime stays standard-library only, on a read-only root
filesystem) and serves it as `GET /v1/templates`, `GET /v1/templates/facets` and
`POST /v1/templates/resolve`; the API proxies them as `GET /vulnerabilities/vapt/templates`,
`/vapt/templates/facets` and `POST /vapt/templates/resolve` (`vulnerabilities.view`, cached 10
minutes), and starting a CUSTOM scan stays `vulnerabilities.approve`. If someone replaces the
templates without rebuilding, `.version` no longer matches the index and the runner refuses CUSTOM
jobs and the catalogue until the image is rebuilt.

**How a CUSTOM job runs.** A client sends ids, tags, categories and severities, never paths. The
runner checks every one against the index (unknown id, excluded id, unsafe tag, `code/` or
`headless/` category → HTTP 400), maps ids to the indexed relative paths, checks each resolves
inside `/opt/nuclei-templates`, and passes them as explicit `-t <path>` arguments. Everything else
is unchanged and always appended: `-etags intrusive,dos,fuzz,fuzzing,bruteforce,brute-force`,
`-exclude-severity unknown`, `-rl 50 -c 10`, `-ni -duc`, and the allow-list and deny-list checks.
`-itags` / `-include-templates` (which override `-etags`) are never passed, and the runner refuses
to build a command containing them.

## Security model

* **Two allow-lists.** The API refuses targets that are not on the organisation's approved,
  enabled allow-list. The runner then checks every target again against a hard deny-list it
  owns: `169.254.0.0/16` (cloud metadata), loopback, `0.0.0.0/8`, multicast and reserved
  space, Docker's default address pools (`172.17.0.0/16`–`172.31.0.0/16`), the networks the
  runner itself sits on, and every `audit-rail-*` container (by name and by resolved address).
  Hostnames are resolved and refused if *any* address is denied. Extend it with
  `VAPT_DENY_CIDRS` / `VAPT_DENY_HOSTS`. A job with any denied target is rejected whole.
* **Rate limits are fixed in the runner**, not taken from the request: Nuclei `-rl 50 -c 10`,
  naabu `-rate 500`.
* **No outbound calls of its own.** Nuclei runs with `-duc` (no update checks) and `-ni` (no
  interactsh out-of-band callbacks); Trivy with `--skip-db-update --offline-scan`. Only the
  scan traffic to your targets (and, for image scans, the image pull) leaves the container.
* **Container hardening:** no published ports, read-only root filesystem, size-capped tmpfs
  for scratch, every Linux capability dropped (connect scans need no raw sockets),
  `no-new-privileges`, `mem_limit: 1g`, `cpus: 1`, `pids_limit: 256`, non-root user.
* **Pairing.** `/v1/pair` needs `VAPT_PAIRING_KEY`; it returns a random per-organisation
  token. The runner stores only its SHA-256. A token can see only the jobs it submitted.

## Offline / air-gapped builds

The image already snapshots the Nuclei templates (pinned release) and the Trivy vulnerability
database at **build** time, so a running scanner never updates itself. To refresh them,
rebuild the image; the scan detail page in AuditRail shows the template version and database
date each scan used.

For a build host with no internet access, download on a connected machine and copy over:

1. The three release archives and their checksum files for the pinned versions (see the
   `ARG`s at the top of `audit-rail-vapt.Dockerfile`): `nuclei_<version>_checksums.txt`,
   `trivy_<version>_checksums.txt`, and naabu's `naabu-linux-checksums.txt` (naabu does not
   publish a versioned one).
2. `nuclei-templates-<version>.tar.gz` from the nuclei-templates releases.
3. A Trivy DB: `trivy image --download-db-only --cache-dir ./trivy-cache`, then archive
   `./trivy-cache`.

Replace the `curl` steps of the `fetch` stage with `COPY` of those files (keep the
`sha256sum -c` checks) and build as usual. Pin versions with build args, e.g.
`docker build --build-arg NUCLEI_TEMPLATES_VERSION=10.1.1 …`.

## Troubleshooting

* **Scan FAILED at 50 % with "internal error while collecting the results"**: the tools
  finished, but saving their output did not. The scan's `vulnerability.scan_failed` activity
  entry names the exception class. Before 1.6.0 the usual cause was a NUL byte in a binary
  banner (#94); NUL is now stripped. A scan whose output passed the runner's 50 MB per-tool cap
  completes, drops only the cut last line, shows `truncated` in its counts, and closes no
  missing findings.

## Turning it off

`./_docker/scripts/service_ctl.sh down 6`, then clear `VAPT_RUNNER_URL`. Existing scan results,
reports and vulnerabilities stay; the Scans tab shows the scanner as not installed. To revoke
one organisation only, disconnect its "Bundled vulnerability scanner" connection in
Integrations.
