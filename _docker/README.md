# `_docker/` — building and deploying Audit Rail

Everything needed to ship the product as two containers behind your own nginx, with your own
Postgres. **Nothing here touches `setup.sh` or `start.sh`** — those remain the local terminal
workflow and are unaffected.

```
_docker/
  dockerfile/  audit-rail-api.Dockerfile        python:3.12-slim + uvicorn
               audit-rail-ui.Dockerfile         node build -> nginx:alpine serving the SPA
               audit-rail-landing.Dockerfile    node build -> nginx:alpine serving the landing site
               audit-rail-vapt.Dockerfile       OPTIONAL bundled scanner (Nuclei, naabu, Trivy)
               audit-rail-agent-builder.Dockerfile  OPTIONAL auditrail-agent package builder
  compose/     audit-rail-api.compose.yml       API service
               audit-rail-ui.compose.yml        UI service
               audit-rail-landing.compose.yml   Landing page service
               audit-rail-vapt.compose.yml      bundled scanner, compose profile `vapt` (off by default)
               audit-rail-agent.compose.yml     bundled headless Fleet + agent gateway, profile `agent`
                                                (off by default) — see AGENT.md
               audit-rail-onprem.compose.yml    api + ui (+ agent) on ONE air-gapped host, via `include:`
               audit-rail-postgres.compose.yml  LOCAL DEV database only — not a deployment
  scripts/     service_ctl.sh                   build / up / down / logs / push, by numeric id
  ui/          nginx.conf                       the UI container's server block
               entrypoint.sh                    writes the /api forwarding block from API_URL,
                                                then execs nginx
  landing/     nginx.conf                       the landing container's server block — no
                                                entrypoint.sh, no runtime config
  vapt/        runner.py                        the scanner's job API — see VAPT.md
  agent/       gateway + builder + TUF mirror   the agent profile's own pieces — see AGENT.md
  env/         api.env.example                  copy to api.env and fill in
               ui.env.example                   copy to ui.env
               agent.env.example                the agent profile's secrets (service_ctl.sh up 5
                                                generates agent.env from it)
  host.sql     GENERATED from db/schema.sql; apply once to your database
```

**One file per service** (issue #4, convention borrowed from the GINTI repo). The API and the
UI have separate compose files because they are routinely deployed to *different servers* — on
each one you bring up only what belongs there.

| ID | Component | Description | Port |
| -- | --------- | ----------- | ---- |
| 0  | all       | api + ui + landing (never postgres, never vapt) | — |
| 1  | api       | FastAPI backend | 5007 |
| 2  | ui        | SPA served by nginx | 8080 |
| 3  | postgres  | **Local dev database only** | 5434 |
| 4  | landing   | Static marketing site served by nginx | 8081 |
| 5  | agent     | Optional bundled headless Fleet + osquery and the offline `auditrail-agent` gateway, compose profile `agent`, never part of `all` — [AGENT.md](AGENT.md). Agents report in through the API on the site's own 443 by default (1.6.0) | none new; 8443 (`AGENT_PORT`) only for the dedicated-port option |
| 6  | vapt      | Optional bundled vulnerability scanner (Nuclei, naabu, Trivy), compose profile `vapt`, never part of `all` — [VAPT.md](VAPT.md) | internal only |

```bash
./_docker/scripts/service_ctl.sh build 0     # build both images, tag derived from git
./_docker/scripts/service_ctl.sh up 1        # start the API
./_docker/scripts/service_ctl.sh logs 2      # follow the UI logs
REGISTRY=registry.example.com/you ./_docker/scripts/service_ctl.sh push 0
```

The tag is `<version>-<YYYYMMDD>`, where `<version>` is the git tag on HEAD if there is one and
the short sha otherwise. `-dirty` is appended when the working tree has uncommitted changes,
and `push` refuses such a build outright — an image built from unsaved work must never be
mistaken for a reproducible one.

## The shape this assumes

```
                    ┌─────────────────────────────────────┐
  browser ─────────►│  your nginx   ar.iam-kiam.com       │
                    │    /      ──► ui  container  :8080  │
                    │    /api   ──► api container  :5007  │
                    └─────────────────────────────────────┘
                                        │
                              your Postgres (external)
```

One origin as far as the browser is concerned, which is what keeps the whole product working
without a single frontend change — see "Why one origin matters" below.

## First deploy

**1. Database.** Create it yourself, then apply the schema once:

```bash
createdb -E UTF8 audit_rail          # must be UTF8; the schema refuses otherwise
psql -h <host> -U <user> -d audit_rail -f _docker/host.sql
```

125 tables, 70 triggers, 120 RLS policies, **zero rows** (as of 1.4.0, #37). That is complete,
not partial: this product has no global master data. The first signup seeds its own
organisation — 3 roles with 187 permissions, ~110 vocabulary values, 16 domains, 95 controls and
3 frameworks — because only 5 of the 125 tables lack a `tenant_id`. The automated control-test
catalogue is code, not data: an organisation's 18 test rows appear the first time Control tests
opens or the scheduler runs. A new organisation gets no assessment templates; those
are imported at **Audits → Import**.

**2. Build.**

```bash
./_docker/scripts/service_ctl.sh build 0                                   # both images
REGISTRY=registry.example.com/iesg ./_docker/scripts/service_ctl.sh push 0
```

Tag is `<version>-<YYYYMMDD>`, where version is the git tag on HEAD if there is one, else the
short commit sha, plus `-dirty` if the tree has uncommitted changes. `--push` refuses a dirty
build.

**3. Configure and run**, on each server:

```bash
cp _docker/env/api.env.example _docker/env/api.env    # fill in DATABASE_URL, JWT_SECRET, TRUST_LINK_SECRET, FORWARDED_ALLOW_IPS
cp _docker/env/ui.env.example  _docker/env/ui.env    # API_URL: see the two modes in the file
./_docker/scripts/service_ctl.sh up 1                # on the API server
./_docker/scripts/service_ctl.sh up 2                # on the UI server
```

`up` resolves the image bare (`audit-rail-api`, i.e. `:latest`), which `build` tags alongside
the versioned one — so there is no `TAG=` to remember. It also creates the shared `audit-rail`
network on first run; the compose files declare it `external` so that the UI container can
reach the API by name when both sit on one host.

**The default deploy model is build-on-host**, which is what a bare `image:` plus a `build:`
section means: `up` builds when the image is absent. `push` still works and now ships both
tags, but the compose files never reference `${REGISTRY}` — to deploy from a registry, pull and
retag on the host first (`docker pull <registry>/audit-rail-api:latest && docker tag … audit-rail-api:latest`).

**Before the second deploy, add vault storage.** The compose files ship without a volume, so
`/data/vault` lands in an *anonymous* one and the next container recreate starts empty — see
"The vault" below. Uncomment one of the two lines in `audit-rail-api.compose.yml`.

**4. Your nginx.** The rules that matter, whatever syntax you express them in:

```nginx
client_max_body_size 30m;      # the default 1m breaks EVERY upload in the product

location / {
    proxy_pass http://127.0.0.1:8080;      # the ui container
}

location /api/ {
    proxy_pass http://127.0.0.1:5007;      # the api container — NO trailing slash
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 120s;               # draft PDFs render inside the request
    proxy_buffering    off;                # stream 25 MB downloads
}
```

Four ways to get this wrong, all of which fail quietly:

- **A trailing slash on `proxy_pass`** for `/api/` strips the prefix and every route 404s. The
  FastAPI routers are mounted *at* `/api`; the prefix is real.
- **`client_max_body_size`** at the 1 MB default rejects evidence (25 MB), document images
  (5 MB) and logos (2 MB) with an nginx HTML error page the SPA shows as an opaque failure.
- **Caching `/api`.** Only 3 of 13 file routes send `Cache-Control`, and `/api/org/logo` has no
  tenant in its URL — the tenant comes from the JWT. A URL-keyed cache would serve one
  customer's logo to another. nginx does not cache unless you configure `proxy_cache`; do not.
- **Serving `/api` from the SPA fallback.** Keep it a separate `location`.

**Tell the API which address is your nginx: `FORWARDED_ALLOW_IPS`.** The public trust page
(1.3, #33) rate-limits by visitor address, and the visitor's address comes from the
`X-Forwarded-For` your nginx appends — believed only when the connection comes from an address
in `FORWARDED_ALLOW_IPS` (comma-separated IPs or CIDRs). Both uvicorn and the API itself read it.
The default is `127.0.0.1`, and it must **never** be `*`: with `*` any client can choose its own
address by sending the header. Set it to your nginx *as the API container sees it*:

| How `/api` reaches the API | `FORWARDED_ALLOW_IPS` |
| --- | --- |
| host nginx → published port `5007` (the block above) | the `audit-rail` network's **gateway**, e.g. `172.18.0.1` — Docker's port forwarding makes host connections arrive from it, not from `127.0.0.1` |
| UI container forwards `/api` (`API_URL=http://audit-rail-api:5007`) | the `audit-rail` network **CIDR**, e.g. `172.18.0.0/16` (the UI container's address changes on recreate) |
| nginx on another server | that server's address as seen from the API host |

```bash
docker network inspect audit-rail -f '{{range .IPAM.Config}}{{.Gateway}} {{.Subnet}}{{end}}'
```

nginx must send `X-Forwarded-For $proxy_add_x_forwarded_for` and `X-Real-IP $remote_addr`, as
in the block above; the UI container's nginx already does. The API takes the right-most
forwarded hop that is not itself a trusted proxy, so whatever a client writes at the left of
the header is ignored — even if uvicorn were started with `*`. Getting it wrong fails quietly
in one of two directions: too narrow, and every visitor shares one rate-limit bucket (the page
starts answering 429 to real people); too wide, and anyone who can reach port 5007 directly can
pick their own address. Keep 5007 firewalled to your nginx either way.

**5. Sign up** at `https://ar.iam-kiam.com/signup`.

## Why one origin matters

Three things in the product assume the browser sees the API on the same origin as the SPA, and
none of them can be configured away:

- the public signing page fetches `/api/sign/<token>` with a hardcoded root-relative path;
- its policy images are plain `<img src="/api/sign/…">` tags, which cannot carry a bearer token;
- stored document HTML contains literal `/api/documents/images/<uuid>` srcs that are folded
  into `content_sha256` and therefore cannot be rewritten after the fact.

Forwarding `/api` at the edge keeps all three true. Putting the API on its own subdomain would
break them, and CORS would not fix it.

If you would rather point your nginx at **one** upstream, set `API_URL` in `ui.env` and send the
whole domain to the UI container — its nginx then forwards `/api` onward. Same result, one less
rule in your config. `docker logs audit-rail-ui` prints which mode it started in.

`API_URL` is read at container start by `_docker/ui/entrypoint.sh`, which writes the `/api`
block and then execs nginx — so it is a **runtime** setting. Change it in Portainer on a
running container, restart, and it takes effect; nothing is baked into the bundle.

It is worth saying plainly what `API_URL` is *not*, because the obvious-looking alternative is
what the GINTI webui does and it cannot work here: it is an **nginx upstream**, never a base
URL handed to the frontend. Writing `window.__env__` and letting axios hold an absolute origin
would break the first two items above and permanently corrupt the third — `content_sha256` is
`GENERATED ALWAYS` over the stored HTML and frozen on publish, so those image URLs can never
be migrated.

## Things that will bite

**The vault volume is not optional, and the compose file ships without one.** Every uploaded
file — evidence, policy documents, asset photos, published PDFs, org logos — lives on disk
under `VAULT_DIR` (`/data/vault` in the image). The API Dockerfile declares
`VOLUME ["/data/vault"]`, so with nothing named in `compose/audit-rail-api.compose.yml` Docker
allocates an **anonymous** volume: the next container recreate gets a fresh one, the old is
orphaned rather than deleted, and the UI keeps listing evidence that 410s when you click it
because the `files` rows survive. Uncomment a named volume or a host path before real data
goes in, and back it up.

**`CORS_ORIGINS` is parsed as JSON.** `CORS_ORIGINS=https://ar.iam-kiam.com` will not start the
app. It must be `["https://ar.iam-kiam.com"]`. (With one origin, CORS is never used — but the
value still has to parse.)

**`JWT_SECRET` must be set.** The default and the `CHANGE_ME` in `env/api.env.example` are public
strings, and anyone who has one can mint a token for any user in any tenant. The API refuses to
start while `JWT_SECRET` is empty or one of them: the log says `JWT_SECRET is ... so the API will
not start`, and the container exits (code 3) without ever accepting a connection on 5007. With
`WEB_CONCURRENCY` above 1, uvicorn's supervisor restarts each refusing worker instead of exiting,
so the container stays up, unhealthy, repeating that line. It still never serves a request.

**`TRUST_LINK_SECRET` must be set before a trust page is published (1.3, #33).** Public trust
page document links are HMACs under this key — deliberately its own secret, never derived from
`JWT_SECRET`. It must be 32+ characters, not `CHANGE_ME` or a repo sample, and not the
`JWT_SECRET` value (`openssl rand -hex 32`). Without it the API starts, the Trust page screen
says publishing is unavailable, saving with *Published* on is refused, and `/api/trust/*`
answers 404 as if no page were published. If a page is *already* published and the secret is
missing, the API refuses to start: the log says `TRUST_LINK_SECRET is ... but a trust page is
published, so the API will not start`. **Changing it changes every public document link**:
links already shared or bookmarked stop resolving (404) until visitors reload the trust page.

**One scheduler.** `SCHEDULER_ENABLED` starts an in-process job runner with no shared lock that
*creates* task rows. Exactly one container may have it true, and keep `WEB_CONCURRENCY=1` while
it is — each uvicorn worker would start its own.

**HTTPS, not just eventually.** `navigator.clipboard` is undefined outside a secure context, so
on plain HTTP the "copy attestation link" and "copy auditor invite" buttons silently do nothing
while still flashing "Copied ✓". The bearer token is also a header on every request with no
HSTS behind it.

**`E2E_TEST_HOOKS` must stay unset.** At `1` it mounts test-only routes under `/api/e2e/*`.

**The UI image carries the diagram canvas (1.6.0, #87), so it is about 21 MB bigger.** The
Excalidraw canvas is built into the image: about 8 MB of JavaScript and CSS, loaded only when
a diagram is opened, and about 13 MB of fonts under `/excalidraw-assets/` (most of that is the
CJK fallback). Nothing is fetched from a CDN at runtime, so the canvas works on an air-gapped host.
The fonts are copied in by `webui/vite.config.ts` during `npm run build`, so nothing changes in
the Dockerfile. `index.html` now also sends a `Content-Security-Policy-Report-Only` header
(`connect-src 'self'`), which only logs any third-party request in the browser console. If
your own nginx sets a CSP, allow `blob:` and `data:` for `img-src` and `font-src`, or the canvas
cannot export or draw text.

## Server agents (profile `agent`)

Since 1.6.0 (#96) the API carries agent traffic itself: the customer's nginx already sends
`/api/*` to `audit-rail-api`, and the API streams the osquery/orbit paths
(`/api/osquery/*`, `/api/v1/osquery/*`, `/api/fleet/orbit/*`, and the HEAD-only device ping) to
`FLEET_INTERNAL_URL` on the internal network. So the default "Through the main site (443)"
package needs **no nginx change and no firewall rule**. The 8443 gateway is still started by the
profile for "Dedicated agent port" packages and for hosts installed before 1.6.0, which keep
their 8443 URL until they are reinstalled.

- `AGENT_RELAY_ENABLED` in `env/api.env` (default `true`; effective only when
  `FLEET_INTERNAL_URL` is set). `false` = every relay path answers 404 and only 8443 works.
- `AGENT_PUBLIC_URL` (else `PUBLIC_BASE_URL`) must be the site at the root of its host for 443
  packages: `https://audit.example.com`, no path.
- Every check-in passes through the API's single worker; revisit at ~100+ devices (a separate
  path/domain, or the dedicated gateway). Details: [AGENT.md](AGENT.md).

## The landing page

`landingpage/` is a separate, standalone site — the public marketing page, not the product.
It builds and serves the same way as the UI (`node build -> nginx:alpine`), but simpler:

- **No runtime config, no `entrypoint.sh`.** The one external reference the page makes — the
  sign-up CTA's URL — is an absolute, cross-origin link (`VITE_SIGNUP_URL`), baked into the
  bundle at **build** time via `landingpage/.env.example`. Changing it means rebuilding the
  image with `service_ctl.sh build 4`, not restarting the container.
- **No shared network.** Unlike the UI, this page has no backend to reach by container name,
  so `audit-rail-landing.compose.yml` never joins the `audit-rail` network.
- **Own port**, 8081, so it can run alongside the UI's 8080 on the same host if you want one
  server fronting both.

```bash
./_docker/scripts/service_ctl.sh build 4
./_docker/scripts/service_ctl.sh up 4
./_docker/scripts/service_ctl.sh logs 4
```

Point your own nginx (or whatever serves your public domain) at `127.0.0.1:8081` the same way
the UI section above describes — this container needs nothing else in front of it.

## Upgrading

```bash
./_docker/scripts/service_ctl.sh build 0
./_docker/scripts/service_ctl.sh push 0
./_docker/scripts/service_ctl.sh up 0
```

Rebuild and re-apply `host.sql` only when the schema changes — and note there is no migration
framework: `host.sql` creates, it does not alter. Schema changes against a live database are
hand-written `ALTER`s (`api/main.py::_REQUIRED_COLUMNS` lists the ones the app checks for at
boot and will refuse to start without).

Roll back by starting the previous tag — the images are immutable and the tag names them.
