<div align="center">

<img src=".github/assets/logo.png" alt="Auditrail" width="88" height="88">

# Auditrail

**A compliance and audit workspace for teams who get audited a lot.**

Answer a bank's questionnaire once, and reuse the answer across every audit that asks the
same thing — with the controls, evidence, policies and attestations that back it.

<br>

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white)](_docker/README.md)

![Tests](https://img.shields.io/badge/tests-545%20pytest%20%C2%B7%20189%20e2e-2ea44f?style=flat-square)
![Status](https://img.shields.io/badge/status-pre--1.0-F97316?style=flat-square)
![Multi-tenant](https://img.shields.io/badge/multi--tenant-yes-5B6573?style=flat-square)

**[What it does](#what-it-does)** · **[Tech stack](#tech-stack)** ·
**[Structure](#folder-structure)** · **[Run locally](#running-it-locally)** ·
**[Deploy](#deploying)**

</div>

<br>

<img src=".github/assets/dashboard.png" alt="The Auditrail dashboard: readiness across every active bank assessment, and what needs attention next">

<br>

Built for vendors who serve regulated customers: your bank sends a 200-question security
questionnaire, their auditor from PwC or Deloitte follows up, and next quarter another bank
sends a different questionnaire asking the same things in different words.

---

## What it does

| Module | What it is for |
|---|---|
| **Audits** | Import a bank's checklist (`.xlsx`/`.csv`), map its questions onto your controls, then answer it — reusing answers you have already given. Auditors get scoped guest access to review and raise findings. |
| **Controls** | One library of 95 canonical controls across 16 domains, each tagged with the framework clauses it satisfies (ISO 27001:2022, SOC 2 TSC, RBI-ITO — 113 clauses). One control, many certifications — not a separate set per framework. The **Scope & SoA profile** (Governance & Risk) records what the ISMS covers — business, premises, systems — and proposes clause and control applicability with justifications for review; Controls then shows what is in scope by default. |
| **Documents** | Policies and registers authored in the app: a rich-text editor for prose, a spreadsheet surface for registers. Versioned, M-of-N approval, published as a frozen PDF/DOCX whose hash backs an electronic signature. |
| **Evidence** | The artifacts that prove a control works, with validity windows so you know what has gone stale before the auditor does. |
| **Control tests** | Automated checks that prove a control still works — 2FA enforced, disks encrypted, agents reporting, no critical vulnerability past its SLA — run on a schedule against what the integrations collect. A pass that turns into a fail is drift: the owner gets a bell, webhooks fire, a finding opens, and the readiness clause shows why. |
| **Tasks** | The recurring half of compliance — quarterly access reviews, annual policy reviews — generated on a schedule and chased when overdue. |
| **Registers** | Risks, assets, data inventory, third parties and incidents, each importable in bulk from a spreadsheet. |
| **People** | Who works here, what they can see, and who has attested to which policy. Attestation goes out as a magic link that needs no account. The access register records which application accounts each person holds, reconciles them against imported account lists, flags leavers who still have access, and feeds access reviews whose revoke decisions flow back to it. |

Multi-tenant throughout: every row is scoped to an organisation, and signing up creates one
seeded with its own roles, vocabularies, domains, controls and frameworks.

## Solution architecture (1.6.0)

AuditRail is one compliance workspace that also collects its own proof. Every screen, report and
alert lives inside AuditRail: integrations are read-only collectors behind the API, the bundled
scanner and Fleet run headless, and nothing ships a second UI. The only pages outside the login
are token links: e-signatures, the Trust Center, a vendor's questionnaire and the agent installer.
Outbound email stays off in production; alerts are the in-app bell and signed webhooks.

```mermaid
flowchart LR
    subgraph EXT["Outside the appliance"]
        GH["GitHub org<br/>2FA, branch protection"]
        WZ["Wazuh / Zabbix<br/>agents, SCA, problems"]
        NS["Nessus / OpenVAS<br/>scan results"]
        HOSTS["Servers and workstations<br/>auditrail-agent (orbit + osquery)"]
        VEND["Vendors<br/>questionnaire by token link"]
        USERS["Your team and auditors<br/>browser"]
    end

    NX["Customer nginx :443<br/>(unchanged)"]

    subgraph APPLIANCE["AuditRail on-prem appliance (air-gapped capable) — AuditRail is the only UI"]
        direction LR
        subgraph BUNDLED["Bundled, headless, opt-in compose profiles"]
            VAPT["vapt profile<br/>Nuclei · naabu · Trivy runner<br/>presets + custom template scope"]
            FLEET["agent profile<br/>headless Fleet + osquery<br/>package builder + TUF mirror"]
            GW["8443 agent gateway<br/>(optional, LAN-only installs)"]
        end

        subgraph API["AuditRail API (FastAPI)"]
            RELAY["Agent relay<br/>osquery / orbit paths + HEAD device ping<br/>one allow-list with the gateway"]
            PUB["Public token routes<br/>vendor portal · signing · Trust Center<br/>agent installer"]
            CONN["Integrations engine<br/>BYO connectors · bundled Fleet sync every 15 min<br/>encrypted creds, leases, syncs"]
            VM["Vulnerability register<br/>dedupe, SLA, risk acceptance"]
            SRV["Servers<br/>Server / Workstation · posture<br/>create & link asset"]
            CT["Control tests<br/>18 catalogue tests · scheduler · Run all<br/>drift · exceptions"]
            GRC["Core GRC<br/>controls · frameworks · scope & SoA profile<br/>evidence vault · documents & network diagrams<br/>audits · findings / CAPA · risks · Cyber calendar"]
            REG["Registers<br/>assets · vendors · access register<br/>privacy: RoPA · DPIA · rights requests"]
            ALERT["Alerts<br/>in-app bell · signed webhooks<br/>(email outbox off in prod)"]
        end

        UI["AuditRail web UI<br/>dashboards · readiness · native PDF / CSV / DOCX reports"]
        DB[("PostgreSQL 16<br/>row-level security per tenant")]
    end

    USERS -- "HTTPS :443" --> NX
    HOSTS -- "HTTPS :443 (default)" --> NX
    VEND -- "token link" --> NX
    NX -- "/" --> UI
    NX -- "/api/*" --> API
    HOSTS -.->|"HTTPS :8443 (optional)"| GW
    RELAY -- "agent traffic" --> FLEET
    GW -- "same allow-list" --> FLEET
    GH & WZ & NS -- "API pull" --> CONN
    FLEET -- "hosts, policy checks, reports, CVEs" --> CONN
    CONN --> SRV
    VAPT -- "scan jobs, findings" --> VM
    CONN -- "scanner findings, host CVEs" --> VM
    CONN -- "evidence snapshots, objects" --> GRC
    SRV -- "linked assets" --> REG
    CONN & VM --> CT
    CT -- "results, drift, findings" --> GRC
    CT --> ALERT
    PUB --> REG
    GRC & REG & VM & CT & SRV & ALERT --> DB
    UI <--> API
```

Agents report through the site's own 443 by default: the customer's nginx already sends `/api/*`
to the API, whose agent relay passes Fleet's agent paths through and nothing else. The dedicated
8443 gateway is optional and lets through exactly the same requests. The bundled Fleet syncs
every 15 minutes, which refreshes online status and the latest results; Fleet itself evaluates
policies about hourly and report queries daily. Two 1.6.0 items are still to come and are not
drawn: context-aware VAPT severity rules (#95) and custom Fleet / osquery checks as control tests
(#92).

**The data flow (since 1.4.0)** — one loop, every step auditable in the activity log:

| Step | Where | What happens |
|---|---|---|
| 1. Connect | Admin → Integrations | A read-only connection (GitHub, Wazuh, Zabbix, Nessus, OpenVAS) or a bundled profile (`vapt`, `agent`). Credentials are encrypted per tenant; the UI never shows them back. |
| 2. Collect | Integrations engine | Scheduled syncs pull settings, inventory, host posture and scan results; scanner findings land in the vulnerability register with SLA dates. |
| 3. Store evidence | Evidence vault | Each sync freezes a hashed, read-only evidence snapshot with its source and validity window. |
| 4. Map | Controls / Frameworks | Evidence and tests attach to controls; controls map to framework clauses (ISO 27001, SOC 2, RBI-ITO). |
| 5. Test | Control tests | 18 catalogue tests run on their own interval against the collected data (or all at once with **Run all**). No source → **Skipped**; failed or stale sync → **Error**, never a false Pass. |
| 6. Drift | Control tests | A Pass that becomes a Fail (or, opted in, an Error) is drift: a bell to the control owner, `control_test.failed` / `control_test.drifted` webhooks. An Admin exception (≤ 90 days) silences it, recorded on every run. |
| 7. Finding | Findings | A failing test opens one finding (owner, due date, linked control); readiness marks the clause **No current proof — automated test failing**. |
| 8. Corrective action | Findings → CAPA | Root cause and fix are recorded; when the test passes again the link resolves and the finding is closed after the effectiveness check. |

Deployment shapes: split (API and UI on different servers, your Postgres) or a single on-prem
host via `_docker/compose/audit-rail-onprem.compose.yml`, with the `agent` and `vapt` profiles
off unless asked for. See [`_docker/README.md`](_docker/README.md), [`_docker/AGENT.md`](_docker/AGENT.md)
and [`_docker/VAPT.md`](_docker/VAPT.md).

---

## Tech stack

| | |
|---|---|
| **API** | Python 3.12 · FastAPI 0.115 · SQLAlchemy 2.0 Core (no ORM models — the DDL is the source of truth) · Pydantic 2 |
| **Database** | PostgreSQL 16. Tenant-scoped throughout; RLS policies present, app-level `WHERE tenant_id` enforcing today |
| **Frontend** | React 18 · TypeScript 5.6 · Vite 5 · Tailwind 3 · TanStack Query 5 · React Router 6 |
| **Editors** | TipTap 3 (prose) · jspreadsheet-ce 5 (spreadsheet documents) |
| **Documents** | xhtml2pdf (PDF) · python-docx (Word) · openpyxl (Excel) · nh3 (HTML sanitisation) |
| **Auth** | JWT bearer, argon2 password hashing, role-based permissions per module and action |
| **Tests** | 545 pytest · 189 Playwright end-to-end |

---

## Folder structure

```
audit_rail/
├── api/                    FastAPI backend
│   ├── main.py             app assembly, startup preflight, schema-drift check
│   ├── routers/            19 routers — one per module, all mounted under /api
│   ├── core/               config, database, auth, permissions, storage, util, activity
│   │                       — the plumbing every router leans on
│   ├── domain/             control_library (the 95 seeded controls), domains, frameworks,
│   │                       vocabularies, importer, scoring, tasks_engine, passwords…
│   └── rendering/          render.py (SHEET/HTML/markdown → HTML → PDF), docx_export,
│                           xlsx_io, html_sanitize (the security boundary), imagefile, branding
├── webui/                  React SPA
│   ├── src/pages/          screens, grouped by feature —
│   │                       documents · controls · registers · audits · people · admin · auth
│   ├── src/components/     Shell, editors, DataTable, FilePreview, Avatar — shared across features
│   ├── src/lib/            api client, auth context, shared UI helpers
│   └── e2e/                Playwright specs
├── db/
│   └── schema.sql          70 tables + 11 views, triggers, RLS — the source of truth
├── scripts/
│   ├── init_db.py          apply the schema; --blank for an empty database
│   ├── reset_vault.py      empty the file vault (dry run by default)
│   └── seed_e2e.py         build the isolated end-to-end database
├── tests/                  31 pytest modules, 545 tests
├── _docker/                dockerfile/ · compose/ · scripts/service_ctl.sh · host.sql
├── setup.sh                one-time local setup
└── start.sh                run API + UI locally
```

---

## Requirements

| | |
|---|---|
| **Python** | 3.10 or newer (3.12 recommended — it is what the container uses) |
| **Node.js** | 20 or newer |
| **Docker** | For local PostgreSQL. Or bring your own Postgres 16 and set `DATABASE_URL`. |
| **OS** | Linux or macOS. On Windows use WSL2. |
| **Disk** | ~1.5 GB for the virtualenv, `node_modules` and the Postgres image |

Local Postgres runs on host port **5434** (not 5432, to avoid colliding with anything already
on the machine). The API serves on **5007**, the UI dev server on **3002**.

---

## Running it locally

```bash
git clone https://github.com/CodeColla/audit_rail.git
cd audit_rail

bash setup.sh      # venv + deps, starts Postgres, applies the schema, installs npm packages
echo "JWT_SECRET=$(openssl rand -hex 32)" >> .env   # the API refuses to start without one
bash start.sh      # API on :5007, UI on :3002
```

Open **http://127.0.0.1:3002** and create an organisation at `/signup`. Your first signup
becomes its own Super Admin and is seeded with 3 roles, the 16 domains, 95 controls and 3
frameworks. Assessment templates start empty — import a checklist at **Audits → Import**.

**To start from a genuinely empty database** (no seeded tenant at all):

```bash
.venv/bin/python scripts/init_db.py --force --blank
.venv/bin/python scripts/reset_vault.py          # dry run — read it first
.venv/bin/python scripts/reset_vault.py --yes
```

### Tests

```bash
.venv/bin/python -m pytest -q     # 545 API tests
bash e2e.sh                       # 189 Playwright tests, isolated stack + database
```

`e2e.sh` runs against its own database and ports (UI 3099 / API 5099), so it never touches your
development data.

---

## Deploying

Two containers — the API and the SPA — behind your own reverse proxy, against your own
PostgreSQL. **[`_docker/README.md`](_docker/README.md) is the full guide**; the shape is:

```
                    ┌─────────────────────────────────────┐
  browser ─────────►│  your nginx   audit.example.com     │
                    │    /      ──► ui  container  :8080  │
                    │    /api   ──► api container  :5007  │
                    └─────────────────────────────────────┘
                                        │
                                 your PostgreSQL
```

```bash
# 1. Database — create it yourself, then apply the schema once.
createdb -E UTF8 audit_rail
psql -h <host> -U <user> -d audit_rail -f _docker/host.sql

# 2. Build. Tag is <git tag or commit>-<date>, e.g. v1.0.0-20260813.
#    IDs: 0 all · 1 api · 2 ui · 3 postgres (local dev only)
./_docker/scripts/service_ctl.sh build 0
REGISTRY=registry.example.com/you ./_docker/scripts/service_ctl.sh push 0

# 3. Configure and run — the API and the UI are separate compose files, so on each
#    server bring up only what belongs there.
cp _docker/env/api.env.example _docker/env/api.env   # DATABASE_URL, JWT_SECRET
cp _docker/env/ui.env.example  _docker/env/ui.env   # API_URL — an nginx upstream, not a base URL
./_docker/scripts/service_ctl.sh up 1                # API server
./_docker/scripts/service_ctl.sh up 2                # UI server
```

`build` tags `:latest` alongside the versioned tag and the compose files resolve the image
bare, so there is no `TAG=` to carry. `up` also creates the shared `audit-rail` network the two
compose files declare as external.

Four things that fail quietly if you skip them — all covered in `_docker/README.md`:

- **`client_max_body_size 30m`** in your proxy. The nginx default of 1 MB rejects every upload
  in the product, as an HTML error page the app shows as an opaque failure. (The UI container
  sets this itself on the `/api` block it generates; your own proxy still needs its own.)
- **A volume for the file vault.** The compose file ships without one, so `/data/vault` lands
  in an anonymous volume and the next container recreate starts empty while the database rows
  survive. Uncomment a named volume or host path in `audit-rail-api.compose.yml`.
- **`JWT_SECRET`.** The API refuses to start while it is empty or still one of the public
  placeholders in this repo (the default, `CHANGE_ME`), so set a real value before the first
  start: `openssl rand -hex 32`.
- **HTTPS.** `navigator.clipboard` is undefined outside a secure context, so the "copy
  attestation link" buttons silently do nothing on plain HTTP.

---

## Project status

Pre-1.0 and in active development, running in-house at IAM. The schema, the API surface and the
document format are stable enough to build on; there is no migration framework yet, so schema
changes against a live database are hand-written `ALTER`s (`api/main.py` refuses to start
against a database missing a column the code needs, and prints the SQL).

Powered by **SR**.
