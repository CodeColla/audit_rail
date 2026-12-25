# Wazuh connector (#70)

Collects read-only evidence from your own Wazuh deployment on a schedule (default: daily):
agent inventory and coverage, CIS benchmark (SCA) scores, file-integrity monitoring, and alert
summaries. Everything is shown natively in AuditRail; you never need the Wazuh dashboard.
Nothing is ever written to Wazuh.

## Two endpoints, two sets of credentials

Wazuh splits its data across two services, and this connector needs both:

| Endpoint | Default port | What it serves | Auth |
|---|---|---|---|
| Manager API (the connection's **Base URL**) | 55000 | agents, SCA, syscheck (FIM) | user/password → JWT (900 s, refreshed automatically, re-issued on a 401) |
| Indexer (**Indexer URL**) | 9200 | alerts (`wazuh-alerts-*`) | HTTP basic auth |

Alerts are **not** available from the manager API. Both endpoints use the connection's TLS
options (custom CA / skip verification) and both pass the server's SSRF guard: with
`INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false`, a private, loopback or link-local indexer URL is
refused when the connection is saved and again on every sync.

## What it collects

| Evidence | Suggested controls | Source |
|---|---|---|
| Agent inventory (OS, version, status, node, groups) | LM 1.a, NI 5.a | `GET /agents` (paged) |
| Agent coverage (active vs disconnected / never connected) | LM 1.a, LM 3.a | `GET /agents/summary/status` |
| Alert summary by severity × 24 h / 7 d, busiest agents | LM 3.a, LM 4.a | indexer `_search`, `size: 0` |
| File-integrity monitoring (monitored files per agent, FIM alerts) | LM 3.a, LM 4.a | `GET /syscheck/{agent}` + indexer |
| Authentication failures / successes | LM 3.a, LM 4.a | indexer |
| Malware / rootcheck | LM 3.a, NI 3.a | indexer |
| IDS / Suricata | NI 3.a, NI 5.a | indexer |
| SCA (CIS) scores per agent and policy | NI 5.a, LM 1.a | `GET /sca/{agent}` |

Severity bands follow `rule.level`: 0–3 low, 4–7 medium, 8–11 high, 12–15 critical. Categories
follow `rule.groups`: `syscheck` (FIM), `authentication_failed`/`authentication_success`,
`rootcheck`/`virustotal`/`malware`, `ids`/`suricata`. Only aggregate counts leave the indexer;
no alert body is copied.

Each agent becomes a host on the connection's **Hosts** tab (active → online, disconnected →
offline, never connected → never seen), with a CIS check per SCA policy (pass at or above the
configured *SCA pass score*, default 80 %) and a FIM check. Objects: `wazuh.agent`,
`wazuh.sca_policy`, `wazuh.alert_summary`.

If the indexer is unreachable the manager data is still collected, the sync finishes
**partial**, and the previous alert evidence is left as it was (not overwritten with zeros).

## Setup

1. **Manager API user** (Wazuh dashboard → Server management → Security, or the API): create
   a user `auditrail-ro` and a role with `agent:read`, `sca:read` and `syscheck:read` on
   `agent:id:*`; map the user to it.
2. **Indexer user**: create an internal user whose role can `read` and `search` the
   `wazuh-alerts-*` indices (the built-in `readall` role is enough).
3. **TLS**: Wazuh generates its own CA during install (`root-ca.pem`). Paste it as the custom
   CA instead of turning verification off.
4. In AuditRail: *Integrations → Wazuh → Connect*. Base URL `https://<manager>:55000`, Indexer
   URL `https://<indexer>:9200`, both sets of credentials, **Save & test**. The test checks the
   manager login, the agent summary and an indexer query.

Optional settings: *Alert index pattern* (default `wazuh-alerts-*`), *Maximum agents* (default
1000; more is a partial sync with a clear message), *SCA pass score*.

Not yet included: the cross-check of Wazuh agents against Fleet hosts and Server assets
(PLAN §5.7) needs database access the connector contract does not give a connector; it belongs
with the "Monitoring coverage report" (§6.7).
