# Zabbix connector (#70)

Collects read-only evidence from your own Zabbix (6.0 LTS or later) on a schedule (default:
daily): host and network-device inventory, monitoring coverage and availability, and active
problems. Shown natively in AuditRail; nothing is written to Zabbix (only `*.get` methods and
`apiinfo.version` are called).

## Endpoint and authentication

Base URL is the Zabbix frontend (`https://zabbix.example.com/zabbix`); the connector appends
`/api_jsonrpc.php`, or uses the URL as given if it already ends with it. Authentication is an
**API token** (Users → API tokens).

`apiinfo.version` is called first, without credentials, and decides how to talk:

| Zabbix | Token sent as | Host groups requested with |
|---|---|---|
| < 6.0 | refused: "Zabbix 6.0 LTS or later is required" | — |
| 6.0 – 6.2 | `auth` field in the JSON-RPC body | `selectGroups` |
| 6.4 | `Authorization: Bearer` header | `selectGroups` |
| 7.0 + | `Authorization: Bearer` header | `selectHostGroups` |

## What it collects

| Evidence | Suggested controls | Source |
|---|---|---|
| Host and network-device inventory (kind, interfaces, groups, OS, vendor/model) | NI 1.a | `host.get` |
| Monitoring coverage (monitored, online / offline / unknown by kind, availability %) | NI 5.a, LM 3.a | `host.get` |
| Active problems by severity and host, trigger counts | NI 5.a, LM 3.a | `problem.get`, `trigger.get` |

Problems are the active, unsuppressed ones, grouped by Zabbix severity (not classified,
information, warning, average, high, disaster).

**Classification.** A host whose interfaces are all SNMP is a *network device*; so is a host
in a group whose name contains one of the *network-device group keywords* (default
`router,firewall,switch,network`). Router / firewall / switch comes from the inventory *Type*
fields, else from the group names. Everything else is a *server*.

**Availability** comes from the main interfaces' `available` flag (available → online,
unavailable → offline, unknown → never seen); on 7.0 active-agent-only hosts it comes from the
host's `active_available`.

Every host appears on the connection's **Hosts** tab with two monitoring checks (available;
no high/disaster problems open). Objects: `zabbix.host`, `zabbix.network_device`,
`zabbix.problems_summary`.

## Setup

1. Create a user group with **read** permission on the host groups to collect, and a user in
   it (role type *User* is enough).
2. As that user (or an admin), create an API token for it: *Users → API tokens → Create*.
3. In AuditRail: *Integrations → Zabbix → Connect*, paste the frontend URL and the token,
   **Save & test**. The test reports the Zabbix version and how many hosts the token can see.
