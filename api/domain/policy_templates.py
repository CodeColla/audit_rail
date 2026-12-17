"""Built-in policy templates (#29), and copying them into an organisation.

Same shape as `control_library.py` and `frameworks.py`: the catalogue lives in code and each
organisation gets its own copy, as ordinary `documents` rows with `document_type = 'TEMPLATE'`.
There is no shared, cross-tenant template store. A copy carries `template_source_key`, which is
unique per organisation, so loading the starter set twice adds nothing.

**The wording below is ours.** It was written for Auditrail and quotes no standard. Clause tags
use only the reference numbers seeded in `frameworks.BASELINE` (a citation, not standard text).
Square-bracket placeholders such as `[Role: Security owner]` are for the organisation to fill in;
`[Organisation name]` is filled automatically when a template is used.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import insert, select

from api.core.database import t
from api.core.util import now_iso

ORG_PLACEHOLDER = "[Organisation name]"

ISO, SOC2, RBI = "ISO27001-2022", "SOC2", "RBI-ITO"

#: Short chip labels for the seeded frameworks. Anything else shows its own code.
FRAMEWORK_SHORT = {ISO: "ISO 27001", SOC2: "SOC 2", RBI: "RBI-IT"}


@dataclass(frozen=True)
class BuiltIn:
    key: str
    title: str
    summary: str
    tags: tuple[tuple[str, str], ...]          # (framework code, clause ref)
    sections: tuple[tuple[str, str], ...]      # (heading, HTML body)

    def html(self) -> str:
        parts = []
        for i, (heading, body) in enumerate(self.sections, 1):
            parts.append(f"<h2>{i}. {heading}</h2>{body}")
        return "".join(parts)


def _p(*paras: str) -> str:
    return "".join(f"<p>{x}</p>" for x in paras)


def _ul(*items: str) -> str:
    return "<ul>" + "".join(f"<li>{x}</li>" for x in items) + "</ul>"


_OWNER = ("Ownership and review",
          _p("[Role: Policy owner] owns this policy, keeps it current and reviews it at least "
             "once a year, or sooner after a significant change or incident. Exceptions need "
             "written approval from [Role: Security owner] and are recorded with an expiry date."))

CATALOGUE: tuple[BuiltIn, ...] = (
    BuiltIn(
        "information-security-policy", "Information Security Policy",
        "Top-level policy: scope, roles, and management commitment.",
        ((ISO, "A.5.1"), (ISO, "A.5.2"), (ISO, "A.5.31"), (SOC2, "CC1.1"), (SOC2, "CC5.3"),
         (RBI, "2.1")),
        (("Purpose",
          _p("This policy sets out how [Organisation name] protects the information it holds "
             "for itself and for its customers, and who is accountable for doing so.")),
         ("Scope",
          _p("It applies to all staff, contractors and third parties who use [Organisation name] "
             "information or systems, wherever they work and on whatever device.")),
         ("Commitment",
          _p("Management commits to keeping information confidential, accurate and available "
             "to the people who need it; to meeting legal, regulatory and contractual duties; "
             "and to improving security year on year.")),
         ("Roles",
          _ul("Management approves this policy and provides the resources to meet it.",
              "[Role: Security owner] runs the security programme and reports on it at least "
              "every [Frequency, e.g. quarter].",
              "Every person follows the policies that sit under this one and reports anything "
              "that looks wrong.")),
         ("Supporting policies",
          _p("Topic policies (access control, backup, incident response and others) sit under "
             "this policy and must be consistent with it.")),
         _OWNER),
    ),
    BuiltIn(
        "access-control-policy", "Access Control Policy",
        "Account lifecycle, least privilege, privileged access and reviews.",
        ((ISO, "A.5.15"), (ISO, "A.5.16"), (ISO, "A.5.18"), (ISO, "A.8.2"), (ISO, "A.8.3"),
         (SOC2, "CC6.1"), (SOC2, "CC6.2"), (SOC2, "CC6.3")),
        (("Purpose",
          _p("To make sure that access to information and systems is granted on a need-to-know "
             "basis and removed when no longer required.")),
         ("Scope",
          _p("All employees, contractors and third parties who are given access to "
             "[Organisation name] systems.")),
         ("User access provisioning",
          _p("Access is requested by the line manager, approved by the system owner, and "
             "recorded. Privileged access needs separate approval from [Role: Security owner].")),
         ("Access reviews",
          _p("User access rights are reviewed at least every [Frequency, e.g. quarter] and the "
             "results kept as evidence.")),
         ("Removal of access",
          _p("Access is removed on the last working day, or immediately for an unplanned exit. "
             "Changes of role trigger a review of the access the person keeps.")),
         _OWNER),
    ),
    BuiltIn(
        "password-authentication-standard", "Password and Authentication Standard",
        "Length, MFA, lockout and service-account credentials.",
        ((ISO, "A.5.17"), (ISO, "A.8.5"), (SOC2, "CC6.1")),
        (("Purpose",
          _p("To set the minimum rules for proving who someone is before they reach "
             "[Organisation name] systems.")),
         ("Passwords",
          _ul("At least [Number, e.g. 12] characters; long passphrases are encouraged.",
              "Not reused across systems and never shared, written down or sent by email.",
              "Changed at once if there is any sign it has been exposed.")),
         ("Multi-factor authentication",
          _p("Multi-factor authentication is required for remote access, administrator "
             "accounts, email and any system holding customer data.")),
         ("Lockout",
          _p("Accounts lock after [Number, e.g. 5] failed attempts and unlock only after a delay "
             "or a verified reset.")),
         ("Service and shared accounts",
          _p("Service-account secrets are stored in [Tool: secrets vault], rotated at least "
             "every [Frequency, e.g. year], and have a named owner. Shared personal logins are "
             "not allowed.")),
         _OWNER),
    ),
    BuiltIn(
        "backup-recovery-policy", "Backup and Recovery Policy",
        "Backup scope, frequency, retention and restore testing.",
        ((ISO, "A.8.13"), (SOC2, "A1.2"), (RBI, "5.2")),
        (("Purpose",
          _p("To make sure [Organisation name] can recover its data and services after loss, "
             "corruption or a disaster.")),
         ("What is backed up",
          _p("Production databases, file stores, configuration and source code listed in "
             "[Document: system inventory].")),
         ("Frequency and retention",
          _ul("Databases: at least every [Frequency, e.g. 24 hours], kept for [Period, e.g. 35 days].",
              "At least one copy is kept off-site or in a separate cloud account, encrypted.")),
         ("Restore testing",
          _p("A restore is tested at least every [Frequency, e.g. quarter]. The result, the "
             "time taken and any problems are recorded as evidence.")),
         ("Monitoring",
          _p("Failed backups raise an alert to [Role: Operations owner] and are fixed or "
             "re-run within one working day.")),
         _OWNER),
    ),
    BuiltIn(
        "incident-response-plan", "Incident Response Plan",
        "Detection, triage, escalation, customer and regulator notice.",
        ((ISO, "A.5.24"), (ISO, "A.5.25"), (ISO, "A.5.26"), (ISO, "A.6.8"), (SOC2, "CC7.3"),
         (SOC2, "CC7.4"), (SOC2, "CC7.5"), (RBI, "6.2")),
        (("Purpose",
          _p("To handle security incidents at [Organisation name] quickly and consistently, limit "
             "their harm, and learn from them.")),
         ("Reporting",
          _p("Anyone who notices something suspicious reports it straight away to "
             "[Contact: security mailbox or phone]. Reporting in good faith is never punished.")),
         ("Triage and severity",
          _p("[Role: Incident lead] assesses each report, decides whether it is an incident and "
             "sets a severity (low, medium, high, critical) based on the data and services affected.")),
         ("Response",
          _ul("Contain: isolate affected systems and accounts.",
              "Eradicate and recover: remove the cause, restore from known-good state.",
              "Keep a timeline of decisions and actions as the incident runs.")),
         ("Notification",
          _p("Customers, regulators and other parties are told within the time their contracts "
             "or the law require, for example within [Period, e.g. 6 hours] for a reportable "
             "incident. [Role: Incident lead] approves every external notice.")),
         ("Review",
          _p("Every high or critical incident gets a review within [Period, e.g. 10 working days]; "
             "actions are tracked to closure.")),
         _OWNER),
    ),
    BuiltIn(
        "business-continuity-policy", "Business Continuity Policy",
        "Impact analysis, recovery objectives and annual testing.",
        ((ISO, "A.5.29"), (ISO, "A.5.30"), (SOC2, "CC9.1"), (SOC2, "A1.3"), (RBI, "5.2")),
        (("Purpose",
          _p("To keep the services [Organisation name] provides running, or bring them back "
             "quickly, when something disruptive happens.")),
         ("Business impact analysis",
          _p("Critical services are identified with their owners, the impact of an outage over "
             "time, and their dependencies. The analysis is refreshed every year.")),
         ("Recovery objectives",
          _p("Each critical service has a recovery time objective and a recovery point "
             "objective, for example [RTO, e.g. 4 hours] and [RPO, e.g. 1 hour].")),
         ("Plans",
          _p("Continuity and recovery plans name who does what, how staff are contacted, and "
             "how security is kept during the disruption.")),
         ("Testing",
          _p("Plans are tested at least once a year by a walkthrough or a live exercise; "
             "lessons learned update the plan.")),
         _OWNER),
    ),
    BuiltIn(
        "vendor-security-policy", "Vendor Security Policy",
        "Due diligence, contracts, monitoring and exit for suppliers.",
        ((ISO, "A.5.19"), (ISO, "A.5.20"), (ISO, "A.5.21"), (ISO, "A.5.22"), (ISO, "A.5.23"),
         (SOC2, "CC9.2"), (RBI, "2.2"), (RBI, "3.1"), (RBI, "3.2"), (RBI, "4.1"), (RBI, "4.2"),
         (RBI, "5.1"), (RBI, "7.1"), (RBI, "8.1")),
        (("Purpose",
          _p("To manage the risk that comes from suppliers who handle [Organisation name] data "
             "or run services for it.")),
         ("Before engaging a supplier",
          _p("The business owner completes a risk assessment and due diligence proportionate "
             "to the data and service involved, including the supplier's financial and "
             "operational strength.")),
         ("Contracts",
          _ul("Security and confidentiality obligations, service levels and incident notice.",
              "A right to audit or to receive independent assurance reports.",
              "Rules for sub-contracting, data location, and return or deletion of data at exit.")),
         ("Ongoing monitoring",
          _p("High-risk suppliers are reviewed at least every [Frequency, e.g. year]; issues are "
             "tracked with the supplier until fixed.")),
         ("Exit and concentration",
          _p("Each critical supplier has an exit plan, and reliance on a single supplier for "
             "several critical services is reported to management.")),
         _OWNER),
    ),
    BuiltIn(
        "acceptable-use-policy", "Acceptable Use Policy",
        "What staff may and may not do with company systems and data.",
        ((ISO, "A.5.10"), (ISO, "A.6.7"), (ISO, "A.8.1"), (SOC2, "CC1.1"), (SOC2, "CC2.2")),
        (("Purpose",
          _p("To explain how people may use [Organisation name] devices, accounts and data.")),
         ("General rules",
          _ul("Use company systems mainly for work; limited personal use is fine if it does not "
              "affect security or work.",
              "Lock your screen when you step away and keep devices with you when travelling.",
              "Do not install unapproved software or connect unknown storage devices.")),
         ("Data handling",
          _p("Store company data only in approved locations, and never send customer data to "
             "personal email or personal cloud storage.")),
         ("Remote working",
          _p("Work from trusted networks or through [Tool: VPN], and keep screens out of view "
             "of others in public places.")),
         ("Monitoring",
          _p("[Organisation name] may monitor its systems to protect them, within the limits "
             "of the law.")),
         _OWNER),
    ),
    BuiltIn(
        "retention-disposal-policy", "Data Retention and Disposal Policy",
        "How long records are kept and how they are destroyed.",
        ((ISO, "A.7.10"), (ISO, "A.7.14"), (ISO, "A.8.10"), (SOC2, "C1.1"), (SOC2, "C1.2"),
         (SOC2, "CC6.5"), (RBI, "6.1")),
        (("Purpose",
          _p("To keep [Organisation name] records only as long as they are needed and to destroy "
             "them safely.")),
         ("Retention schedule",
          _p("Each type of record has a retention period in [Document: retention schedule], "
             "set by legal, regulatory and contractual needs.")),
         ("Disposal",
          _ul("Electronic data is deleted with a method that prevents recovery.",
              "Devices and media are wiped or physically destroyed before re-use or disposal; a "
              "certificate is kept when a disposal company is used.",
              "Paper is shredded or placed in locked confidential waste bins.")),
         ("Legal hold",
          _p("Records under a legal hold are not destroyed until [Role: Legal owner] releases "
             "the hold.")),
         _OWNER),
    ),
    BuiltIn(
        "change-management-policy", "Change Management Policy",
        "Planning, approving, testing and recording changes.",
        ((ISO, "A.8.32"), (ISO, "A.8.9"), (SOC2, "CC8.1"), (SOC2, "CC7.1")),
        (("Purpose",
          _p("To make changes to [Organisation name] production systems safely and traceably.")),
         ("Requesting a change",
          _p("Every change to production is recorded with what changes, why, the risk, how it "
             "was tested and how to roll it back.")),
         ("Approval",
          _p("Changes are approved by someone other than the person making them. Emergency "
             "changes may go first and are approved within [Period, e.g. 2 working days].")),
         ("Testing and release",
          _p("Changes are tested outside production before release, and baseline "
             "configurations are kept up to date afterwards.")),
         _OWNER),
    ),
    BuiltIn(
        "cryptography-policy", "Cryptography Policy",
        "Encryption in transit and at rest, and key management.",
        ((ISO, "A.8.24"), (SOC2, "CC6.1"), (SOC2, "CC6.7"), (RBI, "6.1")),
        (("Purpose",
          _p("To use encryption correctly to protect [Organisation name] and customer data.")),
         ("Where encryption is required",
          _ul("Data sent over public networks uses current TLS versions.",
              "Customer data, backups and laptops are encrypted at rest.")),
         ("Approved algorithms",
          _p("Only algorithms and key lengths listed in [Document: crypto standard] are used; "
             "the list is reviewed every year.")),
         ("Key management",
          _p("Keys are generated, stored and rotated in [Tool: key management service], have "
             "named owners, and are revoked when no longer needed or if exposed.")),
         _OWNER),
    ),
    BuiltIn(
        "logging-monitoring-standard", "Logging and Monitoring Standard",
        "What is logged, how long logs are kept and who reviews them.",
        ((ISO, "A.8.15"), (ISO, "A.8.16"), (SOC2, "CC7.2"), (SOC2, "CC4.1")),
        (("Purpose",
          _p("To record enough activity on [Organisation name] systems to detect problems and "
             "investigate them later.")),
         ("What is logged",
          _p("Sign-ins, administrator actions, access to sensitive data, security alerts and "
             "changes to security settings.")),
         ("Protection and retention",
          _p("Logs are sent to [Tool: central log platform], protected against change, and kept "
             "for at least [Period, e.g. 12 months].")),
         ("Monitoring",
          _p("Alerts for suspicious activity go to [Role: Operations owner] and are reviewed "
             "every working day.")),
         _OWNER),
    ),
    BuiltIn(
        "secure-development-policy", "Secure Development Policy",
        "Security across design, coding, testing and release.",
        ((ISO, "A.8.25"), (ISO, "A.8.26"), (ISO, "A.8.28"), (ISO, "A.8.29"), (ISO, "A.8.31"),
         (SOC2, "CC8.1")),
        (("Purpose",
          _p("To build security into the software [Organisation name] writes.")),
         ("Design",
          _p("Security requirements are agreed at design time for any feature that handles "
             "customer data or authentication.")),
         ("Coding",
          _ul("Code is peer-reviewed before merge.",
              "Secrets are never committed to source control.",
              "Third-party libraries are tracked and updated when vulnerabilities are announced.")),
         ("Testing",
          _p("Automated tests and security scans run before release; significant releases get "
             "a security test, and findings are fixed by severity.")),
         ("Environments",
          _p("Development, test and production are separated; production data is not used in "
             "test without approval and masking.")),
         _OWNER),
    ),
    BuiltIn(
        "hr-security-policy", "HR Security Policy",
        "Screening, terms of employment, training, and leavers.",
        ((ISO, "A.6.1"), (ISO, "A.6.2"), (ISO, "A.6.3"), (ISO, "A.6.4"), (ISO, "A.6.5"),
         (ISO, "A.6.6"), (SOC2, "CC1.4"), (SOC2, "CC1.5")),
        (("Purpose",
          _p("To make sure people joining, working at and leaving [Organisation name] understand "
             "and meet their security responsibilities.")),
         ("Before joining",
          _p("Background checks proportionate to the role are completed before access is "
             "granted. Contracts include confidentiality terms.")),
         ("During employment",
          _p("Everyone completes security awareness training when they join and every "
             "[Frequency, e.g. year] after. Breaches of policy are handled through the "
             "disciplinary process.")),
         ("Leaving or changing role",
          _p("Equipment is returned, access is removed, and the person is reminded of duties "
             "that continue after they leave.")),
         _OWNER),
    ),
    BuiltIn(
        "physical-security-policy", "Physical Security Policy",
        "Office access, visitors, equipment and supporting utilities.",
        ((ISO, "A.7.1"), (ISO, "A.7.2"), (ISO, "A.7.4"), (ISO, "A.7.11"), (SOC2, "CC6.4")),
        (("Purpose",
          _p("To protect [Organisation name] premises, equipment and the information in them.")),
         ("Entry",
          _p("Offices are entered with a personal badge; visitors sign in, wear a visitor badge "
             "and are escorted in restricted areas.")),
         ("Secure areas",
          _p("Server and network rooms are locked, access is limited to named people, and entry "
             "is logged or monitored.")),
         ("Equipment and utilities",
          _p("Critical equipment is protected against power loss and environmental damage, and "
             "the protection is tested every [Frequency, e.g. year].")),
         _OWNER),
    ),
)

BY_KEY = {b.key: b for b in CATALOGUE}


def _clause_ids(conn, tenant_id: str) -> dict[tuple[str, str], str]:
    fw, fc = t("frameworks"), t("framework_clauses")
    return {(r["code"], r["ref"]): r["id"] for r in conn.execute(
        select(fw.c.code, fc.c.ref, fc.c.id)
        .select_from(fc.join(fw, fw.c.id == fc.c.framework_id))
        .where(fw.c.tenant_id == tenant_id)).mappings()}


def seed(conn, tenant_id: str, owner_person_id: str, member_id: str | None = None) -> int:
    """Copy every built-in template the organisation does not have yet. Returns how many.

    Tags whose framework or clause the organisation has removed are skipped, not recreated:
    the organisation's frameworks are its own.
    """
    d, dv, ptc = t("documents"), t("document_versions"), t("policy_template_clauses")
    have = set(conn.execute(select(d.c.template_source_key).where(
        d.c.tenant_id == tenant_id, d.c.template_source_key.is_not(None))).scalars())
    clauses = _clause_ids(conn, tenant_id)
    now, made = now_iso(), 0
    for b in CATALOGUE:
        if b.key in have:
            continue
        doc_id = str(uuid.uuid4())
        conn.execute(insert(d).values(
            id=doc_id, tenant_id=tenant_id, title=b.title, description=b.summary,
            document_type="TEMPLATE", classification="INTERNAL", write_mode="AUTHORED",
            owner_person_id=owner_person_id, review_cadence_months=None, status="ACTIVE",
            template_source_key=b.key, created_at=now, updated_at=now))
        conn.execute(insert(dv).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, document_id=doc_id, major=1, minor=0,
            content=b.html(), content_format="HTML", status="DRAFT",
            created_by_member_id=member_id, created_at=now, updated_at=now))
        tags = list(dict.fromkeys(clauses[tag] for tag in b.tags if tag in clauses))
        if tags:
            conn.execute(insert(ptc), [{"tenant_id": tenant_id, "document_id": doc_id,
                                        "clause_id": cid, "created_at": now} for cid in tags])
        made += 1
    return made


def default_owner(conn, tenant_id: str, user_id: str | None) -> str | None:
    """The person a new document should belong to when the caller does not pick one: the
    caller's own people row, else the organisation owner's. None when neither exists."""
    ppl, ten = t("people"), t("tenants")
    for uid in (user_id, conn.execute(select(ten.c.super_admin_user_id).where(
            ten.c.id == tenant_id)).scalar()):
        if not uid:
            continue
        pid = conn.execute(select(ppl.c.id).where(
            ppl.c.tenant_id == tenant_id, ppl.c.user_id == uid).limit(1)).scalar()
        if pid:
            return pid
    return None


def member_id(conn, tenant_id: str, user_id: str | None) -> str | None:
    if not user_id:
        return None
    m = t("tenant_members")
    return conn.execute(select(m.c.id).where(
        m.c.tenant_id == tenant_id, m.c.user_id == user_id)).scalar()
