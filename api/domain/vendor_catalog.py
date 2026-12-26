"""#35 — the built-in starter vendor questionnaire.

A baseline set of security questions most banks and enterprise customers expect a supplier to
answer. Organisations load it once ("Add starter template"), then edit their copy like any other
template; the code catalogue itself is never changed in place for an organisation.
"""

from __future__ import annotations

STARTER_NAME = "Baseline vendor security questionnaire"
STARTER_VERSION = "v1"
STARTER_INTRO = (
    "Please answer each question for the service you provide to us. Where a question asks for "
    "evidence, attach a document (policy, certificate, report or screenshot). Choose N/A only "
    "when the question genuinely does not apply, and say why in the comment."
)

# (section, text, critical, evidence_requested, weight)
_ITEMS: list[tuple[str, str, bool, bool, float]] = [
    ("Governance", "Do you maintain a documented information security policy approved by management and reviewed at least annually?", False, True, 1),
    ("Governance", "Is a named person accountable for information security in your organisation?", False, False, 1),
    ("Governance", "Do you hold a current independent certification or attestation (e.g. ISO/IEC 27001, SOC 2 Type II)?", False, True, 2),
    ("Governance", "Do your employees and contractors complete security awareness training at least annually?", False, False, 1),
    ("Governance", "Do you screen employees with access to customer data before they start?", False, False, 1),
    ("Access control", "Is multi-factor authentication enforced for all administrative and remote access?", True, False, 2),
    ("Access control", "Are user access rights reviewed at least quarterly for systems that hold our data?", False, True, 1),
    ("Access control", "Is access removed within one business day when a person leaves or changes role?", False, False, 1),
    ("Access control", "Are privileged accounts separate from day-to-day accounts and individually attributable?", False, False, 1),
    ("Data protection", "Is our data encrypted in transit using TLS 1.2 or later?", True, False, 2),
    ("Data protection", "Is our data encrypted at rest?", True, False, 2),
    ("Data protection", "Do you know, and will you disclose, every location (country) where our data is stored or processed?", False, False, 1),
    ("Data protection", "Will our data be returned or securely deleted at the end of the contract, with confirmation?", False, False, 1),
    ("Data protection", "Do you disclose all sub-processors that handle our data and notify us before adding new ones?", False, True, 1),
    ("Operations", "Are security patches for critical vulnerabilities applied within 30 days?", True, False, 2),
    ("Operations", "Do you run anti-malware or endpoint detection on servers and workstations?", False, False, 1),
    ("Operations", "Are security-relevant logs collected centrally and retained for at least 12 months?", False, False, 1),
    ("Operations", "Is an independent penetration test performed at least annually, with findings tracked to closure?", False, True, 2),
    ("Operations", "Are changes to production systems reviewed, approved and logged?", False, False, 1),
    ("Resilience", "Are backups of our data taken regularly, encrypted, and restore-tested at least annually?", False, True, 1),
    ("Resilience", "Do you maintain and test a business continuity and disaster recovery plan?", False, True, 1),
    ("Incident response", "Do you have a documented incident response process?", False, True, 1),
    ("Incident response", "Will you notify us of a security incident affecting our data within 72 hours of discovery?", True, False, 2),
    ("Secure development", "If you develop software for us, do you follow a secure development lifecycle including code review and dependency scanning?", False, False, 1),
    ("Compliance", "Are you able to comply with the data protection laws that apply to our data (e.g. GDPR, India's DPDP Act)?", False, False, 1),
]


def starter_items() -> list[dict]:
    """The catalogue as template-item rows, numbered within the whole questionnaire."""
    return [{"section": section, "number": str(i), "text": text, "guidance": None,
             "response_scale": ["yes", "partial", "no", "na"], "fail_values": ["no"],
             "weight": weight, "is_critical": critical, "evidence_requested": evidence,
             "control_id": None, "sort_order": i * 10}
            for i, (section, text, critical, evidence, weight) in enumerate(_ITEMS, start=1)]
