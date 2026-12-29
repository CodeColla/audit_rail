"""#86 — the ISMS scope questionnaire, the facts it yields, and the built-in sector presets.

Code, not data (the `privacy_catalog.py` pattern): `scope_profiles.answers` is keyed by the
question keys below, so a question can be added or reworded without DDL. Keys are stable
identifiers; never reuse one for a different question, and never reuse an option value for a
different meaning, because applicability rules (`scope_rules.py`, and any a tenant wrote) name the
facts these answers produce.

A fact is **known** only when the question behind it has been answered. A rule that needs an
unknown fact proposes nothing for its clause or control (it is reported as "needs an answer"),
so a half-filled questionnaire never marks controls not applicable by omission.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import HTTPException


@dataclass(frozen=True)
class Question:
    key: str
    section: str
    kind: str                      # single | multi | bool | int | text
    label: str
    help: str = ""
    options: tuple[tuple[str, str], ...] = field(default_factory=tuple)


SECTIONS: tuple[tuple[str, str, str], ...] = (
    ("organisation", "Organisation & customers",
     "What the organisation does and which kinds of customers it serves."),
    ("premises", "Locations & premises",
     "Every site, and whether it is inside the ISMS scope. Excluded sites need a reason."),
    ("workforce", "Workforce", "Headcount and how people work."),
    ("development", "Software development & platform",
     "Whether software is built, by whom, and whether customers use a platform you run."),
    ("infrastructure", "Infrastructure & hosting", "Where systems run and how big the estate is."),
    ("data", "Data & regulation",
     "Personal data, the laws and regulators that apply, and continuity requirements."),
)

SECTORS = (("MANUFACTURING", "Manufacturing"), ("IT_SAAS", "IT / SaaS product"),
           ("IT_SERVICES", "IT services"), ("BFSI", "Banking, financial services & insurance"),
           ("HEALTHCARE", "Healthcare"), ("RETAIL", "Retail & e-commerce"),
           ("LOGISTICS", "Logistics"), ("GOVERNMENT", "Government / public sector"),
           ("EDUCATION", "Education"), ("OTHER", "Other"))
CLIENT_DOMAINS = (("BANKING", "Banking"), ("INSURANCE", "Insurance"),
                  ("CAPITAL_MARKETS", "Capital markets"), ("MANUFACTURING", "Manufacturing"),
                  ("IT", "IT / technology"), ("HEALTHCARE", "Healthcare"),
                  ("GOVERNMENT", "Government"), ("RETAIL", "Retail"),
                  ("CONSUMERS", "Consumers (B2C)"), ("OTHER", "Other"))
REGULATIONS = (("DPDP", "DPDP Act 2023 (India)"), ("GDPR", "GDPR"), ("PCI_DSS", "PCI DSS"),
               ("RBI", "RBI directions"), ("SEBI", "SEBI (CSCRF)"), ("IRDAI", "IRDAI guidelines"),
               ("HIPAA", "HIPAA"), ("OTHER", "Other"))
CLOUD_PROVIDERS = (("AWS", "AWS"), ("AZURE", "Microsoft Azure"), ("GCP", "Google Cloud"),
                   ("ORACLE", "Oracle Cloud"), ("OTHER", "Other"))

QUESTIONS: tuple[Question, ...] = (
    Question("sector", "organisation", "single", "The organisation's own sector", options=SECTORS),
    Question("sector_other", "organisation", "text", "Sector, if Other"),
    Question("client_domains", "organisation", "multi", "Client domains you serve",
             "Pick every kind of customer you deliver to.", CLIENT_DOMAINS),
    Question("headcount_fte", "workforce", "int", "Employees (FTE)"),
    Question("headcount_contractors", "workforce", "int", "Contractors and consultants"),
    Question("work_model", "workforce", "single", "How people work",
             options=(("ON_SITE", "On site"), ("HYBRID", "Hybrid"), ("REMOTE", "Fully remote"))),
    Question("sdlc_model", "development", "single", "Software development",
             "In-house means your own staff write code; outsourced means a vendor does.",
             (("IN_HOUSE", "In house"), ("OUTSOURCED", "Outsourced"),
              ("BOTH", "Both in house and outsourced"),
              ("NONE", "None: off-the-shelf software only"))),
    Question("platform_model", "development", "single", "Platform",
             options=(("OWN_PLATFORM", "We run our own platform or product for customers"),
                      ("SERVICES_ONLY", "Services only: no platform of our own"))),
    Question("uses_ai_ml", "development", "bool",
             "AI / ML models are built or used in what you deliver"),
    Question("hosting_model", "infrastructure", "single", "Hosting",
             options=(("ON_PREM", "Own data centre or server room"), ("CLOUD", "Public cloud"),
                      ("HYBRID", "Hybrid: own data centre and public cloud"),
                      ("NONE", "No servers of our own (SaaS tools only)"))),
    Question("cloud_providers", "infrastructure", "multi", "Cloud providers", options=CLOUD_PROVIDERS),
    Question("endpoint_count", "infrastructure", "int", "Endpoints (laptops and desktops)"),
    Question("server_count", "infrastructure", "int", "Servers (physical and virtual)"),
    Question("processes_personal_data", "data", "bool",
             "Personal data of customers, employees or others is processed"),
    Question("processes_sensitive_data", "data", "bool",
             "Sensitive personal data is processed (health, financial, biometric, government IDs)"),
    Question("regulations", "data", "multi", "Acts and regulations that apply", options=REGULATIONS),
    Question("regulations_other", "data", "text", "Other regulations"),
    Question("dr_bcp_required", "data", "bool",
             "Customers or regulators require documented DR / BCP"),
)
BY_KEY = {q.key: q for q in QUESTIONS}

PREMISE_KINDS = ("OFFICE", "PLANT", "DATA_CENTRE", "WAREHOUSE", "BRANCH", "REMOTE_HUB", "OTHER")

#: fact -> (what it means, in "the organisation ..." form; the questions it is derived from).
STATIC_FACTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "in_house_dev": ("develops software in house", ("sdlc_model",)),
    "outsourced_dev": ("outsources software development", ("sdlc_model",)),
    "own_platform": ("runs its own platform or product for customers", ("platform_model",)),
    "uses_ai": ("builds or uses AI / ML models", ("uses_ai_ml",)),
    "uses_cloud": ("uses public cloud services", ("hosting_model", "cloud_providers")),
    "own_datacenter": ("runs its own data centre or server room", ("hosting_model", "premises")),
    "remote_workforce": ("has remote or hybrid staff", ("work_model",)),
    "has_contractors": ("uses contractors or consultants", ("headcount_contractors",)),
    "processes_personal_data": ("processes personal data", ("processes_personal_data",)),
    "processes_sensitive_data": ("processes sensitive personal data", ("processes_sensitive_data",)),
    "dr_bcp_required": ("must maintain documented DR / BCP", ("dr_bcp_required",)),
    "premises_in_scope": ("has premises inside the ISMS scope", ("premises",)),
    "it_premises_in_scope": ("runs IT operations at a site inside the ISMS scope", ("premises",)),
}


def all_facts() -> dict[str, tuple[str, tuple[str, ...]]]:
    """Every fact a rule may name: the static ones plus one per regulation, client domain and
    sector option."""
    out = dict(STATIC_FACTS)
    for value, label in REGULATIONS:
        out[f"reg_{value.lower()}"] = (f"is subject to {label}", ("regulations",))
    for value, label in CLIENT_DOMAINS:
        out[f"serves_{value.lower()}"] = (f"serves {label.lower()} customers", ("client_domains",))
    for value, label in SECTORS:
        out[f"sector_{value.lower()}"] = (f"is in the {label.lower()} sector", ("sector",))
    return out


FACTS = all_facts()


def fact_label(fact: str) -> str:
    return FACTS.get(fact, (fact.replace("_", " "), ()))[0]


def catalog() -> dict:
    """The questionnaire as the UI renders it."""
    return {
        "sections": [{"key": k, "label": label, "help": help_,
                      "questions": [{"key": q.key, "kind": q.kind, "label": q.label, "help": q.help,
                                     "options": [{"value": v, "label": lab} for v, lab in q.options]}
                                    for q in QUESTIONS if q.section == k]}
                     for k, label, help_ in SECTIONS],
        "premise_kinds": list(PREMISE_KINDS),
        "facts": [{"key": k, "label": v[0], "questions": list(v[1])} for k, v in FACTS.items()],
    }


# ─────────────────────────────────────────────────────────────── validation

def validate_answers(raw: dict) -> dict:
    """Return a clean copy, or 400 naming the first bad answer. A null or empty answer is
    dropped, which is how a question is "un-answered"."""
    if not isinstance(raw, dict):
        raise HTTPException(400, "answers must be an object")
    out: dict = {}
    for key, value in raw.items():
        q = BY_KEY.get(key)
        if q is None:
            raise HTTPException(400, f"unknown question {key!r}")
        if value is None or value == "":
            continue
        allowed = {v for v, _ in q.options}
        if q.kind == "single":
            if not isinstance(value, str) or value not in allowed:
                raise HTTPException(400, f"{key} must be one of: {', '.join(sorted(allowed))}")
        elif q.kind == "multi":
            if not isinstance(value, list) or not all(isinstance(v, str) and v in allowed for v in value):
                raise HTTPException(400, f"{key} must be a list drawn from: {', '.join(sorted(allowed))}")
            value = sorted(set(value), key=[v for v, _ in q.options].index)
        elif q.kind == "bool":
            if not isinstance(value, bool):
                raise HTTPException(400, f"{key} must be true or false")
        elif q.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
                raise HTTPException(400, f"{key} must be a whole number of 0 or more")
        else:
            if not isinstance(value, str) or len(value) > 500:
                raise HTTPException(400, f"{key} must be text of at most 500 characters")
            value = value.strip()
            if not value:
                continue
        out[key] = value
    return out


def validate_premises(raw: list) -> list[dict]:
    if not isinstance(raw, list):
        raise HTTPException(400, "premises must be a list")
    if len(raw) > 500:
        raise HTTPException(400, "at most 500 premises")
    out = []
    for i, p in enumerate(raw):
        if not isinstance(p, dict):
            raise HTTPException(400, f"premise {i + 1} must be an object")
        unknown = set(p) - {"id", "name", "city", "country", "kind", "headcount", "in_isms_scope",
                            "it_operations", "exclusion_reason"}
        if unknown:
            raise HTTPException(400, f"premise {i + 1}: unknown field {sorted(unknown)[0]!r}")
        name = str(p.get("name") or "").strip()
        if not name:
            raise HTTPException(400, f"premise {i + 1} needs a name")
        kind = p.get("kind") or "OFFICE"
        if kind not in PREMISE_KINDS:
            raise HTTPException(400, f"{name}: kind must be one of: {', '.join(PREMISE_KINDS)}")
        country = (p.get("country") or "").strip().upper() or None
        if country is not None and (len(country) != 2 or not country.isalpha() or not country.isascii()):
            raise HTTPException(400, f"{name}: country must be a two-letter ISO code, e.g. IN")
        headcount = p.get("headcount")
        if headcount is not None and (isinstance(headcount, bool) or not isinstance(headcount, int)
                                      or headcount < 0):
            raise HTTPException(400, f"{name}: headcount must be a whole number of 0 or more")
        in_scope = p.get("in_isms_scope", True)
        it_ops = p.get("it_operations", False)
        if not isinstance(in_scope, bool) or not isinstance(it_ops, bool):
            raise HTTPException(400, f"{name}: in_isms_scope and it_operations must be true or false")
        reason = (p.get("exclusion_reason") or "").strip() or None
        if not in_scope and not reason:
            raise HTTPException(400, f"{name}: say why this site is outside the ISMS scope")
        out.append({"id": p.get("id") if isinstance(p.get("id"), str) else None,
                    "name": name[:200], "city": (str(p.get("city") or "").strip() or None),
                    "country": country, "kind": kind, "headcount": headcount,
                    "in_isms_scope": in_scope, "it_operations": it_ops,
                    "exclusion_reason": reason if not in_scope else None})
    return out


# ─────────────────────────────────────────────────────────────── facts

def derive(answers: dict, premises: list[dict]) -> tuple[set[str], set[str]]:
    """(facts that hold, facts whose value is known). A fact can be known and false."""
    facts: set[str] = set()
    known: set[str] = set()

    def put(fact: str, value: bool) -> None:
        known.add(fact)
        if value:
            facts.add(fact)

    sdlc = answers.get("sdlc_model")
    if sdlc:
        put("in_house_dev", sdlc in ("IN_HOUSE", "BOTH"))
        put("outsourced_dev", sdlc in ("OUTSOURCED", "BOTH"))
    if answers.get("platform_model"):
        put("own_platform", answers["platform_model"] == "OWN_PLATFORM")
    if "uses_ai_ml" in answers:
        put("uses_ai", answers["uses_ai_ml"])
    hosting, providers = answers.get("hosting_model"), answers.get("cloud_providers") or []
    if hosting or providers:
        put("uses_cloud", hosting in ("CLOUD", "HYBRID") or bool(providers))
    dc_site = any(p["kind"] == "DATA_CENTRE" and p["in_isms_scope"] for p in premises)
    if hosting or dc_site:
        put("own_datacenter", hosting in ("ON_PREM", "HYBRID") or dc_site)
    if answers.get("work_model"):
        put("remote_workforce", answers["work_model"] in ("HYBRID", "REMOTE"))
    if "headcount_contractors" in answers:
        put("has_contractors", answers["headcount_contractors"] > 0)
    sensitive = answers.get("processes_sensitive_data")
    if "processes_sensitive_data" in answers:
        put("processes_sensitive_data", sensitive)
    if "processes_personal_data" in answers or sensitive:
        put("processes_personal_data", bool(answers.get("processes_personal_data") or sensitive))
    if "dr_bcp_required" in answers:
        put("dr_bcp_required", answers["dr_bcp_required"])
    if premises:
        put("premises_in_scope", any(p["in_isms_scope"] for p in premises))
        put("it_premises_in_scope", any(p["in_isms_scope"] and p["it_operations"] for p in premises))
    for key, prefix, options in (("regulations", "reg_", REGULATIONS),
                                 ("client_domains", "serves_", CLIENT_DOMAINS)):
        if key in answers:
            chosen = set(answers[key])
            for value, _ in options:
                put(prefix + value.lower(), value in chosen)
    if answers.get("sector"):
        for value, _ in SECTORS:
            put(f"sector_{value.lower()}", answers["sector"] == value)
    return facts, known


def unanswered_for(facts_needed: set[str], known: set[str]) -> list[str]:
    """The question keys that would settle the unknown facts in `facts_needed`."""
    out: list[str] = []
    for f in sorted(facts_needed - known):
        for q in FACTS.get(f, ("", ()))[1]:
            if q not in out:
                out.append(q)
    return out


# ─────────────────────────────────────────────────────────────── built-in presets

def _office(name, city="Pune", in_scope=True, it=True, kind="OFFICE", headcount=None, reason=None):
    return {"name": name, "city": city, "country": "IN", "kind": kind, "headcount": headcount,
            "in_isms_scope": in_scope, "it_operations": it, "exclusion_reason": reason}


#: key -> preset. The id the API shows is `builtin:<key>`.
BUILTIN_PRESETS: dict[str, dict] = {
    "manufacturing-it-office": {
        "name": "Manufacturing — 1 IT office + plant floors",
        "description": "A manufacturer whose IT runs from one corporate office; plant floors and "
                       "the warehouse are outside the ISMS. No software development, on-premises "
                       "servers, employee personal data under DPDP.",
        "answers": {"sector": "MANUFACTURING", "client_domains": ["MANUFACTURING"],
                    "headcount_fte": 400, "headcount_contractors": 60, "work_model": "ON_SITE",
                    "sdlc_model": "NONE", "platform_model": "SERVICES_ONLY", "uses_ai_ml": False,
                    "hosting_model": "ON_PREM", "cloud_providers": [],
                    "processes_personal_data": True, "processes_sensitive_data": False,
                    "regulations": ["DPDP"], "dr_bcp_required": False},
        "premises": [
            _office("Corporate & IT office", headcount=60),
            _office("Plant 1", kind="PLANT", in_scope=False, it=False, headcount=200,
                    reason="Plant floor: no IT operations, outside the ISMS scope"),
            _office("Plant 2", kind="PLANT", in_scope=False, it=False, headcount=120,
                    reason="Plant floor: no IT operations, outside the ISMS scope"),
            _office("Central warehouse", kind="WAREHOUSE", in_scope=False, it=False, headcount=20,
                    reason="Storage only: no IT operations, outside the ISMS scope"),
        ],
        "scope_statement": "The ISMS covers the information, people and IT services run from the "
                           "corporate IT office that support the organisation's manufacturing "
                           "business.",
        "exclusions_note": "Plant floors and the warehouse are excluded: they hold no IT "
                           "operations and access the corporate systems only as users.",
    },
    "it-services-aws-dev": {
        "name": "IT Services — AWS + in-house development",
        "description": "An IT services company that builds software for clients in house and "
                       "hosts it on AWS. Serves banks and technology firms; DPDP and GDPR apply.",
        "answers": {"sector": "IT_SERVICES", "client_domains": ["BANKING", "IT"],
                    "headcount_fte": 150, "headcount_contractors": 20, "work_model": "HYBRID",
                    "sdlc_model": "IN_HOUSE", "platform_model": "SERVICES_ONLY",
                    "uses_ai_ml": False, "hosting_model": "CLOUD", "cloud_providers": ["AWS"],
                    "processes_personal_data": True, "processes_sensitive_data": False,
                    "regulations": ["DPDP", "GDPR"], "dr_bcp_required": True},
        "premises": [_office("Head office", headcount=150)],
        "scope_statement": "The ISMS covers software development, delivery and support services "
                           "provided to clients from the head office and the AWS environments "
                           "the organisation operates.",
        "exclusions_note": "Client-owned infrastructure is excluded: clients secure it themselves.",
    },
    "saas-cloud-pii": {
        "name": "SaaS — cloud-only + customer PII",
        "description": "A SaaS product company, fully remote and cloud-only, holding customer "
                       "personal and sensitive data. DPDP and GDPR apply; DR / BCP is required.",
        "answers": {"sector": "IT_SAAS", "client_domains": ["BANKING", "HEALTHCARE", "CONSUMERS"],
                    "headcount_fte": 60, "headcount_contractors": 5, "work_model": "REMOTE",
                    "sdlc_model": "IN_HOUSE", "platform_model": "OWN_PLATFORM",
                    "uses_ai_ml": False, "hosting_model": "CLOUD", "cloud_providers": ["AWS"],
                    "processes_personal_data": True, "processes_sensitive_data": True,
                    "regulations": ["DPDP", "GDPR"], "dr_bcp_required": True},
        "premises": [_office("Registered office", city="Bengaluru", it=False, headcount=5)],
        "scope_statement": "The ISMS covers the design, development, operation and support of the "
                           "organisation's SaaS platform and the customer data it processes.",
        "exclusions_note": "Physical data-centre controls are inherited from the cloud provider "
                           "and covered by its own certifications.",
    },
}
