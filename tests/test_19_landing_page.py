"""#19 — the landing page sells AuditRail as GRC + Security Operations, licensed per deployment.

AuditRail is custom-deployed with a licence key per deployment: the page must never offer a
signup, a free trial or a price list again, must never claim SIEM-style real-time alerting, and
must stay offline-safe (no CDN, font or analytics request). These are static checks over
`landingpage/` source, so they run without Node; the built `dist/` is checked too when present.
"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
LP = REPO / "landingpage"
SRC = LP / "src"
COMPONENTS = SRC / "components"

# Text the page is built from. SVG/PNG assets are excluded: an SVG's path data and xmlns are not
# copy, and binary files are not text.
TEXT_FILES = sorted(
    [p for p in SRC.rglob("*") if p.suffix in {".ts", ".tsx", ".css"}]
    + [LP / "index.html", LP / "public" / "site.webmanifest", LP / ".env.example"]
)


def _all_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in TEXT_FILES)


def _read(rel: str) -> str:
    return (LP / rel).read_text(encoding="utf-8")


def test_text_files_found():
    assert len(TEXT_FILES) >= 15, TEXT_FILES


# PLAN.md §2.11's wording check, verbatim, plus the hyphenated and spaced forms of "signup".
BANNED = re.compile(
    r"free|trial|pricing|plan|siem|real-time|realtime|signup|sign-up|sign up|get started"
    r"|24\s*[x×/]\s*7",
    re.I,
)


@pytest.mark.parametrize("path", TEXT_FILES, ids=lambda p: str(p.relative_to(LP)))
def test_no_pricing_trial_signup_or_siem_wording(path):
    hits = [(n, line.strip()) for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if BANNED.search(line)]
    assert not hits, hits


def test_pricing_section_and_signup_setting_are_gone():
    assert not (COMPONENTS / "Pricing.tsx").exists()
    text = _all_text()
    assert "SIGNUP_URL" not in text
    assert "#pricing" not in text
    assert 'id="pricing"' not in text


def test_offline_safe_no_external_urls_or_new_tabs():
    text = _all_text()
    assert not re.search(r"https?://", text), re.findall(r"https?://\S+", text)
    assert not re.search(r"//[\w.-]*(fonts|cdn)[\w.-]*\.", text, re.I)
    # No link leaves the page in a new tab: the only outbound links are mailto.
    assert 'target="_blank"' not in text


def test_every_href_is_an_anchor_on_the_page_or_a_mailto():
    text = "\n".join(p.read_text(encoding="utf-8") for p in COMPONENTS.glob("*.tsx"))
    ids = set(re.findall(r'\bid="([a-z0-9-]+)"', text))
    literal = re.findall(r'href="([^"]+)"', text)
    for href in literal:
        assert href.startswith("#"), href
        assert href[1:] in ids, f"{href} points at no section"
    # Computed hrefs are the mailto helper, or Nav's LINKS (checked below).
    for expr in re.findall(r"href=\{([^}]+)\}", text):
        assert expr.startswith("mailto(") or expr == "l.href", expr
    for href in re.findall(r'href: "([^"]+)"', text):
        assert href.startswith("#") and href[1:] in ids, href


def test_contact_is_hello_srassociates_mailto():
    env = _read("src/lib/env.ts")
    assert '"hello@srassociates.co"' in env
    assert "mailto:${SALES_EMAIL}" in env
    assert "VITE_SALES_EMAIL=hello@srassociates.co" in _read(".env.example")
    for name in ("Nav", "Hero", "CTASection", "Footer", "DeploymentLicensing"):
        assert "mailto(" in (COMPONENTS / f"{name}.tsx").read_text(encoding="utf-8"), name


def test_hero_positioning_and_meta():
    hero = _read("src/components/Hero.tsx")
    assert "GRC + Security Operations" in hero
    assert "in one place" in hero
    assert "Request a demo" in hero
    html = _read("index.html")
    assert "<title>Auditrail — GRC + Security Operations in one place</title>" in html
    for prop in ('property="og:title"', 'name="twitter:title"'):
        assert re.search(prop + r' content="[^"]*GRC \+ Security Operations in one place', html), prop


def test_sections_in_order():
    app = _read("src/App.tsx")
    order = ["<Nav />", "<Hero />", "<TrustedBy />", "<FeatureGrid />", "<Frameworks />",
             "<HowItWorks />", "<DeploymentLicensing />", "<CTASection />", "<Footer />"]
    positions = [app.index(tag) for tag in order]
    assert positions == sorted(positions)
    assert "Pricing" not in app


def test_deployment_and_licensing_section():
    text = _read("src/components/DeploymentLicensing.tsx")
    for phrase in ("Licensed per deployment", "one licence key for each deployment", "on-prem",
                   "air-gapped", "dedicated instance", "Contact us for a licence",
                   "Docker Compose", "No third-party consoles", "row-level security",
                   "Already a customer?"):
        assert phrase in text, phrase


def test_client_logos_kept():
    # Sumit, 29 Dec 2026: keep IAM, KIAM and IESG Labs to show AuditRail has clients.
    text = _read("src/components/TrustedBy.tsx")
    for logo in ("iam.png", "kiam.png", "iesg-labs.png"):
        assert f"../assets/clients/{logo}" in text, logo
        assert (SRC / "assets" / "clients" / logo).is_file(), logo
    for name in ('"IAM"', '"KIAM"', '"IESG Labs"'):
        assert name in text, name
    assert "100+ users" in text


# Every feature the issue asks the page to show, 1.5.0 and 1.6.0 alike (#92 included).
REQUIRED_FEATURES = [
    # GRC
    "ISO 27001:2022", "SOC 2", "RBI-ITO", "Statement of Applicability", "Scope & SoA profile",
    "e-signatures", "acknowledgements", "network architecture diagrams", "Audit workspaces",
    "Answer library", "Auditor portal", "corrective actions", "Evidence library", "Risk register",
    "methodology", "Treatment actions", "Certificates", "TLS", "incidents", "Training",
    "Vendor assessments", "questionnaire templates", "Vendor portal", "Access review",
    "access register", "RoPA", "DPIA", "Data subject requests", "DPDP", "GDPR", "Cyber calendar",
    "reports", "Trust page", "NDA", "permissions", "API tokens",
    # Security operations
    "Fleet / osquery", "Windows, Linux and macOS", "CIS-lite", "patch", "Local admins",
    "listening ports", "antivirus", "File-integrity hashes", "host CVEs", "15 minutes",
    "443", "Custom host checks", "Nuclei", "naabu", "Trivy", "container-image",
    "Custom scope", "Context-aware severity", "Nessus", "OpenVAS", "Burp", "Nmap XML",
    "Control tests", "GitHub",
    # Deployment
    "air-gapped", "No third-party consoles", "row-level security",
]


def test_feature_showcase_covers_the_issue():
    text = _all_text()
    missing = [f for f in REQUIRED_FEATURES if f not in text]
    assert not missing, missing


def test_built_bundle_is_offline_safe_when_present():
    dist = LP / "dist"
    if not (dist / "index.html").is_file():
        pytest.skip("landingpage/dist not built")
    # SVG namespaces and React's error-decoder message are strings, never fetched.
    allowed = {"www.w3.org", "reactjs.org"}
    hosts = set()
    for p in dist.rglob("*"):
        if p.suffix in {".html", ".js", ".css", ".svg", ".webmanifest"}:
            hosts |= set(re.findall(r"https?://([a-zA-Z0-9.-]+)", p.read_text(encoding="utf-8", errors="ignore")))
    assert hosts <= allowed, hosts - allowed
