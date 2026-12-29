import { motion, useReducedMotion } from "framer-motion";
import {
  Diamond, FileText, ClipboardCheck, FolderCheck, Flame, Boxes, Truck, UserCheck, Database,
  CalendarClock, Globe, Users, Server, Route, Workflow, Radar, ShieldAlert, FlaskConical, Plug,
  type LucideIcon,
} from "lucide-react";

// Every claim below was checked against the merged 1.6.0 code and changes/ (#19). Keep it that
// way: a card names only what ships. `isNew` marks what arrived in 1.6.0.
type Feature = { icon: LucideIcon; title: string; body: string; points: string[]; isNew?: boolean };

const GRC: Feature[] = [
  {
    icon: Diamond,
    title: "Frameworks, controls & SoA",
    body: "95 canonical controls across 16 domains, each mapped to the clauses it satisfies.",
    points: [
      "ISO 27001:2022, SOC 2 and RBI-ITO built in; add your own framework",
      "Statement of Applicability with justifications",
      "Scope & SoA profile: describe your ISMS scope and premises, review proposed applicability",
    ],
    isNew: true,
  },
  {
    icon: FileText,
    title: "Policies & documents",
    body: "Policies and registers written in the app, versioned and approved before they publish.",
    points: [
      "M-of-N approval, frozen PDF / DOCX with e-signatures",
      "Policy acknowledgements by link, no account needed",
      "Versioned network architecture diagrams with sign-off and version compare",
    ],
    isNew: true,
  },
  {
    icon: ClipboardCheck,
    title: "Audits",
    body: "Import a customer's questionnaire, map it to your controls and answer it once.",
    points: [
      "Audit workspaces and checklist import (.xlsx / .csv)",
      "Answer library to reuse what you have already said",
      "Auditor portal with scoped guest access",
      "Findings and corrective actions (CAPA)",
    ],
  },
  {
    icon: FolderCheck,
    title: "Evidence library",
    body: "The proof behind every control, with validity windows so stale proof shows up first.",
    points: [
      "Hashed, read-only snapshots collected by integrations",
      "Linked to controls and audit questions",
      "Gaps and expiries flagged before the auditor finds them",
    ],
  },
  {
    icon: Flame,
    title: "Risk register",
    body: "Risks scored against your own methodology, not a fixed template.",
    points: [
      "Configurable scales, bands and heatmap",
      "Treatment actions with owners and due dates",
      "Scheduled risk reviews and a risk report",
    ],
  },
  {
    icon: Boxes,
    title: "Registers",
    body: "The registers an auditor asks for, each importable in bulk from a spreadsheet.",
    points: [
      "Assets and incidents",
      "Certificates and licences, TLS certificates included, with expiry tracking",
      "Training with assignments and completion",
    ],
  },
  {
    icon: Truck,
    title: "Third-party risk",
    body: "Vendors tiered by criticality and reassessed on a cadence that fits the tier.",
    points: [
      "Vendor assessments and questionnaire templates",
      "Vendor portal by secure link, no account needed",
      "Review, score and record the decision",
    ],
  },
  {
    icon: UserCheck,
    title: "Access reviews & access register",
    body: "Who holds which account, and proof that someone checked it.",
    points: [
      "Access review campaigns with recorded decisions",
      "Employee access register across applications",
      "Reconciles imported account lists and flags leavers with live access",
    ],
    isNew: true,
  },
  {
    icon: Database,
    title: "Privacy",
    body: "Privacy records with DPDP and GDPR wording and deadlines.",
    points: [
      "Data inventory and processing activities (RoPA)",
      "DPIAs with review dates",
      "Data subject requests with statutory deadlines",
    ],
  },
  {
    icon: CalendarClock,
    title: "Cyber calendar, tasks & reports",
    body: "Every dated obligation in one calendar, and the recurring work generated for you.",
    points: [
      "Cyber calendar: tasks, reviews, expiries, audits and VAPT scans, with .ics export",
      "Recurring compliance tasks, chased when overdue",
      "Native PDF, DOCX, XLSX and CSV reports and exports",
    ],
    isNew: true,
  },
  {
    icon: Globe,
    title: "Trust page",
    body: "A public page that answers the first round of customer questions for you.",
    points: [
      "Publish your certifications and public documents",
      "NDA-gated document sharing, signed online",
      "Grant access with an expiry, watermarked per visitor",
    ],
  },
  {
    icon: Users,
    title: "People, roles & API",
    body: "Everyone sees exactly what their role allows, and every change is logged.",
    points: [
      "Fine-grained permissions per module and action",
      "Custom roles for auditors and teams",
      "API tokens and signed webhooks",
    ],
  },
];

const SECOPS: Feature[] = [
  {
    icon: Server,
    title: "Server & endpoint monitoring",
    body: "A bundled Fleet / osquery agent for Windows, Linux and macOS, built as an offline installer.",
    points: [
      "CIS-lite hardening checks, OS and patch state",
      "Local admins, listening ports, antivirus status",
      "File-integrity hashes and host CVEs",
      "Synced every 15 minutes; servers and workstations told apart, linked to assets",
    ],
    isNew: true,
  },
  {
    icon: Route,
    title: "Agents over your own 443",
    body: "Agents report in through the site you already publish, with no firewall change.",
    points: [
      "A relay in the API passes agent traffic and nothing else",
      "Your own internal CA supported",
      "Optional dedicated agent port for LAN-only installs",
    ],
    isNew: true,
  },
  {
    icon: Workflow,
    title: "Custom host checks",
    body: "Your own osquery checks, run on every enrolled host as Control tests.",
    points: [
      "Templates for lockout policy, services, registry, file permissions, packages",
      "Or write the query: read-only guardrails, Admin-authored by default",
      "Evidence on pass, a finding on fail",
    ],
    isNew: true,
  },
  {
    icon: Radar,
    title: "Vulnerability scanning",
    body: "Bundled Nuclei, naabu and Trivy, run only against targets you approve.",
    points: [
      "Port, TLS / web, full and container-image scans, on demand or on a schedule",
      "Custom scope: handpick Nuclei templates, recorded in the report",
      "Scan reports kept as evidence",
    ],
    isNew: true,
  },
  {
    icon: ShieldAlert,
    title: "Vulnerability register",
    body: "Every finding in one register, de-duplicated, with SLA dates and risk acceptance.",
    points: [
      "Context-aware severity: exposure, port, asset criticality, related findings",
      "Severity rules your auditors can edit; the scanner's grade is kept",
      "Imports from Nessus, OpenVAS, Burp, Nmap XML, Trivy, SARIF and CSV",
    ],
    isNew: true,
  },
  {
    icon: FlaskConical,
    title: "Control tests",
    body: "Automated checks that prove a control still works, on a schedule against what is collected.",
    points: [
      "2FA enforced, disks encrypted, agents reporting, no critical past SLA",
      "A failing test opens a finding with an owner and due date",
      "Drift raises in-app alerts and webhooks; Run all on demand",
    ],
  },
];

const INTEGRATIONS = ["GitHub", "Wazuh", "Zabbix", "Nessus", "OpenVAS"];

function Card({ f, i }: { f: Feature; i: number }) {
  const reduceMotion = useReducedMotion();
  const Icon = f.icon;
  return (
    <motion.div
      initial={reduceMotion ? undefined : { opacity: 0, y: 16 }}
      whileInView={reduceMotion ? undefined : { opacity: 1, y: 0 }}
      viewport={{ once: true, margin: "-60px" }}
      transition={{ duration: 0.45, delay: reduceMotion ? 0 : (i % 3) * 0.06, ease: "easeOut" }}
      className="flex flex-col rounded-xl border border-hair bg-paper p-6 shadow-card"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-full bg-accent/10 text-accent">
          <Icon size={20} strokeWidth={2} aria-hidden />
        </div>
        {f.isNew && (
          <span className="rounded-full bg-info-bg px-2.5 py-0.5 text-caption font-semibold text-info">
            New in 1.6.0
          </span>
        )}
      </div>
      <h3 className="mt-4 text-title font-semibold text-ink">{f.title}</h3>
      <p className="mt-2 text-body text-txt2">{f.body}</p>
      <ul className="mt-4 flex flex-col gap-2 border-t border-bd pt-4">
        {f.points.map((p) => (
          <li key={p} className="flex gap-2 text-sm text-txt2">
            <span aria-hidden className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
            <span>{p}</span>
          </li>
        ))}
      </ul>
    </motion.div>
  );
}

function Heading({ eyebrow, title, body }: { eyebrow: string; title: string; body: string }) {
  return (
    <div className="mx-auto max-w-2xl text-center">
      <p className="text-label font-semibold uppercase tracking-wide text-accent">{eyebrow}</p>
      <h2 className="mt-3 text-2xl font-semibold text-ink sm:text-display">{title}</h2>
      <p className="mt-4 text-body text-txt2">{body}</p>
    </div>
  );
}

export function FeatureGrid() {
  return (
    <>
      <section id="features" className="scroll-mt-16 px-4 py-24 sm:px-6">
        <div className="mx-auto max-w-6xl">
          <Heading
            eyebrow="Governance, risk & compliance"
            title="Everything an audit touches, in one place"
            body="Controls, evidence, policies, risks, vendors, access and privacy in one workspace per organisation — so the next questionnaire is a review of what you already said, not a rewrite."
          />
          <div className="mt-14 grid grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-3">
            {GRC.map((f, i) => (
              <Card key={f.title} f={f} i={i} />
            ))}
          </div>
        </div>
      </section>

      <section id="security-operations" className="scroll-mt-16 border-t border-hair/70 bg-canvas px-4 py-24 sm:px-6">
        <div className="mx-auto max-w-6xl">
          <Heading
            eyebrow="Security operations"
            title="The proof, collected by the same platform"
            body="Agents, a bundled scanner and read-only integrations collect host posture and findings on a schedule, then feed the controls, tests and evidence your audits rely on."
          />
          <div className="mt-14 grid grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-3">
            {SECOPS.map((f, i) => (
              <Card key={f.title} f={f} i={i} />
            ))}
          </div>
          <div className="mt-10 flex flex-col items-center gap-4 rounded-xl border border-hair bg-paper px-6 py-5 text-center shadow-card sm:flex-row sm:text-left">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-accent/10 text-accent">
              <Plug size={20} strokeWidth={2} aria-hidden />
            </div>
            <p className="flex-1 text-sm text-txt2">
              <span className="font-semibold text-ink">Integrations.</span> Read-only
              connections pulled on a schedule, with credentials encrypted per organisation and
              every sync kept as an evidence snapshot.
            </p>
            <ul className="flex flex-wrap justify-center gap-2">
              {INTEGRATIONS.map((n) => (
                <li key={n} className="rounded-full border border-hair px-3 py-1 text-label font-semibold text-ink">
                  {n}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>
    </>
  );
}
