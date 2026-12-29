import { useCan, useOrgName } from "../../lib/auth";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, get } from "../../lib/api";
import type { Profile } from "../../lib/scope";
import { Bar, Card, Loading, PageHead, Pill } from "../../lib/ui";

type Dash = {
  kpis: { overall_readiness_pct: number; answered_from_stock_pct: number; open_auditor_asks: number; evidence_freshness_pct: number };
  readiness_by_bank: { assessment_id: string; bank_name: string; status: string; answered: number; total: number; pct: number }[];
  queues: {
    overdue_tasks: { run_id: string; title: string; due_at: string }[];
    expiring_evidence: { id: string; title: string; valid_until: string; status: string }[];
    expiring_assessments: { id: string; third_party_name: string; expires_at: string; outcome: string | null; status: string }[];
    documents_due: { id: string; title: string; kind: string; next_review_at: string; review_status: string }[];
    open_auditor_asks: { id: string; number: string; text: string; bank_name: string }[];
    training_due?: { id: string; title: string; due_on: string | null; status: string; full_name: string }[];
  };
  /** 1.4.0: each count is null when the caller cannot view its module. */
  assurance?: {
    failing_control_tests: number | null; drifted_control_tests_7d: number | null;
    vulns_past_sla: { total: number; critical: number; high: number } | null;
    certificates_expiring_30d: number | null; certificates_expired: number | null;
    overdue_risk_treatments: number | null;
  };
  /** 1.5.0 #34: null without privacy.view (rights requests carry personal data). */
  privacy?: {
    open_requests: number; overdue_requests: number; due_7d_requests: number; dpias_awaiting_signoff: number;
    requests: { id: string; title: string; due_on: string | null; owner_name: string | null; status: "overdue" | "due_soon" | "open" }[];
    dpia_signoffs: { id: string; title: string; due_on: string | null; owner_name: string | null }[];
  } | null;
};

function Privacy({ p }: { p: NonNullable<Dash["privacy"]> }) {
  return (
    <>
      <div className="mb-3 mt-7 flex items-center gap-2">
        <h2 className="text-body font-semibold">Privacy</h2>
        <Link to="/data/requests" className="ml-auto text-label text-accent hover:underline">All rights requests →</Link>
      </div>
      <div className="grid gap-4 md:grid-cols-[repeat(3,minmax(0,1fr))_minmax(0,2fr)]" data-testid="privacy-card">
        <Link to="/data/requests" className="card p-4 transition-colors hover:border-accent">
          <div className="eyebrow mb-2">Open rights requests</div>
          <div className="text-display font-semibold leading-none tnum">{p.open_requests}</div>
          <div className="mt-2 text-label text-txt2">{p.due_7d_requests} due within 7 days</div>
        </Link>
        <Link to="/data/requests?view=overdue" className="card p-4 transition-colors hover:border-accent">
          <div className="eyebrow mb-2">Overdue requests</div>
          <div className={"text-display font-semibold leading-none tnum " + (p.overdue_requests > 0 ? "text-bad" : "text-txt3")}>{p.overdue_requests}</div>
          <div className="mt-2 text-label text-txt2">past the statutory deadline</div>
        </Link>
        <Link to="/data/dpias?status=IN_REVIEW" className="card p-4 transition-colors hover:border-accent">
          <div className="eyebrow mb-2">DPIAs awaiting sign-off</div>
          <div className={"text-display font-semibold leading-none tnum " + (p.dpias_awaiting_signoff > 0 ? "text-warn" : "text-txt3")}>{p.dpias_awaiting_signoff}</div>
          <div className="mt-2 text-label text-txt2">submitted for review</div>
        </Link>
        <Queue title="Rights requests by deadline" count={p.open_requests} tone={p.overdue_requests ? "bad" : "warn"}
          items={p.requests.map((r) => ({ key: r.id, main: r.title, meta: `${r.due_on ? `due ${r.due_on.slice(0, 10)}` : ""}${r.owner_name ? ` · ${r.owner_name}` : ""}`,
            right: <Link to={`/data/requests/view/${r.id}`}><Pill tone={r.status}>{r.status === "due_soon" ? "due soon" : r.status}</Pill></Link> }))} />
      </div>
    </>);
}

function Assurance({ a }: { a: NonNullable<Dash["assurance"]> }) {
  const cards: { label: string; value: number; sub: string; to: string; testid: string }[] = [];
  if (a.failing_control_tests != null)
    cards.push({ label: "Failing control tests", value: a.failing_control_tests, testid: "kpi-failing-tests",
      sub: a.drifted_control_tests_7d ? `${a.drifted_control_tests_7d} drifted in the last 7 days` : "no drift in 7 days",
      to: "/control-tests?result=FAIL" });
  if (a.vulns_past_sla != null)
    cards.push({ label: "Critical / high past SLA", value: a.vulns_past_sla.total, testid: "kpi-vulns-sla",
      sub: `${a.vulns_past_sla.critical} critical · ${a.vulns_past_sla.high} high`, to: "/vulnerabilities?sla=overdue" });
  if (a.certificates_expiring_30d != null)
    cards.push({ label: "Certificates expiring ≤30 days", value: a.certificates_expiring_30d, testid: "kpi-certs",
      sub: a.certificates_expired ? `${a.certificates_expired} already expired` : "none expired",
      to: "/certificates?badge=expiring_30" });
  if (a.overdue_risk_treatments != null)
    cards.push({ label: "Overdue risk treatments", value: a.overdue_risk_treatments, testid: "kpi-risk-treatments",
      sub: "planned or in progress, past due", to: "/risks" });
  if (!cards.length) return null;
  return (
    <>
      <div className="mb-3 mt-7 flex items-center gap-2">
        <h2 className="text-body font-semibold">Security assurance</h2>
      </div>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {cards.map((c) => (
          <Link key={c.label} to={c.to} data-testid={c.testid} className="card p-4 transition-colors hover:border-accent">
            <div className="eyebrow mb-2">{c.label}</div>
            <div className={"text-display font-semibold leading-none tnum " + (c.value > 0 ? "text-bad" : "text-txt3")}>{c.value}</div>
            <div className="mt-2 text-label text-txt2">{c.sub}</div>
          </Link>))}
      </div>
    </>);
}

function Ring({ pct }: { pct: number }) {
  const r = 52, c = 2 * Math.PI * r, off = c * (1 - pct / 100);
  return (
    <svg width="120" height="120" viewBox="0 0 120 120" className="-rotate-90">
      <circle cx="60" cy="60" r={r} fill="none" stroke="#E4E7EB" strokeWidth="10" />
      <circle cx="60" cy="60" r={r} fill="none" stroke="#F97316" strokeWidth="10"
        strokeDasharray={c} strokeDashoffset={off} strokeLinecap="round" />
      <text x="60" y="58" transform="rotate(90 60 60)" textAnchor="middle"
        className="fill-ink text-title font-semibold tnum">{pct}%</text>
      <text x="60" y="74" transform="rotate(90 60 60)" textAnchor="middle"
        className="fill-txt3 text-micro uppercase tracking-widest">ready</text>
    </svg>
  );
}

function Kpi({ label, value, sub, accent }: { label: string; value: string; sub?: string; accent?: boolean }) {
  return (
    <Card>
      <div className="eyebrow mb-2">{label}</div>
      <div className={"text-display font-semibold leading-none tnum " + (accent ? "text-accent" : "")}>{value}</div>
      {sub && <div className="mt-2 text-label text-txt2">{sub}</div>}
    </Card>
  );
}

function Queue({ title, count, tone, items }:
  { title: string; count: number; tone: string; items: { key: string; main: string; meta?: string; right?: React.ReactNode }[] }) {
  return (
    <Card>
      <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold">
        {title}
        <span className={"rounded-full px-2 py-[1px] text-caption font-semibold " +
          (tone === "bad" ? "bg-bad text-white" : tone === "warn" ? "bg-warn text-white" : "bg-info text-white")}>{count}</span>
      </h3>
      {items.length === 0 && <div className="py-3 text-label text-txt3">Nothing right now.</div>}
      {items.slice(0, 5).map((it) => (
        <div key={it.key} className="flex items-center gap-3 border-t border-bd py-2.5 first:border-t-0">
          <div className="min-w-0">
            <div className="truncate text-sm font-medium">{it.main}</div>
            {it.meta && <div className="text-caption text-txt3">{it.meta}</div>}
          </div>
          <div className="ml-auto shrink-0">{it.right}</div>
        </div>
      ))}
    </Card>
  );
}

/** #86 decision 6: until the scope is set up or someone says "not now", the Dashboard asks once. */
function ScopeReminder() {
  const qc = useQueryClient();
  const profile = useQuery({ queryKey: ["scope", "profile"], queryFn: () => get<Profile>("/scope/profile") });
  const skip = useMutation({
    mutationFn: () => api.post("/scope/profile/skip").then((r) => r.data as Profile),
    onSuccess: (p) => qc.setQueryData(["scope", "profile"], p),
  });
  const p = profile.data;
  if (!p || p.status !== "NOT_STARTED" || p.skipped_at) return null;
  return (
    <Card className="mb-4 flex flex-wrap items-center gap-3 border-accent" >
      <div className="min-w-0 flex-1" data-testid="scope-reminder">
        <div className="text-sm font-semibold">Set up your ISMS scope</div>
        <div className="text-label text-txt2">A few answers about your business, sites and systems, and AuditRail proposes which
          ISO 27001 Annex A clauses and controls apply, with a justification for each.</div>
      </div>
      <Link to="/onboarding/scope" className="btn btn-primary">Set up scope</Link>
      <button className="btn" disabled={skip.isPending} onClick={() => skip.mutate()}>Not now</button>
    </Card>
  );
}

export default function Dashboard() {
  const orgName = useOrgName();
  const can = useCan();
  const { data, isLoading } = useQuery({ queryKey: ["dashboard"], queryFn: () => get<Dash>("/dashboard") });
  if (isLoading || !data) return <Loading />;
  const k = data.kpis, q = data.queues;

  return (
    <>
      <PageHead eyebrow="Audit readiness" title="Dashboard"
        lead={`Where ${orgName ?? "your organisation"} stands across every active bank assessment, and what needs attention next.`} />

      {can("soa", "edit") && <ScopeReminder />}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Overall readiness" value={`${k.overall_readiness_pct}%`} accent sub="across mapped questions" />
        <Kpi label="Answered from stock" value={`${k.answered_from_stock_pct}%`} sub="reused, not re-typed" />
        <Kpi label="Open auditor asks" value={String(k.open_auditor_asks)} sub="awaiting response" />
        <Kpi label="Evidence freshness" value={`${k.evidence_freshness_pct}%`} sub="within validity" />
      </div>

      {data.assurance && <Assurance a={data.assurance} />}
      {data.privacy && <Privacy p={data.privacy} />}

      <div className="mb-3 mt-7 flex items-center gap-2">
        <h2 className="text-body font-semibold">Readiness by bank assessment</h2>
      </div>
      <Card className="grid gap-5 md:grid-cols-[150px_1fr] md:items-center">
        <div className="grid place-items-center"><Ring pct={k.overall_readiness_pct} /></div>
        <div className="flex flex-col justify-center gap-3.5">
          {data.readiness_by_bank.length === 0 && <div className="text-sm text-txt3">No assessments yet.</div>}
          {data.readiness_by_bank.map((b) => (
            <div key={b.assessment_id} className="grid grid-cols-[160px_1fr_44px] items-center gap-3">
              <div className="text-sm font-medium">{b.bank_name}
                <span className="block text-caption font-normal capitalize text-txt3">{b.status.replace(/_/g, " ")}</span>
              </div>
              <Bar pct={b.pct} muted={b.status === "submitted"} />
              <div className="text-right text-sm font-semibold tnum">{b.pct}%</div>
            </div>
          ))}
        </div>
      </Card>

      <div className="mb-3 mt-7"><h2 className="text-body font-semibold">Needs attention</h2></div>
      <div className="grid gap-4 md:grid-cols-2">
        <Queue title="Overdue recurring tasks" count={q.overdue_tasks.length} tone="bad"
          items={q.overdue_tasks.map((t) => ({ key: t.run_id, main: t.title, meta: `due ${t.due_at}`, right: <Pill tone="overdue">overdue</Pill> }))} />
        <Queue title="Evidence expiring" count={q.expiring_evidence.length} tone="warn"
          items={q.expiring_evidence.map((e) => ({ key: e.id, main: e.title, meta: `valid until ${e.valid_until}`, right: <Pill tone={e.status}>{e.status}</Pill> }))} />
        <Queue title="Documents due for review" count={q.documents_due.length} tone="warn"
          items={q.documents_due.map((p) => ({ key: p.id, main: p.title, meta: `review ${p.next_review_at}`, right: <Pill tone={p.review_status}>{p.review_status.replace("_", " ")}</Pill> }))} />
        <Queue title="Vendor reviews expiring" count={q.expiring_assessments.length} tone="warn"
          items={q.expiring_assessments.map((v) => ({ key: v.id, main: v.third_party_name, meta: `expires ${v.expires_at}`, right: <Pill tone={v.status}>{v.status}</Pill> }))} />
        <Queue title="Open auditor asks" count={q.open_auditor_asks.length} tone="info"
          items={q.open_auditor_asks.map((a) => ({ key: a.id, main: a.text.slice(0, 60), meta: `${a.bank_name} · #${a.number}`, right: <Pill tone="ask_pending">ask</Pill> }))} />
        {can("training", "view") && q.training_due && (
          <Queue title="Training due" count={q.training_due.length} tone={q.training_due.some((t) => t.status === "OVERDUE") ? "bad" : "warn"}
            items={q.training_due.map((t) => ({ key: t.id, main: `${t.full_name} · ${t.title}`, meta: t.due_on ? `due ${t.due_on.slice(0, 10)}` : "no due date",
              right: <Pill tone={t.status === "OVERDUE" ? "overdue" : "due_soon"}>{t.status === "OVERDUE" ? "overdue" : "due soon"}</Pill> }))} />
        )}
      </div>
    </>
  );
}
