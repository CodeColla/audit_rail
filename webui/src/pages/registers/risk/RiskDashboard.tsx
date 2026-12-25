import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get } from "../../../lib/api";
import { Card, cn, Empty, Loading, Pill, Table, Td } from "../../../lib/ui";
import { APPROVAL_STATUSES, APPROVAL_TONE, Band, BAND_ORDER, BandChip, day, RiskSummary, titleCase } from "./shared";

type Counts = Record<string, number>;
type OverdueAction = {
  id: string; risk_id: string; risk_reference: string | null; risk_title: string; title: string;
  owner_name: string | null; due_at: string | null; status: string;
};
type Analytics = {
  appetite_max_score: number; bands: Band[];
  totals: { risks: number; open: number; critical_high_residual: number;
    above_appetite_not_accepted: number; overdue_treatments: number; reviews_overdue: number;
    reviews_due_30_days: number };
  by_band: { inherent: Counts; residual: Counts };
  by_status: Counts; by_approval_status: Counts;
  by_owner: { owner_person_id: string | null; owner_name: string | null; count: number; high_or_critical: number }[];
  by_category: { category: string | null; count: number }[];
  movement: Record<string, Counts>;
  overdue_treatments: OverdueAction[];
  reviews_overdue: RiskSummary[]; reviews_due_soon: RiskSummary[];
  above_appetite: (RiskSummary & { current_score: number | null })[];
};

// Two series (inherent, residual): fixed hues, validated for colour-vision separation; each bar
// also carries its count as a direct label and the legend names both.
const INHERENT = "#2563eb";
const RESIDUAL = "#F97316";

function Stat({ label, value, tone, hint }: { label: string; value: number; tone?: "bad" | "warn"; hint?: string }) {
  return (
    <Card className="flex flex-col gap-1">
      <div className="eyebrow">{label}</div>
      <div className={cn("text-[28px] font-semibold leading-none tnum",
        value > 0 && tone === "bad" ? "text-bad" : value > 0 && tone === "warn" ? "text-warn" : "text-ink")}>{value}</div>
      {hint && <div className="text-caption text-txt3">{hint}</div>}
    </Card>
  );
}

function HBar({ value, max, colour, label }: { value: number; max: number; colour: string; label: string }) {
  const pct = max ? (value / max) * 100 : 0;
  return (
    <div className="flex items-center gap-2" title={`${label}: ${value}`}>
      <div className="h-2.5 flex-1">
        <div className="h-full rounded-r-[4px]" style={{ width: `${pct}%`, minWidth: value ? 4 : 0, background: colour }} />
      </div>
      <span className="w-6 text-right text-caption text-txt2 tnum">{value}</span>
    </div>
  );
}

function Section({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return <Card className={className}><div className="eyebrow mb-3">{title}</div>{children}</Card>;
}

const riskLink = (r: { id: string; reference: string | null; title: string }) => (
  <Link to={`/risks/view/${r.id}`} className="font-medium text-ink hover:text-accent">
    {r.reference && <span className="mr-1.5 font-mono text-txt3">{r.reference}</span>}{r.title}</Link>
);

/** #66 — risk analytics: headline counts, band mix, inherent→residual movement, owners,
 *  categories and the work queues (overdue treatments and reviews, above-appetite risks). */
export function RiskDashboard() {
  const q = useQuery({ queryKey: ["risk-analytics"], queryFn: () => get<Analytics>("/risk-assessment/analytics") });
  const a = q.data;
  if (!a) return <Loading />;
  const bandRows = [...BAND_ORDER, "UNSCORED"];
  const bandMax = Math.max(1, ...bandRows.flatMap((b) => [a.by_band.inherent[b] ?? 0, a.by_band.residual[b] ?? 0]));
  const colourOf = (b: string) => a.bands.find((x) => x.band === b)?.colour ?? null;
  const catMax = Math.max(1, ...a.by_category.map((c) => c.count));
  const moveMax = Math.max(1, ...BAND_ORDER.flatMap((i) => BAND_ORDER.map((r) => a.movement[i]?.[r] ?? 0)));
  const rank = (b: string) => BAND_ORDER.indexOf(b);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Open risks" value={a.totals.open} hint={`${a.totals.risks} in the register`} />
        <Stat label="Critical / High" value={a.totals.critical_high_residual} tone="bad" hint="residual, open" />
        <Stat label="Above appetite" value={a.totals.above_appetite_not_accepted} tone="bad"
          hint={`score > ${a.appetite_max_score}, not accepted`} />
        <Stat label="Overdue treatments" value={a.totals.overdue_treatments} tone="bad" />
        <Stat label="Reviews overdue" value={a.totals.reviews_overdue} tone="warn"
          hint={`${a.totals.reviews_due_30_days} due in 30 days`} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Open risks by band">
          <div className="mb-3 flex gap-4 text-caption text-txt2">
            <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: INHERENT }} />Inherent</span>
            <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: RESIDUAL }} />Residual</span>
          </div>
          <div className="flex flex-col gap-3">
            {bandRows.map((b) => (
              <div key={b} className="grid grid-cols-[100px_minmax(0,1fr)] items-center gap-3">
                {b === "UNSCORED" ? <span className="text-caption text-txt3">Not scored</span>
                  : <BandChip band={b} colour={colourOf(b)} />}
                <div className="flex flex-col gap-[2px]">
                  <HBar value={a.by_band.inherent[b] ?? 0} max={bandMax} colour={INHERENT} label={`Inherent ${titleCase(b)}`} />
                  <HBar value={a.by_band.residual[b] ?? 0} max={bandMax} colour={RESIDUAL} label={`Residual ${titleCase(b)}`} />
                </div>
              </div>))}
          </div>
        </Section>

        <Section title="Inherent → residual movement">
          <p className="mb-2 text-caption text-txt3">Rows: inherent band. Columns: residual band. Below the diagonal, treatment lowered the risk.</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th className="p-1.5 text-left text-caption font-semibold text-txt2">Inherent ↓ / Residual →</th>
                  {BAND_ORDER.map((r) => <th key={r} className="p-1.5 text-center text-caption font-semibold text-txt2">{titleCase(r)}</th>)}
                </tr>
              </thead>
              <tbody>
                {BAND_ORDER.map((i) => (
                  <tr key={i}>
                    <td className="p-1.5"><BandChip band={i} colour={colourOf(i)} /></td>
                    {BAND_ORDER.map((r) => {
                      const v = a.movement[i]?.[r] ?? 0;
                      const better = rank(r) < rank(i), same = r === i;
                      return (
                        <td key={r} className="p-[1px]">
                          <div title={`${v} risk${v === 1 ? "" : "s"}: inherent ${titleCase(i)} → residual ${titleCase(r)}`}
                            className={cn("rounded-[4px] py-2 text-center tnum", v ? "font-semibold text-ink" : "text-txt3",
                              same && "ring-1 ring-inset ring-bd")}
                            style={{ background: v ? `rgba(${better ? "22,163,74" : same ? "154,161,171" : "220,38,38"},${0.1 + 0.35 * (v / moveMax)})` : undefined }}>
                            {v}</div>
                        </td>);
                    })}
                  </tr>))}
              </tbody>
            </table>
          </div>
        </Section>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="By owner (open)" className="lg:col-span-2">
          {a.by_owner.length === 0 ? <Empty>No open risks.</Empty> : (
            <Table head={["Owner", "Open risks", "High / Critical"]}>
              {a.by_owner.map((o) => (
                <tr key={o.owner_person_id ?? "none"}>
                  <Td>{o.owner_name ?? <span className="text-txt3">Unassigned</span>}</Td>
                  <Td className="tnum">{o.count}</Td>
                  <Td className={cn("tnum", o.high_or_critical > 0 && "font-semibold text-bad")}>{o.high_or_critical}</Td>
                </tr>))}
            </Table>)}
        </Section>
        <div className="flex flex-col gap-4">
          <Section title="By category (open)">
            {a.by_category.length === 0 ? <p className="text-label text-txt3">No open risks.</p> : (
              <div className="flex flex-col gap-2">
                {a.by_category.map((c) => (
                  <div key={c.category ?? "none"} className="grid grid-cols-[110px_minmax(0,1fr)] items-center gap-2">
                    <span className="truncate text-caption text-txt2" title={c.category ?? "Uncategorised"}>{c.category ?? "Uncategorised"}</span>
                    <HBar value={c.count} max={catMax} colour={INHERENT} label={c.category ?? "Uncategorised"} />
                  </div>))}
              </div>)}
          </Section>
          <Section title="By status">
            <div className="flex flex-wrap gap-2 text-label">
              {Object.entries(a.by_status).map(([s, n]) => <span key={s}><Pill tone={s === "OPEN" ? "warn" : "ok"}>{titleCase(s)}</Pill> <b className="tnum">{n}</b></span>)}
            </div>
            <div className="eyebrow mb-2 mt-3">Approval</div>
            <div className="flex flex-wrap gap-2 text-label">
              {APPROVAL_STATUSES.map((s) => <span key={s}><Pill tone={APPROVAL_TONE[s]}>{titleCase(s)}</Pill> <b className="tnum">{a.by_approval_status[s] ?? 0}</b></span>)}
            </div>
          </Section>
        </div>
      </div>

      <Section title={`Overdue treatments · ${a.overdue_treatments.length}`}>
        {a.overdue_treatments.length === 0 ? <p className="text-label text-txt3">Nothing overdue.</p> : (
          <Table head={["Risk", "Action", "Owner", "Due", "Status"]}>
            {a.overdue_treatments.map((x) => (
              <tr key={x.id}>
                <Td>{riskLink({ id: x.risk_id, reference: x.risk_reference, title: x.risk_title })}</Td>
                <Td>{x.title}</Td>
                <Td>{x.owner_name ?? <span className="text-txt3">—</span>}</Td>
                <Td className="font-semibold text-bad tnum">{day(x.due_at)}</Td>
                <Td><Pill tone="overdue">{titleCase(x.status)}</Pill></Td>
              </tr>))}
          </Table>)}
      </Section>

      <div className="grid gap-4 lg:grid-cols-2">
        <Section title={`Reviews · ${a.reviews_overdue.length} overdue, ${a.reviews_due_soon.length} due in 30 days`}>
          {a.reviews_overdue.length + a.reviews_due_soon.length === 0 ? <p className="text-label text-txt3">No reviews due.</p> : (
            <Table head={["Risk", "Owner", "Review due"]}>
              {[...a.reviews_overdue.map((r) => ({ r, late: true })), ...a.reviews_due_soon.map((r) => ({ r, late: false }))].map(({ r, late }) => (
                <tr key={r.id}>
                  <Td>{riskLink(r)}</Td>
                  <Td>{r.owner_name ?? <span className="text-txt3">—</span>}</Td>
                  <Td className={cn("tnum", late && "font-semibold text-bad")}>{day(r.next_review_at)}{late && " · overdue"}</Td>
                </tr>))}
            </Table>)}
        </Section>
        <Section title={`Above appetite, not accepted · ${a.above_appetite.length}`}>
          {a.above_appetite.length === 0 ? <p className="text-label text-txt3">Every open risk is within appetite or formally accepted.</p> : (
            <Table head={["Risk", "Current", "Approval"]}>
              {a.above_appetite.map((r) => (
                <tr key={r.id}>
                  <Td>{riskLink(r)}</Td>
                  <Td>{r.residual_score != null
                    ? <BandChip band={r.residual_band} colour={r.residual_band_colour} score={r.residual_score} />
                    : <BandChip band={r.inherent_band} colour={r.inherent_band_colour} score={r.inherent_score} />}</Td>
                  <Td><Pill tone={APPROVAL_TONE[r.approval_status]}>{titleCase(r.approval_status)}</Pill></Td>
                </tr>))}
            </Table>)}
        </Section>
      </div>
    </div>
  );
}
