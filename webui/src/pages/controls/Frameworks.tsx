import { useState } from "react";
import { Plus } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download, FlaskConical } from "lucide-react";
import { api, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { BulkImportModal } from "../../components/BulkImportModal";
import { Card, cn, inputCls, Loading, PageHead, Pill, TH } from "../../lib/ui";

/**
 * Certification readiness (P5-S9).
 *
 * Sumit asked whether master controls should be organised by certification type — a SOC 2
 * set, a HIPAA set, an ISO set. This screen is the answer to why not: there is **one** control
 * library, and each certification is a *lens* over it. The same control answers ISO A.8.5 and
 * SOC 2 CC6.1 at once, so evidence gathered once moves both bars here. Per-certification
 * control sets would duplicate that control, its owner and its evidence three times.
 *
 * The three states are deliberately distinct and must never be collapsed:
 *   uncovered — nothing applicable is mapped. A real gap.
 *   stale     — mapped, but nothing proves it. Answered on paper, unprovable in an audit.
 *   covered   — mapped, applicable, and the evidence has not expired.
 * A dashboard that folds "stale" into "covered" reports comfort it has not earned.
 */

type Framework = {
  id: string; code: string; name: string; version: string | null; source: string;
  clause_count: number; covered_count: number; coverage_pct: number;
};
type SuggestedTemplate = {
  id: string; title: string; status: "in_use" | "draft" | "missing";
  document_id: string | null; document_title: string | null;
};
type ReadinessClause = {
  id: string; ref: string; title: string; state: "covered" | "stale" | "uncovered";
  /** #37: why a clause is stale — its evidence, or every mapped control failing its tests. */
  stale_reason?: "evidence" | "failing_test" | null;
  failing_tests?: string[];
  controls: { id: string; code: string; statement: string }[];
  suggested_templates?: SuggestedTemplate[];
};
type Readiness = {
  clauses: ReadinessClause[];
  summary: { covered: number; stale: number; uncovered: number };
  total: number;
};

const STATE: Record<ReadinessClause["state"], { tone: "ok" | "warn" | "na"; label: string }> = {
  covered: { tone: "ok", label: "Covered" },
  stale: { tone: "warn", label: "No current proof" },
  uncovered: { tone: "na", label: "Not mapped" },
};

function CoverageBar({ f }: { f: Framework }) {
  return (
    <div className="mt-2">
      <div className="h-1.5 overflow-hidden rounded-full bg-canvas">
        <div className="h-full rounded-full bg-accent" style={{ width: `${f.coverage_pct}%` }} />
      </div>
      <div className="mt-1 text-caption text-txt3 tnum">
        {f.covered_count} of {f.clause_count} clauses mapped to an applicable control
      </div>
    </div>
  );
}

function NewFrameworkForm({ onDone }: { onDone: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ code: "", name: "", version: "" });
  const [err, setErr] = useState("");
  const create = useMutation({
    mutationFn: () => api.post("/frameworks", {
      code: f.code.trim(), name: f.name.trim(), version: f.version.trim() || null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["frameworks"] }); onDone(); },
    onError: (e: any) => setErr(errText(e, "Could not add that framework.")),
  });
  return (
    <Card className="mb-4">
      <div className="eyebrow mb-2">Add a framework</div>
      <div className="grid grid-cols-3 gap-3">
        <label className="text-sm font-medium">Code *
          <input value={f.code} onChange={(e) => setF({ ...f, code: e.target.value })}
            placeholder="HIPAA" className={inputCls + " mt-1"} />
        </label>
        <label className="text-sm font-medium">Name *
          <input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })}
            placeholder="HIPAA Security Rule" className={inputCls + " mt-1"} />
        </label>
        <label className="text-sm font-medium">Version
          <input value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })}
            className={inputCls + " mt-1"} />
        </label>
      </div>
      <p className="mt-2 text-caption text-txt3">
        Add its clauses afterwards, then map them to the controls you already have — you do not
        rebuild the library for a new certification.
      </p>
      {err && <div role="alert" className="mt-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <div className="mt-3 flex gap-2">
        <button disabled={!f.code.trim() || !f.name.trim() || create.isPending}
          onClick={() => { setErr(""); create.mutate(); }}
          className="btn btn-primary disabled:opacity-50">
          {create.isPending ? "Adding…" : "Add framework"}
        </button>
        <button onClick={onDone} className="btn">Cancel</button>
      </div>
    </Card>
  );
}

/** "Download report" with a PDF default and a DOCX choice (#29, decision 2). */
function DownloadReport({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async (fmt: "pdf" | "docx") => {
    setOpen(false); setBusy(true); setErr("");
    try { await downloadFile(`/frameworks/${id}/readiness.${fmt}`); }
    catch (e: any) { setErr(errText(e, "Could not download the report.")); }
    finally { setBusy(false); }
  };
  return (
    <div className="relative flex">
      <button onClick={() => go("pdf")} disabled={busy}
        className="btn btn-primary rounded-r-none disabled:opacity-50">
        <Download size={15} strokeWidth={2.2} /> {busy ? "Preparing…" : "Download report"}
      </button>
      <button onClick={() => setOpen((o) => !o)} aria-label="Report format" aria-expanded={open}
        className="btn btn-primary rounded-l-none border-l border-white/30 px-2">
        <ChevronDown size={15} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-20 mt-1 w-44 rounded-md border border-bd bg-paper py-1 shadow-drawer">
          <button role="menuitem" onClick={() => go("pdf")} className="block w-full px-3 py-1.5 text-left text-sm hover:bg-canvas">PDF (.pdf)</button>
          <button role="menuitem" onClick={() => go("docx")} className="block w-full px-3 py-1.5 text-left text-sm hover:bg-canvas">Word (.docx)</button>
        </div>
      )}
      {err && <div role="alert" className="absolute right-0 top-full mt-1 w-64 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
    </div>
  );
}

function Stat({ label, value, sub, tone }: { label: string; value: number; sub?: string; tone?: string }) {
  return (
    <Card>
      <div className="eyebrow">{label}</div>
      <div className={cn("mt-1 text-title font-semibold tnum", tone)}>{value}</div>
      {sub && <div className="mt-0.5 text-caption text-txt3">{sub}</div>}
    </Card>
  );
}

function SuggestedCell({ c }: { c: ReadinessClause }) {
  const list = c.state === "covered" ? [] : (c.suggested_templates ?? []);
  if (!list.length) return <span className="text-txt3">—</span>;
  return (
    <div className="flex flex-col gap-0.5">
      {list.map((t) => t.status === "missing"
        ? <Link key={t.id} to="/documents?tab=templates" className="text-caption text-warn hover:underline">{t.title} (missing)</Link>
        : <Link key={t.id} to={`/documents/${t.document_id}`} className="text-caption text-txt2 hover:underline">
            {t.title} ({t.status === "in_use" ? "in use" : "draft"})</Link>)}
    </div>
  );
}

/** One framework, drilled into: every clause and what covers it. */
function FrameworkDetail({ id }: { id: string }) {
  const qc = useQueryClient();
  const can = useCan();
  const [filter, setFilter] = useState<"all" | ReadinessClause["state"]>("all");
  const [importing, setImporting] = useState(false);
  const frameworks = useQuery({ queryKey: ["frameworks"], queryFn: () => get<Framework[]>("/frameworks") });
  const { data, isLoading } = useQuery({
    queryKey: ["readiness", id], queryFn: () => get<Readiness>(`/frameworks/${id}/readiness`) });

  if (isLoading || !data) return <Loading />;
  const me = (frameworks.data ?? []).find((f) => f.id === id);
  const rows = data.clauses.filter((c) => filter === "all" || c.state === filter);
  const pct = data.total ? Math.round((100 * data.summary.covered) / data.total) : 0;

  return (
    <>
      <PageHead eyebrow="Controls · Certification" title={me?.name ?? "Framework"}
        lead="Per clause: is an applicable control mapped, and is the evidence behind it still current? One control can answer several frameworks — that is why the evidence behind it only has to be collected once."
        action={
          <div className="flex flex-wrap justify-end gap-2">
            <Link to="/frameworks" className="btn">← All frameworks</Link>
            {can("controls", "edit") && (
              /* Bring your own clause list. This is how any standard we do not ship gets in —
                 and why we never have to bundle licensed text. */
              <button onClick={() => setImporting(true)} className="btn">⬆ Import clauses</button>
            )}
            {can("soa", "view") && <Link to={`/frameworks/${id}/soa`} className="btn">SoA</Link>}
            <DownloadReport id={id} />
          </div>} />

      {importing && (
        <BulkImportModal
          register="clauses"
          basePath={`/frameworks/${id}/import`}
          templateName={`${me?.code ?? "framework"}-clauses-template.xlsx`}
          onClose={() => setImporting(false)}
          onImported={() => {
            qc.invalidateQueries({ queryKey: ["readiness", id] });
            qc.invalidateQueries({ queryKey: ["frameworks"] });
          }} />
      )}

      <div data-testid="readiness-summary" className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Clauses" value={data.total} />
        <Stat label="Covered" value={data.summary.covered} sub={`${pct}%`} tone="text-ok" />
        <Stat label="No proof" value={data.summary.stale} sub="mapped, evidence missing or expired" tone="text-warn" />
        <Stat label="Unmapped" value={data.summary.uncovered} sub="no applicable control" />
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        {([["all", `All ${data.total}`], ["covered", `Covered ${data.summary.covered}`],
           ["stale", `No proof ${data.summary.stale}`],
           ["uncovered", `Not mapped ${data.summary.uncovered}`]] as const).map(([k, label]) => (
          <button key={k} onClick={() => setFilter(k as any)}
            className={cn("rounded-full border px-3 py-1.5 text-label font-medium",
              filter === k ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink"
                           : "border-bd bg-paper text-txt2 hover:bg-canvas")}>
            {label}
          </button>
        ))}
      </div>

      <div className="overflow-x-auto rounded-xl border border-bd bg-paper">
        {rows.length === 0 ? (
          <div className="p-8 text-center text-sm text-txt3">Nothing in this state.</div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr>{["Ref", "Clause", "State", "Mapped controls", "Suggested policy template"].map((h) => (
                <th key={h} className={TH}>{h}</th>))}</tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id} data-testid="readiness-row" className="border-b border-bd last:border-b-0">
                  <td className="w-20 px-3.5 py-3 align-top font-mono text-label font-medium">{c.ref}</td>
                  <td className="px-3.5 py-3 align-top font-medium">{c.title}</td>
                  <td className="px-3.5 py-3 align-top">
                    <div className="flex flex-col items-start gap-1">
                      <Pill tone={STATE[c.state].tone}>{STATE[c.state].label}</Pill>
                      {c.stale_reason === "failing_test" && (
                        <span data-testid="failing-test-badge"
                          title={`Every mapped control's automated tests are failing: ${(c.failing_tests ?? []).join(", ")}`}
                          className="inline-flex cursor-help items-center gap-1 rounded-full border border-bad/40 px-1.5 py-px text-micro font-semibold text-bad">
                          <FlaskConical size={11} strokeWidth={2.4} /> failing test</span>)}
                    </div>
                  </td>
                  <td className="px-3.5 py-3 align-top">
                    {c.controls.length ? (
                      <div className="flex flex-wrap gap-1.5">
                        {c.controls.map((ctl) => (
                          <Link key={ctl.id} to={`/controls/view/${ctl.id}`} title={ctl.statement}
                            className="rounded border border-bd px-1.5 py-0.5 font-mono text-caption text-txt2 hover:border-accent hover:text-accent">
                            {ctl.code}
                          </Link>
                        ))}
                      </div>
                    ) : <span className="text-caption text-txt3">none</span>}
                  </td>
                  <td className="px-3.5 py-3 align-top"><SuggestedCell c={c} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

export default function Frameworks() {
  const { id } = useParams();
  const can = useCan();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const { data, isLoading } = useQuery({
    queryKey: ["frameworks"], queryFn: () => get<Framework[]>("/frameworks") });

  if (id) return <FrameworkDetail id={id} />;
  if (isLoading) return <Loading />;
  const rows = data ?? [];

  return (
    <>
      <PageHead eyebrow="Controls · Certification" title="Frameworks"
        lead="ISO 27001, SOC 2, RBI and anything else you are audited against — measured against the one control library you already maintain."
        action={
          <div className="flex gap-2">
            <Link to="/controls" className="btn">Controls</Link>
            {can("controls", "add") && (
              <button onClick={() => setAdding(true)} className="btn btn-primary"><Plus size={15} strokeWidth={2.4} /> Add framework</button>
            )}
          </div>} />

      {adding && <NewFrameworkForm onDone={() => setAdding(false)} />}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {rows.map((f) => (
          <Card key={f.id}>
            <div className="flex items-baseline justify-between gap-2">
              <Link to={`/frameworks/${f.id}`} className="text-body font-semibold hover:underline">
                {f.name}
              </Link>
              <span className="shrink-0 text-subtitle font-semibold tnum">{f.coverage_pct}%</span>
            </div>
            <div className="text-caption text-txt3">
              <span className="font-mono">{f.code}</span>{f.version && ` · ${f.version}`}
            </div>
            <CoverageBar f={f} />
            {can("controls", "delete") && (
              <button
                onClick={() => { if (confirm(
                    `Remove ${f.name}?\n\nIts clauses and their mappings go with it. Your ` +
                    `controls, their evidence and their documents are untouched — a framework ` +
                    `is only a lens over them.`)) {
                  api.delete(`/frameworks/${f.id}`)
                    .then(() => qc.invalidateQueries({ queryKey: ["frameworks"] })); } }}
                className="mt-3 text-caption text-txt3 hover:text-bad">Remove</button>
            )}
          </Card>
        ))}
      </div>

      {rows.length === 0 && (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center">
          <h3 className="text-body font-semibold">No frameworks yet</h3>
          <p className="mx-auto mt-2 max-w-[52ch] text-sm text-txt2">
            Add the standards you are audited against, then map their clauses to the controls
            you already have.
          </p>
        </div>
      )}
    </>
  );
}
