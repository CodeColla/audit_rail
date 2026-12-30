import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download } from "lucide-react";
import { api, blobErrText, downloadFile, downloadPost, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, cn, inputCls, Loading, PageHead, Pill, TH } from "../../lib/ui";
import type { SoaScope } from "../../lib/scope";
import { SoaSupportingDocs, SupportingDoc } from "../../components/SoaSupportingDocs";

/**
 * Statement of Applicability for one framework (#29, mockup 04). Every framework has its own —
 * ISO 27001, SOC 2, RBI-IT or one the organisation defined (issue #29, decision 3).
 *
 * Per clause: applicable or not, a justification (required when not applicable — the API and
 * the database both refuse an exclusion without one), the implementation status (until someone
 * sets it, the API suggests one from readiness, shown as "suggested"), and the reasons for
 * inclusion, which are derived from risks, obligations and mapped controls and never typed in.
 */

type Impl = "NOT_STARTED" | "PLANNED" | "PARTIAL" | "IMPLEMENTED";
type Reasons = { by_risk_assessment: boolean; by_legal_requirement: boolean;
  by_contractual_obligation: boolean; by_business_requirement: boolean };
type Row = {
  clause_id: string; ref: string; title: string; applicable: boolean;
  justification: string | null; implementation_status: Impl; implementation_derived: boolean;
  readiness: string; controls: string[]; reasons: Reasons;
  documents?: SupportingDoc[];   // [1.6.0 #87]
};
type SoaData = {
  framework: { id: string; code: string; name: string; version: string | null };
  soa: {
    id: string; name: string; last_exported_at: string | null; last_exported_by: string | null;
    status: "NOT_EXPORTED" | "DRAFT" | "IN_APPROVAL" | "PUBLISHED";
    document: { id: string; title: string; latest_version: string | null; published_version: string | null } | null;
  };
  summary: { total: number; applicable: number; not_applicable: number; implementation: Record<Impl, number> };
  clauses: Row[];
  scope_profile: SoaScope | null;   // #86
};

const IMPL: { v: Impl; label: string }[] = [
  { v: "NOT_STARTED", label: "Not started" }, { v: "PLANNED", label: "Planned" },
  { v: "PARTIAL", label: "Partial" }, { v: "IMPLEMENTED", label: "Implemented" },
];
const REASONS: { k: keyof Reasons; label: string }[] = [
  { k: "by_risk_assessment", label: "Risk" }, { k: "by_legal_requirement", label: "Legal" },
  { k: "by_contractual_obligation", label: "Contract" }, { k: "by_business_requirement", label: "Business" },
];
const STATUS: Record<SoaData["soa"]["status"], { tone: string; label: string }> = {
  NOT_EXPORTED: { tone: "na", label: "Not exported" }, DRAFT: { tone: "warn", label: "Draft" },
  IN_APPROVAL: { tone: "info", label: "In approval" }, PUBLISHED: { tone: "ok", label: "Published" },
};

function Toggle({ on, disabled, onChange, label }:
  { on: boolean; disabled?: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled}
      onClick={() => onChange(!on)}
      className={cn("relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-60",
        on ? "bg-accent" : "bg-bd")}>
      <span className={cn("absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-all", on ? "left-[18px]" : "left-0.5")} />
    </button>
  );
}

/** One clause. "No" without a justification stays a local, unsaved state until one is typed:
 *  an exclusion is only real once it says why. */
function SoaRow({ fid, row, editable, onPending }:
  { fid: string; row: Row; editable: boolean; onPending: (id: string, pending: boolean) => void }) {
  const qc = useQueryClient();
  const [applicable, setApplicable] = useState(row.applicable);
  const [just, setJust] = useState(row.justification ?? "");
  const [err, setErr] = useState("");
  const justRef = useRef<HTMLInputElement>(null);
  useEffect(() => { setApplicable(row.applicable); setJust(row.justification ?? ""); },
    [row.applicable, row.justification]);
  const pending = !applicable && !just.trim();
  useEffect(() => { onPending(row.clause_id, pending && row.applicable); }, [pending, row.applicable, row.clause_id, onPending]);

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/frameworks/${fid}/soa/clauses/${row.clause_id}`, body),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["soa", fid] }); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });

  const onToggle = (v: boolean) => {
    setApplicable(v);
    if (v) save.mutate({ applicable: true });
    else if (just.trim()) save.mutate({ applicable: false, justification: just.trim() });
    else setTimeout(() => justRef.current?.focus(), 0);
  };
  const onJustBlur = () => {
    const val = just.trim();
    if (val === (row.justification ?? "")) return;
    if (!applicable && !val) return;          // still pending; nothing valid to save
    save.mutate(applicable ? { justification: val } : { applicable: false, justification: val });
  };

  return (
    <tr data-testid="soa-row" data-ref={row.ref} className="border-b border-bd last:border-b-0">
      <td className="w-20 px-3.5 py-2.5 align-top font-mono text-label font-medium">{row.ref}</td>
      <td className="px-3.5 py-2.5 align-top">{row.title}
        <SoaSupportingDocs fid={fid} clauseId={row.clause_id} docs={row.documents ?? []} editable={editable} /></td>
      <td className="px-3.5 py-2.5 align-top">
        <div className="flex items-center gap-2">
          <Toggle on={applicable} disabled={!editable || save.isPending} onChange={onToggle}
            label={`${row.ref} applicable`} />
          <span className={cn("text-caption", applicable ? "text-ok" : "text-txt3")}>{applicable ? "Yes" : "No"}</span>
        </div>
      </td>
      <td className="min-w-[16rem] px-3.5 py-2.5 align-top">
        {editable ? (
          <input ref={justRef} value={just} onChange={(e) => setJust(e.target.value)} onBlur={onJustBlur}
            onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
            aria-label={`${row.ref} justification`}
            placeholder={applicable ? "Optional" : "Why does this not apply?"}
            className={cn(inputCls, "py-1.5 text-label", pending && "border-bad")} />
        ) : (
          <span className="text-label text-txt2">{row.justification || <span className="text-txt3">—</span>}</span>
        )}
        {pending && <div className="mt-1 text-caption font-medium text-bad">Justification required when not applicable</div>}
        {err && <div role="alert" className="mt-1 text-caption text-bad">{err}</div>}
      </td>
      <td className="px-3.5 py-2.5 align-top">
        {!row.applicable ? <span className="text-txt3">—</span> : editable ? (
          <div>
            <select value={row.implementation_status} aria-label={`${row.ref} implementation`}
              onChange={(e) => save.mutate({ implementation_status: e.target.value })}
              className={cn(inputCls, "w-auto py-1.5 text-label")}>
              {IMPL.map((o) => <option key={o.v} value={o.v}>{o.label}</option>)}
            </select>
            {row.implementation_derived && <div className="mt-0.5 text-caption text-txt3" title="From the readiness view. Pick a value to set it.">suggested</div>}
          </div>
        ) : (
          <span className="text-label">{IMPL.find((o) => o.v === row.implementation_status)?.label}
            {row.implementation_derived && <span className="ml-1 text-caption text-txt3">(suggested)</span>}</span>
        )}
      </td>
      <td className="px-3.5 py-2.5 align-top">
        {!row.applicable ? <span className="text-txt3">—</span> : (
          <div className="flex flex-wrap gap-1">
            {REASONS.filter((r) => row.reasons[r.k]).map((r) => (
              <span key={r.k} className="rounded border border-bd bg-canvas px-1.5 py-0.5 text-caption text-txt2">{r.label}</span>
            ))}
            {!REASONS.some((r) => row.reasons[r.k]) && <span className="text-txt3">—</span>}
          </div>
        )}
      </td>
    </tr>
  );
}

function ExportButton({ fid, store }: { fid: string; store: boolean }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const go = async (fmt: "pdf" | "docx") => {
    setOpen(false); setBusy(true); setMsg(null);
    try {
      if (store) {
        const h = await downloadPost(`/frameworks/${fid}/soa/snapshot?format=${fmt}`);
        qc.invalidateQueries({ queryKey: ["soa", fid] });
        qc.invalidateQueries({ queryKey: ["documents"] });
        setMsg({ ok: true, text: `Exported and stored as SoA document v${h["x-document-version"] ?? ""}.` });
      } else {
        await downloadFile(`/frameworks/${fid}/soa/export.${fmt}`);
      }
    } catch (e: any) {
      setMsg({ ok: false, text: await blobErrText(e, "Could not export the SoA.") });
    } finally { setBusy(false); }
  };
  const label = store ? "Export SoA" : "Download SoA";
  return (
    <div className="relative flex flex-col items-end">
      <div className="flex">
        <button onClick={() => go("pdf")} disabled={busy} className="btn btn-primary rounded-r-none disabled:opacity-50">
          <Download size={15} strokeWidth={2.2} /> {busy ? "Preparing…" : label}
        </button>
        <button onClick={() => setOpen((o) => !o)} aria-label="SoA format" aria-expanded={open}
          className="btn btn-primary rounded-l-none border-l border-white/30 px-2"><ChevronDown size={15} /></button>
      </div>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-20 mt-1 w-44 rounded-md border border-bd bg-paper py-1 shadow-drawer">
          <button role="menuitem" onClick={() => go("pdf")} className="block w-full px-3 py-1.5 text-left text-sm hover:bg-canvas">PDF (.pdf)</button>
          <button role="menuitem" onClick={() => go("docx")} className="block w-full px-3 py-1.5 text-left text-sm hover:bg-canvas">Word (.docx)</button>
        </div>
      )}
      {msg && <div role={msg.ok ? "status" : "alert"}
        className={cn("mt-2 max-w-xs rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}
    </div>
  );
}

/** #86: what the scope profile says, and the way to turn it into a proposal for this SoA. */
function ScopeBanner({ fid, scope, editable }: { fid: string; scope: SoaScope | null; editable: boolean }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const propose = useMutation({
    mutationFn: () => api.post(`/scope/proposals?framework_id=${fid}`).then((r) => r.data as { id: string }),
    onSuccess: (p) => { qc.invalidateQueries({ queryKey: ["scope"] }); nav(`/scope/proposals/${p.id}`); },
    onError: (e: any) => setErr(errText(e, "Could not create the proposal.")),
  });
  const when = scope?.status === "CONFIRMED" && scope.confirmed_at
    ? `confirmed on ${scope.confirmed_at.slice(0, 10)}` : "draft, not yet confirmed";
  return (
    <div data-testid="soa-scope-banner" className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-md border border-bd bg-paper px-3 py-2 text-label">
      {scope ? (
        <span className="text-txt2">
          <span className="font-medium text-ink">Scope profile</span> (revision {scope.revision_no}): {when} ·{" "}
          {scope.premises_in_scope.length} premise{scope.premises_in_scope.length === 1 ? "" : "s"} in scope
          {scope.premises_excluded.length > 0 && `, ${scope.premises_excluded.length} excluded`}
        </span>
      ) : (
        <span className="text-txt2">No ISMS scope profile yet: answer a few questions and AuditRail proposes applicability for every clause.</span>
      )}
      <span className="ml-auto flex items-center gap-2">
        {scope?.open_proposal_id ? (
          <Link to={`/scope/proposals/${scope.open_proposal_id}`} className="btn">Review open proposal</Link>
        ) : scope && editable ? (
          <button className="btn" disabled={propose.isPending} onClick={() => propose.mutate()}>
            {propose.isPending ? "Proposing…" : "Propose from scope"}</button>
        ) : null}
        <Link to="/scope" className="text-accent hover:underline">{scope ? "Open scope profile" : "Set up scope"}</Link>
      </span>
      {err && <div role="alert" className="w-full text-caption text-bad">{err}</div>}
    </div>
  );
}

export default function Soa() {
  const { id = "" } = useParams();
  const can = useCan();
  const editable = can("soa", "edit");
  const [pending, setPending] = useState<Record<string, boolean>>({});
  const onPending = useState(() => (cid: string, p: boolean) =>
    setPending((cur) => (cur[cid] === p ? cur : { ...cur, [cid]: p })))[0];
  const { data, isLoading, error } = useQuery({
    queryKey: ["soa", id], queryFn: () => get<SoaData>(`/frameworks/${id}/soa`), retry: false });

  if (error) return <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-sm text-bad">{errText(error, "Could not load the SoA.")}</div>;
  if (isLoading || !data) return <Loading />;
  const s = data.summary;
  const waiting = Object.values(pending).filter(Boolean).length;
  const pct = s.total ? Math.round((100 * s.applicable) / s.total) : 0;
  const st = STATUS[data.soa.status];
  const doc = data.soa.document;

  return (
    <>
      <PageHead eyebrow={`Controls · Certification · ${data.framework.name}`} title="Statement of Applicability"
        lead="For each clause: is it applicable, and why. Reason for inclusion is worked out from your risks, legal duties, contracts and mapped controls."
        action={
          <div className="flex items-start gap-2">
            <Link to={`/frameworks/${id}`} className="btn">← Readiness</Link>
            <ExportButton fid={id} store={editable} />
          </div>} />

      {!editable && (
        <p role="note" className="mb-4 rounded-md border border-bd bg-canvas px-3 py-2 text-label text-txt2">
          View only. Changing the SoA needs the Statement of Applicability edit permission.
        </p>
      )}

      <ScopeBanner fid={id} scope={data.scope_profile ?? null} editable={editable} />

      <div className="mb-4 grid grid-cols-1 gap-3 lg:grid-cols-[1fr_20rem]">
        <Card className="flex flex-wrap items-center gap-6">
          <div><div className="eyebrow">Applicable</div><div data-testid="soa-applicable" className="text-title font-semibold tnum text-ok">{s.applicable}</div></div>
          <div><div className="eyebrow">Not applicable</div><div data-testid="soa-not-applicable" className="text-title font-semibold tnum">{s.not_applicable}</div></div>
          <div className="min-w-[12rem] flex-1">
            <div className="h-1.5 overflow-hidden rounded-full bg-canvas"><div className="h-full rounded-full bg-ok" style={{ width: `${pct}%` }} /></div>
            <div className="mt-1 text-caption text-txt3">
              {s.applicable} of {s.total} clauses applicable · {s.implementation.IMPLEMENTED} implemented
              {waiting > 0 && <span className="text-bad"> · {waiting} exclusion{waiting === 1 ? "" : "s"} still need{waiting === 1 ? "s" : ""} a justification</span>}
            </div>
          </div>
          <Pill tone={st.tone}>{st.label}</Pill>
        </Card>
        <Card>
          <div className="eyebrow">Last export</div>
          {data.soa.last_exported_at ? (
            <>
              <div className="mt-1 text-sm font-medium">SoA · {data.framework.code} · {data.soa.last_exported_at.slice(0, 10)}</div>
              <div className="text-caption text-txt3">
                Stored as a document{doc && <> (<Link to={`/documents/${doc.id}`} className="text-accent hover:underline">v{doc.latest_version}</Link>)</>}, generator "soa"
                {data.soa.last_exported_by && ` · by ${data.soa.last_exported_by}`}
              </div>
            </>
          ) : <div className="mt-1 text-sm text-txt3">Not exported yet.</div>}
        </Card>
      </div>

      <div className="overflow-x-auto rounded-xl border border-bd bg-paper">
        <table className="w-full text-sm">
          <thead><tr>{["Ref", "Clause", "Applicable", "Justification", "Implementation", "Reason for inclusion"].map((h) => (
            <th key={h} className={TH}>{h}</th>))}</tr></thead>
          <tbody>
            {data.clauses.map((r) => <SoaRow key={r.clause_id} fid={id} row={r} editable={editable} onPending={onPending} />)}
          </tbody>
        </table>
        {data.clauses.length === 0 && <div className="p-8 text-center text-sm text-txt3">This framework has no clauses yet.</div>}
      </div>
    </>
  );
}
