import { FormEvent, ReactNode, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  CheckCircle2, Download, FileUp, Link2, Play, Plus, ShieldAlert, Trash2, Unlink, Upload,
} from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { AttachmentLink } from "../../components/AttachmentLink";
import { ControlPicker } from "../../components/ControlPicker";
import { DataTable, Column } from "../../components/DataTable";
import { Card, cn, Drawer, Empty, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { OwnerSelect } from "../registers/Registers";
import {
  CLOSED_REASON_LABEL, EMPTY_SCOPE, EXPOSURE_LABEL, EXPOSURES, Exposure, PROFILE_LABEL, SCAN_TONE, SEV_LABEL,
  SEV_TEXT, SEV_TONE, SEVERITIES,
  SLA_LABEL, SLA_TONE, SOURCE_LABEL, STATUS_LABEL, STATUS_TONE, STATUSES, Scan, Schedule, Severity,
  SlaPolicy, Target, VaptScope, VaptStatus, VulnDetail, VulnSummary, VulnStatus, Vulnerability, fmtDate,
  scopeEmpty, scopeSummary, sevWhy, slaText, where,
} from "../../lib/vulnerabilities";
import TemplatePicker, { useScopeResolution } from "./TemplatePicker";
import SeverityRulesTab from "./SeverityRules";

type Tab = "register" | "scans" | "targets" | "imports" | "sla" | "rules";
const TABS: { key: Tab; label: string }[] = [
  { key: "register", label: "Register" }, { key: "scans", label: "Scans" },
  { key: "targets", label: "Targets" }, { key: "imports", label: "Imports" }, { key: "sla", label: "SLA" },
  // [1.6.0 #95 tab]
  { key: "rules", label: "Severity rules" },
];
const MANUAL: VulnStatus[] = ["OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST", "CLOSED"];

const Err = ({ msg }: { msg: string }) =>
  msg ? <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{msg}</div> : null;

/** The effective severity. #95: when it is not the scanner's grade (`from`), a small "↑ from INFO"
 *  marker follows, and the tooltip says which rule (or person) changed it. */
export function SevPill({ s, from, why }: { s: Severity; from?: Severity | null; why?: string | null }) {
  if (!from || from === s) return <Pill tone={SEV_TONE[s]}>{SEV_LABEL[s]}</Pill>;
  const up = SEVERITIES.indexOf(s) < SEVERITIES.indexOf(from);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title={why || `Scanner said ${SEV_LABEL[from]}`}>
      <Pill tone={SEV_TONE[s]}>{SEV_LABEL[s]}</Pill>
      <span className="text-caption text-txt3" data-testid="sev-from">{up ? "↑" : "↓"} from {from}</span>
    </span>
  );
}
export function StatusPill({ s }: { s: VulnStatus }) {
  return <Pill tone={STATUS_TONE[s]}>{STATUS_LABEL[s]}</Pill>;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
      <span className="w-36 shrink-0 text-txt3">{label}</span>
      <span className="min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function invalidateAll(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: ["vulnerabilities"] });
  qc.invalidateQueries({ queryKey: ["vulnerability"] });
  qc.invalidateQueries({ queryKey: ["vuln-scans"] });
}

// ─────────────────────────────────────────────────────────── exports
function ExportButtons({ qs }: { qs: string }) {
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  async function go(path: string, name: string) {
    setBusy(path); setErr("");
    try { await downloadFile(`/vulnerabilities/${path}${qs ? `?${qs}` : ""}`, name); }
    catch (e) { setErr(await blobErrText(e, "Could not build the export.")); }
    finally { setBusy(""); }
  }
  return (
    <div className="flex items-center gap-2">
      <button className="btn" disabled={!!busy} onClick={() => go("export.csv", "vulnerabilities.csv")}>
        <Download size={15} /> CSV</button>
      <button className="btn" disabled={!!busy} onClick={() => go("export.xlsx", "vulnerabilities.xlsx")}>
        <Download size={15} /> XLSX</button>
      <button className="btn" disabled={!!busy} onClick={() => go("sla-report.pdf", "vulnerability-sla-report.pdf")}>
        <Download size={15} /> SLA PDF</button>
      {err && <span className="text-caption text-bad">{err}</span>}
    </div>
  );
}

// ─────────────────────────────────────────────────────────── KPI cards
function Kpis({ s, onPick, active }: { s?: VulnSummary; onPick: (k: string) => void; active: string }) {
  const card = (key: string, label: string, value: number | undefined, tone: string, sub?: string) => (
    <button key={key} onClick={() => onPick(active === key ? "" : key)} aria-pressed={active === key}
      className={cn("card p-3 text-left transition-colors hover:border-accent", active === key && "border-accent ring-2 ring-accent/20")}>
      <div className="text-caption text-txt3">{label}</div>
      <div className={cn("mt-0.5 text-title font-semibold tnum", value ? tone : "text-txt3")}>{s ? value : "–"}</div>
      {sub && <div className="text-caption text-txt3">{sub}</div>}
    </button>);
  return (
    <div className="mb-5 grid grid-cols-3 gap-3 md:grid-cols-7" data-testid="vuln-kpis">
      {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as Severity[]).map((sev) =>
        card(`sev:${sev}`, `${SEV_LABEL[sev]} open`, s?.by_severity[sev]?.open, SEV_TEXT[sev],
          s && s.by_severity[sev]?.overdue ? `${s.by_severity[sev].overdue} overdue` : undefined))}
      {card("sla:overdue", "Overdue", s?.overdue_total, "text-bad")}
      {card("sla:due_soon", "Due soon", s?.due_soon_total, "text-warn")}
      <div className="card p-3">
        <div className="text-caption text-txt3">Last scan</div>
        <div className="mt-1 text-label font-medium">{s?.last_scan_at ? fmtDate(s.last_scan_at) : "Never"}</div>
        {s && s.unassigned_open > 0 && <div className="text-caption text-txt3">{s.unassigned_open} unassigned</div>}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────── decision modals
function AcceptModal({ v, onClose }: { v: VulnDetail; onClose: () => void }) {
  const qc = useQueryClient();
  const max = new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10);
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10));
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`/vulnerabilities/${v.id}/accept`, { reason, accepted_until: until }),
    onSuccess: () => { invalidateAll(qc); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not accept the risk.")),
  });
  return (
    <Modal open onClose={onClose} title="Accept risk">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">
          The vulnerability stays on the register as <b>Risk accepted</b> until the date below, then reopens
          automatically. Record why it is acceptable (compensating controls, business justification).</p>
        <label className="text-sm font-medium">Reason *
          <textarea required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} rows={3}
            className={inputCls + " mt-1"} /></label>
        <label className="text-sm font-medium">Accepted until * <span className="font-normal text-txt3">(at most 365 days)</span>
          <input type="date" required value={until} max={max} onChange={(e) => setUntil(e.target.value)}
            className={inputCls + " mt-1"} /></label>
        <Err msg={err} />
        <button disabled={reason.trim().length < 3 || !until || m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : "Accept risk"}</button>
      </form>
    </Modal>
  );
}

function FalsePositiveModal({ v, onClose }: { v: VulnDetail; onClose: () => void }) {
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`/vulnerabilities/${v.id}/false-positive`, { reason }),
    onSuccess: () => { invalidateAll(qc); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  return (
    <Modal open onClose={onClose} title="Mark as false positive">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">Explain why the scanner was wrong, so an auditor can follow the decision.</p>
        <label className="text-sm font-medium">Reason *
          <textarea required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} rows={3}
            className={inputCls + " mt-1"} /></label>
        <Err msg={err} />
        <button disabled={reason.trim().length < 3 || m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : "Mark false positive"}</button>
      </form>
    </Modal>
  );
}

function OverrideModal({ v, onClose }: { v: VulnDetail; onClose: () => void }) {
  const qc = useQueryClient();
  const [sev, setSev] = useState<Severity>(v.severity);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.patch(`/vulnerabilities/${v.id}`, { severity: sev, severity_reason: reason.trim() }),
    onSuccess: () => { invalidateAll(qc); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not change the severity.")),
  });
  return (
    <Modal open onClose={onClose} title="Override severity">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">A grade set by hand is kept through rescans and re-grades until someone resets
          it. The scanner said <b>{SEV_LABEL[v.scanner_severity]}</b>. The SLA due date follows the new grade unless it was
          set by hand.</p>
        <label className="text-sm font-medium">Severity
          <select value={sev} onChange={(e) => setSev(e.target.value as Severity)} className={inputCls + " mt-1"}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}
          </select></label>
        <label className="text-sm font-medium">Reason *
          <textarea required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} rows={3}
            placeholder="e.g. Port filtered at the perimeter firewall; reachable only from the jump host"
            className={inputCls + " mt-1"} /></label>
        <Err msg={err} />
        <button disabled={reason.trim().length < 3 || m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : "Set severity"}</button>
      </form>
    </Modal>
  );
}

const SOURCE_TEXT = { SCANNER: "Scanner", RULE: "Severity rule", MANUAL: "Set by hand" } as const;

function SeverityCard({ v, onOverride }: { v: VulnDetail; onOverride: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const reset = useMutation({
    mutationFn: () => api.patch(`/vulnerabilities/${v.id}`, { severity_source: "RESET" }),
    onSuccess: () => { setErr(""); invalidateAll(qc); },
    onError: (e: any) => setErr(errText(e, "Could not reset the severity.")),
  });
  const edit = can("vulnerabilities", "edit");
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="eyebrow">Severity</div>
        {edit && (
          <div className="flex gap-2">
            {v.severity_source === "MANUAL" && <button className="btn" disabled={reset.isPending}
              onClick={() => reset.mutate()} title="Back to the severity rules">Reset to rules</button>}
            <button className="btn" onClick={onOverride}>Override</button>
          </div>)}
      </div>
      <div className="flex flex-col" data-testid="severity-card">
        <Row label="Effective"><SevPill s={v.severity} from={v.scanner_severity} why={sevWhy(v)} /></Row>
        <Row label="Scanner">{SEV_LABEL[v.scanner_severity]}</Row>
        <Row label="Graded by">{SOURCE_TEXT[v.severity_source]}
          {v.severity_source === "RULE" && <> · <Link to="/vulnerabilities?tab=rules" className="hover:text-accent hover:underline">
            {v.severity_rule_name ?? "(deleted rule)"}</Link></>}</Row>
        {v.severity_reason && <Row label="Reason"><span className="whitespace-pre-wrap">{v.severity_reason}</span></Row>}
        {v.severity_adjusted_at && <Row label="Adjusted">{fmtDate(v.severity_adjusted_at)}</Row>}
        {v.rule_tags.length > 0 && <Row label="Tags"><span className="font-mono text-caption">{v.rule_tags.join(", ")}</span></Row>}
      </div>
      {err && <div className="mt-2"><Err msg={err} /></div>}
    </Card>
  );
}

// ─────────────────────────────────────────────────────────── drawer cards
function RetestCard({ v }: { v: VulnDetail }) {
  const can = useCan();
  const qc = useQueryClient();
  const [close, setClose] = useState(v.status === "FIXED_PENDING_RETEST");
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const editable = can("vulnerabilities", "edit") && can("evidence", "add");
  const up = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("close", close && ["OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST"].includes(v.status) ? "true" : "false");
      if (note.trim()) fd.append("note", note.trim());
      return api.post(`/vulnerabilities/${v.id}/retest-evidence`, fd);
    },
    onSuccess: () => { setNote(""); setErr(""); invalidateAll(qc); },
    onError: (e: any) => setErr(errText(e, "Upload failed.")),
  });
  const unlink = useMutation({
    mutationFn: (eid: string) => api.delete(`/vulnerabilities/${v.id}/evidence/${eid}`),
    onSuccess: () => invalidateAll(qc), onError: (e: any) => setErr(errText(e, "Could not unlink.")),
  });
  return (
    <Card>
      <div className="eyebrow mb-2">Evidence · {v.evidence.length}</div>
      {v.evidence.length === 0 && (
        <p className="text-label text-txt3">No evidence yet. A manual close needs retest evidence — a clean rescan,
          a screenshot, a change ticket.</p>)}
      <div className="flex flex-col">
        {v.evidence.map((e) => (
          <div key={e.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
            <Pill tone={e.kind === "RETEST" ? "ok" : "na"}>{e.kind === "RETEST" ? "Retest" : e.kind === "REPORT" ? "Report" : "Other"}</Pill>
            <div className="min-w-0 flex-1">
              {e.file_id ? <AttachmentLink id={e.id} title={e.title} mimeType={e.mime_type} fileUrl={`/evidence/${e.id}/file`} />
                : <Link to={`/evidence/view/${e.id}`} className="hover:text-accent">{e.title}</Link>}
            </div>
            <span className="text-caption text-txt3">{fmtDate(e.created_at)}</span>
            {can("vulnerabilities", "edit") && (
              <button onClick={() => unlink.mutate(e.id)} aria-label="Unlink evidence" className="text-txt3 hover:text-bad">
                <Unlink size={14} /></button>)}
          </div>))}
      </div>
      {editable && v.status !== "CLOSED" && (
        <div className="mt-3 flex flex-col gap-2 rounded-md border border-dashed border-bd p-3">
          <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note (optional) — what was retested and how"
            className={inputCls} aria-label="Retest note" />
          <div className="flex items-center gap-3">
            <label className="btn cursor-pointer">
              <Upload size={14} /> {up.isPending ? "Uploading…" : "Upload retest evidence"}
              <input type="file" className="hidden" data-testid="retest-file-input"
                onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) up.mutate(f); }} />
            </label>
            <label className="flex items-center gap-2 text-label">
              <input type="checkbox" checked={close} onChange={(e) => setClose(e.target.checked)} />
              Close the vulnerability</label>
          </div>
        </div>)}
      {err && <div className="mt-2"><Err msg={err} /></div>}
    </Card>
  );
}

function LinksCard({ v }: { v: VulnDetail }) {
  const can = useCan();
  const qc = useQueryClient();
  const nav = useNavigate();
  const edit = can("vulnerabilities", "edit");
  const [picking, setPicking] = useState(false);
  const [riskPick, setRiskPick] = useState("");
  const [err, setErr] = useState("");
  const risks = useQuery({ queryKey: ["risks", "lite"], queryFn: () => get<{ id: string; title: string; reference: string | null }[]>("/risks"),
    enabled: edit && can("risks", "view") });
  const act = useMutation({
    mutationFn: ({ method, path }: { method: "post" | "delete"; path: string }) => api[method](path, method === "post" ? {} : undefined),
    onSuccess: () => { setErr(""); setRiskPick(""); invalidateAll(qc); qc.invalidateQueries({ queryKey: ["findings"] }); },
    onError: (e: any) => setErr(errText(e, "Could not update the link.")),
  });
  const base = `/vulnerabilities/${v.id}`;
  const linkedRisks = new Set(v.risks.map((r) => r.id));
  const unlink = (path: string) => edit && (
    <button onClick={() => act.mutate({ method: "delete", path })} aria-label="Unlink" className="shrink-0 text-txt3 hover:text-bad">
      <Unlink size={14} /></button>);
  const line = (kind: string, key: string, body: ReactNode, right?: ReactNode) => (
    <div key={key} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
      <span className="w-16 shrink-0 text-caption text-txt3">{kind}</span>
      <div className="min-w-0 flex-1 truncate">{body}</div>{right}
    </div>);
  const total = v.controls.length + v.findings.length + v.risks.length + v.tasks.length;
  return (
    <Card>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="eyebrow">Linked controls, findings, risks & tasks · {total}</div>
        {edit && (
          <div className="flex flex-wrap gap-2">
            <button className="btn" onClick={() => act.mutate({ method: "post", path: `${base}/finding` })}>
              <Plus size={14} /> Raise finding</button>
            {can("risks", "add") && <button className="btn" onClick={() => act.mutate({ method: "post", path: `${base}/risk` })}>
              <Plus size={14} /> Create risk</button>}
            {can("tasks", "add") && <button className="btn" onClick={() => act.mutate({ method: "post", path: `${base}/task` })}>
              <Plus size={14} /> Create task</button>}
          </div>)}
      </div>
      {total === 0 && <p className="text-label text-txt3">Not linked yet. Map it to the control it breaks, raise a finding,
        or track the fix as a risk or a task.</p>}
      <div className="flex flex-col">
        {v.controls.map((c) => line("Control", c.id,
          <Link to={`/controls/view/${c.id}`} className="hover:text-accent"><span className="font-mono font-semibold">{c.code}</span>
            <span className="text-txt3"> · {c.statement}</span></Link>, unlink(`${base}/controls/${c.id}`)))}
        {v.findings.map((f) => line("Finding", f.id,
          <Link to={`/findings/view/${f.id}`} className="hover:text-accent">
            <span className="font-mono">{f.reference ?? "—"}</span> {f.title}</Link>, <Pill>{f.status}</Pill>))}
        {v.risks.map((r) => line("Risk", r.id,
          <Link to={`/risks/view/${r.id}`} className="hover:text-accent">{r.reference ? `${r.reference} · ` : ""}{r.title}</Link>,
          unlink(`${base}/risks/${r.id}`)))}
        {v.tasks.map((t) => line("Task", t.id,
          <button onClick={() => nav("/tasks")} className="text-left hover:text-accent">{t.title}</button>,
          <>{t.next_due_at && <span className="text-caption text-txt3">due {fmtDate(t.next_due_at)}</span>}
            {unlink(`${base}/tasks/${t.id}`)}</>))}
      </div>
      {edit && (
        <div className="mt-3 flex flex-wrap items-start gap-2">
          {picking ? (
            <ControlPicker onClose={() => setPicking(false)}
              onPick={(c) => { setPicking(false); act.mutate({ method: "post", path: `${base}/controls/${c.id}` }); }} />
          ) : (
            <button className="btn" onClick={() => setPicking(true)}><Link2 size={14} /> Link control</button>)}
          {can("risks", "view") && !picking && (
            <div className="flex gap-1.5">
              <select value={riskPick} onChange={(e) => setRiskPick(e.target.value)} className={inputCls} aria-label="Risk to link">
                <option value="">Link existing risk…</option>
                {(risks.data ?? []).filter((r) => !linkedRisks.has(r.id)).map((r) =>
                  <option key={r.id} value={r.id}>{r.reference ? `${r.reference} · ` : ""}{r.title}</option>)}
              </select>
              <button disabled={!riskPick || act.isPending} className="btn disabled:opacity-50"
                onClick={() => act.mutate({ method: "post", path: `${base}/risks/${riskPick}` })}>Link</button>
            </div>)}
        </div>)}
      {err && <div className="mt-2"><Err msg={err} /></div>}
    </Card>
  );
}

function VulnDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [modal, setModal] = useState<"" | "accept" | "fp" | "severity">("");
  const [err, setErr] = useState("");
  const { data: v, isError } = useQuery({ queryKey: ["vulnerability", id], queryFn: () => get<VulnDetail>(`/vulnerabilities/${id}`) });
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/vulnerabilities/${id}`, body),
    onSuccess: () => { setErr(""); invalidateAll(qc); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  const del = useMutation({
    mutationFn: () => api.delete(`/vulnerabilities/${id}`),
    onSuccess: () => { invalidateAll(qc); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not delete.")),
  });
  if (isError) return <Drawer open onClose={onClose} title="Not found"><p className="text-sm text-txt2">This vulnerability does not exist, or it belongs to another organisation.</p></Drawer>;
  if (!v) return <Drawer open onClose={onClose} title="Loading…"><div /></Drawer>;
  const edit = can("vulnerabilities", "edit");
  const approve = can("vulnerabilities", "approve");
  const decided = v.status === "RISK_ACCEPTED" || v.status === "FALSE_POSITIVE";
  return (
    <Drawer open onClose={onClose} sub={`${v.rule_source.toUpperCase()}${v.rule_id ? ` · ${v.rule_id}` : ""}`} title={v.title}>
      <div className="flex flex-wrap items-center gap-2">
        <SevPill s={v.severity} from={v.scanner_severity} why={sevWhy(v)} />
        {v.cvss_score != null && <span className="rounded border border-bd bg-canvas px-2 py-0.5 text-caption font-medium tnum">CVSS {v.cvss_score.toFixed(1)}</span>}
        <StatusPill s={v.status} />
        {v.status !== "CLOSED" && !decided && <Pill tone={SLA_TONE[v.sla_state]}>{SLA_LABEL[v.sla_state]}</Pill>}
        {v.reopened_count > 0 && <span className="text-caption text-txt3">reopened {v.reopened_count}×</span>}
      </div>

      <Card>
        <div className="mb-2 flex items-center justify-between">
          <div className="eyebrow">Status</div>
          {can("vulnerabilities", "delete") && (
            <button onClick={() => { if (confirm("Delete this vulnerability and its history? A rescan will add it again if it is still there.")) del.mutate(); }}
              className="text-label text-txt3 hover:text-bad">Delete</button>)}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {edit && (!decided || approve) ? (
            <select value={MANUAL.includes(v.status) ? v.status : ""} aria-label="Status" className={cn(inputCls, "w-auto")}
              onChange={(e) => e.target.value && patch.mutate({ status: e.target.value })}>
              {!MANUAL.includes(v.status) && <option value="">{STATUS_LABEL[v.status]}</option>}
              {MANUAL.map((s) => <option key={s} value={s}
                disabled={s === "CLOSED" && !v.has_retest_evidence && v.status !== "CLOSED"}>
                {STATUS_LABEL[s]}{s === "CLOSED" && !v.has_retest_evidence && v.status !== "CLOSED" ? " (needs retest evidence)" : ""}</option>)}
            </select>) : <StatusPill s={v.status} />}
          {approve && v.status !== "CLOSED" && v.status !== "RISK_ACCEPTED" &&
            <button className="btn" onClick={() => setModal("accept")}>Accept risk</button>}
          {approve && v.status !== "FALSE_POSITIVE" &&
            <button className="btn" onClick={() => setModal("fp")}>False positive</button>}
        </div>
        <div className="mt-2 flex flex-col">
          {v.status === "RISK_ACCEPTED" && <>
            <Row label="Accepted until">{fmtDate(v.accepted_until)} — reopens automatically after</Row>
            <Row label="Reason"><span className="whitespace-pre-wrap">{v.accept_reason}</span></Row></>}
          {v.status === "FALSE_POSITIVE" && v.decision_note && <Row label="Why"><span className="whitespace-pre-wrap">{v.decision_note}</span></Row>}
          {v.status === "CLOSED" && <Row label="Closed">{fmtDate(v.closed_at)} · {CLOSED_REASON_LABEL[v.closed_reason ?? ""] ?? v.closed_reason ?? "—"}</Row>}
        </div>
        {err && <div className="mt-2"><Err msg={err} /></div>}
      </Card>

      <SeverityCard v={v} onOverride={() => setModal("severity")} />

      <Card>
        <div className="eyebrow mb-2">Affected</div>
        <div className="flex flex-col">
          <Row label="Host"><span className="font-mono">{where(v)}</span></Row>
          {v.url && <Row label="URL"><span className="font-mono">{v.url}</span></Row>}
          {v.cve_ids.length > 0 && <Row label="CVE">{v.cve_ids.map((c) => (
            <a key={c} href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer"
              className="mr-2 font-mono text-accent hover:underline">{c}</a>))}</Row>}
          {v.cvss_vector && <Row label="CVSS vector"><span className="font-mono text-caption">{v.cvss_vector}</span></Row>}
          <Row label="Asset">{v.asset_id ? <Link to={`/assets/view/${v.asset_id}`} className="font-medium hover:text-accent hover:underline">{v.asset_name}</Link>
            : <span className="text-txt3">Not matched to an asset</span>}</Row>
          {v.integration_host && <Row label="Integration host">{v.integration_host.hostname ?? v.integration_host.id} · {v.integration_host.source_type}</Row>}
          <Row label="First / last seen">{fmtDate(v.first_seen_at)} → {fmtDate(v.last_seen_at)} · seen {v.times_seen}×</Row>
        </div>
      </Card>

      <Card>
        <div className="eyebrow mb-2">Owner & SLA</div>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Owner
            {edit ? <OwnerSelect value={v.owner_person_id ?? ""} label="Owner"
              onChange={(val) => patch.mutate({ owner_person_id: val || null })} />
              : <div className="mt-1 text-label">{v.owner_name ?? "—"}</div>}
          </label>
          <label className="text-sm font-medium">SLA due {v.sla_overridden && <span className="font-normal text-txt3">(set by hand)</span>}
            {edit ? (
              <div className="mt-1 flex gap-1.5">
                <input type="date" value={v.sla_due_at ? v.sla_due_at.slice(0, 10) : ""} aria-label="SLA due date"
                  onChange={(e) => e.target.value && patch.mutate({ sla_due_at: e.target.value })} className={inputCls} />
                {v.sla_overridden && <button type="button" className="btn" title="Back to the SLA policy"
                  onClick={() => patch.mutate({ sla_due_at: null })}>Reset</button>}
              </div>) : <div className="mt-1 text-label">{fmtDate(v.sla_due_at)}</div>}
          </label>
        </div>
        {v.status !== "CLOSED" && !decided && <p className="mt-2 text-caption text-txt3">{slaText(v)}</p>}
      </Card>

      {(v.description || v.remediation) && (
        <Card>
          {v.description && <><div className="eyebrow mb-1">Details</div>
            <p className="whitespace-pre-wrap text-label text-txt2">{v.description}</p></>}
          {v.remediation && <><div className="eyebrow mb-1 mt-3">Remediation</div>
            <p className="whitespace-pre-wrap text-label text-txt2">{v.remediation}</p></>}
        </Card>)}

      <LinksCard v={v} />
      <RetestCard v={v} />

      <Card>
        <div className="eyebrow mb-2">Sightings · {v.occurrences.length}</div>
        <div className="flex flex-col">
          {v.occurrences.map((o) => (
            <Link key={o.scan_id} to={`/vulnerabilities/scans/${o.scan_id}`}
              className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
              <span className="w-24 shrink-0 tnum text-txt3">{fmtDate(o.seen_at)}</span>
              <span className="min-w-0 flex-1 truncate">{o.scan_name}</span>
              <span className="text-caption text-txt3">{SOURCE_LABEL[o.scan_source] ?? o.scan_source}</span>
              <SevPill s={o.adjusted_severity ?? o.severity} from={o.severity} why={o.severity_reason} />
            </Link>))}
        </div>
      </Card>

      {edit && (
        <Card>
          <div className="eyebrow mb-2">Notes</div>
          <NotesBox key={v.id} initial={v.notes ?? ""} onSave={(notes) => patch.mutate({ notes })} />
        </Card>)}

      {modal === "accept" && <AcceptModal v={v} onClose={() => setModal("")} />}
      {modal === "fp" && <FalsePositiveModal v={v} onClose={() => setModal("")} />}
      {modal === "severity" && <OverrideModal v={v} onClose={() => setModal("")} />}
    </Drawer>
  );
}

function NotesBox({ initial, onSave }: { initial: string; onSave: (v: string) => void }) {
  const [val, setVal] = useState(initial);
  return (
    <div className="flex flex-col gap-2">
      <textarea value={val} onChange={(e) => setVal(e.target.value)} rows={3} className={inputCls} aria-label="Notes" />
      <button disabled={val === initial} onClick={() => onSave(val)} className="btn self-end disabled:opacity-50">Save notes</button>
    </div>
  );
}

// ─────────────────────────────────────────────────────────── register tab
function RegisterTab({ kpi, setKpi }: { kpi: string; setKpi: (k: string) => void }) {
  const can = useCan();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [status, setStatus] = useState("ACTIVE");
  const [owner, setOwner] = useState("");
  // [1.4.0 #70] the Nessus / OpenVAS connection panels link here as /vulnerabilities?source=nessus|openvas
  const [urlParams] = useSearchParams();
  const [source, setSource] = useState(() => urlParams.get("source") ?? "");
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<{ id: string; full_name: string }[]>("/people"),
    enabled: can("people", "view") });
  const qs = useMemo(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (kpi.startsWith("sev:")) p.set("severity", kpi.slice(4));
    if (kpi.startsWith("sla:")) p.set("sla", kpi.slice(4));
    if (owner) p.set("owner_person_id", owner);
    if (source) p.set("source", source);
    if (q) p.set("q", q);
    return p.toString();
  }, [status, kpi, owner, source, q]);
  const list = useQuery({ queryKey: ["vulnerabilities", "list", qs],
    queryFn: () => get<Vulnerability[]>(`/vulnerabilities${qs ? `?${qs}` : ""}`), placeholderData: keepPreviousData });
  const columns: Column<Vulnerability>[] = [
    { key: "sev", label: "Severity", sortValue: (v) => SEVERITIES.indexOf(v.severity),
      render: (v) => <SevPill s={v.severity} from={v.scanner_severity} why={sevWhy(v)} /> },
    { key: "title", label: "Vulnerability", sortValue: (v) => v.title.toLowerCase(),
      render: (v) => (
        <div className="min-w-0">
          <div className="font-medium">{v.title}</div>
          <div className="truncate text-caption text-txt3">
            {v.cve_ids.length ? <span className="font-mono">{v.cve_ids.slice(0, 3).join(", ")}{v.cve_ids.length > 3 ? "…" : ""} · </span> : null}
            {v.rule_source}{v.cvss_score != null ? ` · CVSS ${v.cvss_score.toFixed(1)}` : ""}</div>
        </div>) },
    { key: "where", label: "Asset / host", sortValue: (v) => (v.asset_name ?? v.host ?? v.ip_address ?? "").toLowerCase(),
      render: (v) => (
        <div className="min-w-0">
          {v.asset_name && <div className="font-medium">{v.asset_name}</div>}
          <div className="truncate font-mono text-caption text-txt3">{where(v)}</div>
        </div>) },
    { key: "status", label: "Status", sortValue: (v) => v.status, render: (v) => <StatusPill s={v.status} /> },
    { key: "owner", label: "Owner", sortValue: (v) => v.owner_name, render: (v) => <span className="text-txt2">{v.owner_name ?? "—"}</span> },
    { key: "sla", label: "SLA", sortValue: (v) => v.sla_due_at ?? "9999",
      render: (v) => v.sla_state === "closed" || v.sla_state === "none" ? <span className="text-txt3">—</span> : (
        <div className="flex items-center gap-2 whitespace-nowrap">
          <span className="tnum text-txt2">{fmtDate(v.sla_due_at)}</span>
          {(v.sla_state === "overdue" || v.sla_state === "due_soon") && <Pill tone={SLA_TONE[v.sla_state]}>{slaText(v)}</Pill>}
        </div>) },
    { key: "seen", label: "Last seen", sortValue: (v) => v.last_seen_at,
      render: (v) => <span className="tnum text-txt2" title={`seen ${v.times_seen}×`}>{fmtDate(v.last_seen_at)}</span> },
  ];
  const filtered = !!(kpi || owner || source || q || status !== "ACTIVE");
  const rows = list.data ?? [];
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status"
          className={cn(inputCls, "w-auto min-w-[9rem]", status !== "ACTIVE" && "border-accent")}>
          <option value="ACTIVE">Status: still open</option>
          <option value="">Status: any</option>
          {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <select value={kpi.startsWith("sev:") ? kpi : ""} onChange={(e) => setKpi(e.target.value)} aria-label="Severity"
          className={cn(inputCls, "w-auto min-w-[9rem]", kpi.startsWith("sev:") && "border-accent")}>
          <option value="">Severity: any</option>
          {SEVERITIES.map((s) => <option key={s} value={`sev:${s}`}>{SEV_LABEL[s]}</option>)}
        </select>
        <select value={kpi.startsWith("sla:") ? kpi : ""} onChange={(e) => setKpi(e.target.value)} aria-label="SLA"
          className={cn(inputCls, "w-auto min-w-[9rem]", kpi.startsWith("sla:") && "border-accent")}>
          <option value="">SLA: any</option>
          <option value="sla:overdue">Overdue</option>
          <option value="sla:due_soon">Due soon</option>
        </select>
        {can("people", "view") && (
          <select value={owner} onChange={(e) => setOwner(e.target.value)} aria-label="Owner"
            className={cn(inputCls, "w-auto min-w-[9rem]", owner && "border-accent")}>
            <option value="">Owner: any</option>
            <option value="none">Unassigned</option>
            {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
          </select>)}
        <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source"
          className={cn(inputCls, "w-auto min-w-[9rem]", source && "border-accent")}>
          <option value="">Source: any</option>
          {["nessus", "openvas", "burp", "nmap", "nuclei", "naabu", "trivy", "sarif", "csv", "json"].map((s) =>
            <option key={s} value={s}>{s}</option>)}
        </select>
        {filtered && <button onClick={() => { setKpi(""); setOwner(""); setSource(""); setStatus("ACTIVE"); }}
          className="text-label text-txt3 hover:text-accent">Clear filters</button>}
        <div className="ml-auto"><ExportButtons qs={qs} /></div>
      </div>
      {list.isLoading ? <Loading /> : rows.length === 0 && !filtered ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          No open vulnerabilities. Import a scanner report on the <b>Imports</b> tab, or run a bundled scan
          against an approved target on <b>Scans</b>.
        </div>
      ) : (
        <DataTable rows={rows} getId={(v) => v.id} columns={columns}
          onSearch={setQ} searchPlaceholder="Search title, host, CVE, rule…"
          onRowClick={(v) => nav(`/vulnerabilities/view/${v.id}`)}
          canDelete={can("vulnerabilities", "delete")} getRowLabel={(v) => v.title}
          onDeleteOne={(vid) => api.delete(`/vulnerabilities/${vid}`).then(() => invalidateAll(qc))}
          emptyMessage="Nothing here." noMatchMessage="Nothing matches these filters." />
      )}
    </>
  );
}

// ─────────────────────────────────────────────────────────── scans tab
function useTargets() {
  return useQuery({ queryKey: ["vuln-targets"], queryFn: () => get<Target[]>("/vulnerabilities/targets") });
}
function useVapt() {
  return useQuery({ queryKey: ["vuln-vapt"], queryFn: () => get<VaptStatus>("/vulnerabilities/vapt/status") });
}

function StartScanModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const vapt = useVapt();
  const targets = useTargets();
  const [name, setName] = useState("");
  const [profile, setProfile] = useState("TLS_WEB");
  const [picked, setPicked] = useState<string[]>([]);
  const [mode, setMode] = useState<"now" | "schedule" | "both">("now");
  const [frequency, setFrequency] = useState("MONTHLY");
  const [nextRun, setNextRun] = useState("");
  const [err, setErr] = useState("");
  const [scope, setScope] = useState<VaptScope>(EMPTY_SCOPE);
  const isCustom = profile === "CUSTOM";
  const resolution = useScopeResolution(scope);
  const scopeOk = !isCustom || (!scopeEmpty(scope) && !resolution.isError);
  const isImage = profile === "CONTAINER_IMAGE";
  const usable = (targets.data ?? []).filter((t) => t.enabled && (isImage ? t.kind === "IMAGE" : t.kind !== "IMAGE"));
  const m = useMutation({
    mutationFn: () => api.post<{ scan_id: string | null; schedule_id: string | null }>("/vulnerabilities/scans", {
      name: name.trim() || (isCustom ? "Custom scan" : `${PROFILE_LABEL[profile]} scan`), profile, target_ids: picked,
      run_now: mode !== "schedule", frequency: mode === "now" ? null : frequency, next_run_at: mode === "now" ? null : nextRun || null,
      ...(isCustom ? { scope } : {}),
    }).then((r) => r.data),
    onSuccess: (d) => { qc.invalidateQueries({ queryKey: ["vuln-scans"] }); qc.invalidateQueries({ queryKey: ["vuln-schedules"] });
      onClose(); if (d.scan_id) nav(`/vulnerabilities/scans/${d.scan_id}`); },
    onError: (e: any) => setErr(errText(e, "Could not start the scan.")),
  });
  return (
    <Modal open onClose={onClose} title="Start a scan" size={isCustom ? "xl" : "lg"}>
      <form onSubmit={(e: FormEvent) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <label className="text-sm font-medium">Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Quarterly external edge"
            className={inputCls + " mt-1"} /></label>
        <fieldset className="text-sm">
          <legend className="font-medium">Profile</legend>
          <div className="mt-1 grid grid-cols-2 gap-2">
            {(vapt.data?.profiles ?? []).filter((p) => p.key !== "CUSTOM").map((p) => (
              <label key={p.key} className={cn("flex cursor-pointer gap-2 rounded-md border p-2.5 text-label",
                profile === p.key ? "border-accent bg-accent/5" : "border-bd")}>
                <input type="radio" name="profile" checked={profile === p.key}
                  onChange={() => { setProfile(p.key); setPicked([]); }} />
                <span><span className="font-medium">{PROFILE_LABEL[p.key] ?? p.key}</span>
                  <span className="block text-caption text-txt3">{p.description}</span></span>
              </label>))}
            {/* [1.6.0 #93 custom card] */}
            {(vapt.data?.profiles ?? []).some((p) => p.key === "CUSTOM") && (
              <label data-testid="profile-custom" className={cn("col-span-2 flex cursor-pointer gap-2 rounded-md border p-2.5 text-label",
                isCustom ? "border-accent bg-accent/5" : "border-bd")}>
                <input type="radio" name="profile" checked={isCustom}
                  onChange={() => { setProfile("CUSTOM"); setPicked([]); }} />
                <span><span className="font-medium">Custom / handpick templates</span>
                  <span className="block text-caption text-txt3">Choose the exact Nuclei templates to run, by tag, category,
                    severity or one by one. Code, headless and intrusive, DoS, fuzzing and brute-force templates are
                    excluded by design.</span></span>
              </label>)}
          </div>
        </fieldset>
        {isCustom && <TemplatePicker value={scope} onChange={setScope} />}
        <fieldset className="text-sm">
          <legend className="font-medium">Targets (approved allow-list only)</legend>
          {usable.length === 0 ? (
            <p className="mt-1 text-label text-txt3">No enabled {isImage ? "image" : "host, network or URL"} targets. Add one on the Targets tab first.</p>
          ) : (
            <div className="mt-1 max-h-40 overflow-y-auto rounded-md border border-bd bg-canvas px-2.5 py-1.5">
              {usable.map((t) => (
                <label key={t.id} className="flex items-center gap-2 py-0.5 text-label">
                  <input type="checkbox" checked={picked.includes(t.id)}
                    onChange={(e) => setPicked(e.target.checked ? [...picked, t.id] : picked.filter((x) => x !== t.id))} />
                  <span className="font-medium">{t.name}</span><span className="font-mono text-caption text-txt3">{t.value}</span>
                </label>))}
            </div>)}
        </fieldset>
        <div className="flex gap-2">
          {([["now", "Run now"], ["schedule", "Schedule"], ["both", "Run now & schedule"]] as const).map(([k, l]) => (
            <button type="button" key={k} onClick={() => setMode(k)}
              className={cn("btn", mode === k && "border-accent text-accent")}>{l}</button>))}
        </div>
        {mode !== "now" && (
          <div className="grid grid-cols-2 gap-3">
            <label className="text-sm font-medium">Repeats
              <select value={frequency} onChange={(e) => setFrequency(e.target.value)} className={inputCls + " mt-1"}>
                <option value="WEEKLY">Weekly</option><option value="MONTHLY">Monthly</option><option value="QUARTERLY">Quarterly</option>
              </select></label>
            <label className="text-sm font-medium">First run
              <input type="date" value={nextRun} onChange={(e) => setNextRun(e.target.value)} className={inputCls + " mt-1"} /></label>
          </div>)}
        <p className="text-caption text-txt3">Non-intrusive checks only, rate-limited. Scans run one at a time on the bundled scanner.</p>
        <Err msg={err} />
        <button disabled={!picked.length || !scopeOk || m.isPending} data-testid="start-scan-submit"
          className="btn btn-primary justify-center disabled:opacity-50">
          <Play size={14} /> {m.isPending ? "Starting…" : mode === "schedule" ? "Save schedule" : "Start scan"}</button>
      </form>
    </Modal>
  );
}

function ScanTable({ scans }: { scans: Scan[] }) {
  const nav = useNavigate();
  if (!scans.length) return <Empty>No scans yet.</Empty>;
  return (
    <Table head={["Scan", "Source", "Date", "Status", "New", "Seen again", "Closed", ""]}>
      {scans.map((s) => (
        <tr key={s.id} onClick={() => nav(`/vulnerabilities/scans/${s.id}`)} className="cursor-pointer hover:bg-canvas">
          <Td><div className="font-medium">{s.name}</div>
            {s.profile && <div className="text-caption text-txt3">{PROFILE_LABEL[s.profile] ?? s.profile}</div>}</Td>
          <Td className="text-txt2">{SOURCE_LABEL[s.source] ?? s.source}</Td>
          <Td className="tnum text-txt2">{fmtDate(s.scan_date)}</Td>
          <Td><Pill tone={SCAN_TONE[s.status]}>{s.status.toLowerCase()}{s.status === "RUNNING" && s.progress_pct != null ? ` ${s.progress_pct}%` : ""}</Pill></Td>
          <Td className="tnum">{s.counts?.new ?? "—"}</Td>
          <Td className="tnum">{s.counts?.seen_again ?? "—"}</Td>
          <Td className="tnum">{s.counts?.closed ?? "—"}</Td>
          <Td className="text-right text-caption text-accent">Open →</Td>
        </tr>))}
    </Table>
  );
}

function ScansTab() {
  const can = useCan();
  const qc = useQueryClient();
  const vapt = useVapt();
  const [starting, setStarting] = useState(false);
  const [err, setErr] = useState("");
  const scans = useQuery({ queryKey: ["vuln-scans", "bundled"], queryFn: () => get<Scan[]>("/vulnerabilities/scans?kind=bundled"),
    refetchInterval: (q) => ((q.state.data ?? []).some((s) => s.status === "RUNNING" || s.status === "QUEUED") ? 5000 : false) });
  const others = useQuery({ queryKey: ["vuln-scans", "connector"], queryFn: () => get<Scan[]>("/vulnerabilities/scans?kind=connector") });
  const enable = useMutation({
    mutationFn: () => api.post("/vulnerabilities/vapt/enable"),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["vuln-vapt"] }); },
    onError: (e: any) => setErr(errText(e, "Could not enable bundled scanning.")),
  });
  const st = vapt.data;
  const approve = can("vulnerabilities", "approve");
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <div className="flex flex-wrap items-center gap-3">
          <ShieldAlert size={18} className="text-accent" />
          <div className="min-w-0 flex-1">
            <div className="font-medium">Bundled vulnerability scanner</div>
            <div className="text-label text-txt2">
              {!st ? "Checking…" : !st.installed ? "Not installed on this server. Imports still work — see the Imports tab."
                : !st.enabled ? "Installed. Enable it for this organisation to scan your approved targets."
                : st.health_error ? `Enabled, but not answering: ${st.health_error}`
                : `Ready · ${Object.entries(st.health?.versions ?? {}).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(" · ")}`}
            </div>
          </div>
          {st?.installed && !st.enabled && approve && can("connectors", "add") && (
            <button className="btn btn-primary" onClick={() => enable.mutate()} disabled={enable.isPending}>
              {enable.isPending ? "Enabling…" : "Enable bundled scanning"}</button>)}
          {st?.enabled && approve && (
            <button className="btn btn-primary" onClick={() => setStarting(true)}><Play size={14} /> Start scan</button>)}
        </div>
        {err && <div className="mt-2"><Err msg={err} /></div>}
      </Card>
      <div>
        <div className="eyebrow mb-2">Bundled scans</div>
        {scans.isLoading ? <Loading /> : <ScanTable scans={scans.data ?? []} />}
      </div>
      {(others.data ?? []).length > 0 && (
        <div>
          <div className="eyebrow mb-2">From integrations</div>
          <ScanTable scans={others.data ?? []} />
        </div>)}
      <SchedulesCard />
      {starting && <StartScanModal onClose={() => setStarting(false)} />}
    </div>
  );
}

function ScheduleScopeModal({ s, onClose }: { s: Schedule; onClose: () => void }) {
  const qc = useQueryClient();
  const [scope, setScope] = useState<VaptScope>(s.scope ?? EMPTY_SCOPE);
  const [err, setErr] = useState("");
  const resolution = useScopeResolution(scope);
  const save = useMutation({
    mutationFn: () => api.patch(`/vulnerabilities/schedules/${s.id}`, { scope }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["vuln-schedules"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not save the selection.")),
  });
  return (
    <Modal open onClose={onClose} title={`Templates · ${s.name}`} size="xl">
      <div className="flex flex-col gap-3">
        <TemplatePicker value={scope} onChange={setScope} />
        <Err msg={err} />
        <button className="btn btn-primary justify-center disabled:opacity-50" data-testid="schedule-scope-save"
          disabled={scopeEmpty(scope) || resolution.isError || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? "Saving…" : "Save selection"}</button>
      </div>
    </Modal>
  );
}

function SchedulesCard() {
  const can = useCan();
  const qc = useQueryClient();
  const [editing, setEditing] = useState<Schedule | null>(null);
  const sch = useQuery({ queryKey: ["vuln-schedules"], queryFn: () => get<Schedule[]>("/vulnerabilities/schedules") });
  const act = useMutation({
    mutationFn: ({ id, body }: { id: string; body?: Record<string, unknown> }) =>
      body ? api.patch(`/vulnerabilities/schedules/${id}`, body) : api.delete(`/vulnerabilities/schedules/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["vuln-schedules"] }),
  });
  const rows = sch.data ?? [];
  if (!rows.length) return null;
  return (
    <div>
      <div className="eyebrow mb-2">Schedules</div>
      <Table head={["Name", "Profile", "Repeats", "Next run", "Targets", "Enabled", ""]}>
        {rows.map((s) => (
          <tr key={s.id}>
            <Td className="font-medium">{s.name}</Td>
            <Td className="text-txt2">{PROFILE_LABEL[s.profile] ?? s.profile}
              {s.profile === "CUSTOM" && s.scope && (
                <div className="text-caption text-txt3">{scopeSummary(s.scope)}
                  {can("vulnerabilities", "approve") && (
                    <button className="ml-1.5 text-accent hover:underline" data-testid="schedule-scope-edit"
                      onClick={() => setEditing(s)}>Edit templates</button>)}</div>)}</Td>
            <Td className="text-txt2">{s.frequency.toLowerCase()}</Td>
            <Td className="tnum text-txt2">{fmtDate(s.next_run_at)}</Td>
            <Td className="tnum">{s.target_ids.length}</Td>
            <Td>{can("vulnerabilities", "approve") ? (
              <input type="checkbox" checked={s.enabled} aria-label={`Enable ${s.name}`}
                onChange={(e) => act.mutate({ id: s.id, body: { enabled: e.target.checked } })} />) : s.enabled ? "Yes" : "No"}</Td>
            <Td className="text-right">{can("vulnerabilities", "approve") && (
              <button aria-label="Delete schedule" className="text-txt3 hover:text-bad"
                onClick={() => { if (confirm(`Delete the schedule "${s.name}"?`)) act.mutate({ id: s.id }); }}><Trash2 size={14} /></button>)}</Td>
          </tr>))}
      </Table>
      {editing && <ScheduleScopeModal s={editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

// ─────────────────────────────────────────────────────────── targets tab
function AddTargetModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const [f, setF] = useState({ name: "", kind: "HOST", value: "", asset_id: "", notes: "", exposure: "" });
  const [authorised, setAuthorised] = useState(false);
  const [err, setErr] = useState("");
  const assets = useQuery({ queryKey: ["assets", ""], queryFn: () => get<{ id: string; name: string }[]>("/assets"),
    enabled: can("assets", "view") });
  const set = (k: keyof typeof f) => (v: string) => setF((c) => ({ ...c, [k]: v }));
  const m = useMutation({
    mutationFn: () => api.post("/vulnerabilities/targets", {
      name: f.name.trim() || f.value.trim(), kind: f.kind, value: f.value.trim(),
      asset_id: f.asset_id || null, notes: f.notes.trim() || null, exposure: f.exposure || null, authorised }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["vuln-targets"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not add the target.")),
  });
  const placeholder = { HOST: "portal.example.com or 203.0.113.10", CIDR: "10.20.0.0/24 (at most /20)",
    URL: "https://portal.example.com", IMAGE: "registry.example.com/app:1.4" }[f.kind];
  return (
    <Modal open onClose={onClose} title="Add a scan target">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <div className="grid grid-cols-3 gap-3">
          <label className="text-sm font-medium">Kind
            <select value={f.kind} onChange={(e) => set("kind")(e.target.value)} className={inputCls + " mt-1"}>
              <option value="HOST">Host</option><option value="CIDR">Network (CIDR)</option>
              <option value="URL">URL</option><option value="IMAGE">Container image</option>
            </select></label>
          <label className="col-span-2 text-sm font-medium">Value *
            <input required value={f.value} onChange={(e) => set("value")(e.target.value)} placeholder={placeholder}
              className={inputCls + " mt-1 font-mono"} /></label>
        </div>
        <label className="text-sm font-medium">Name
          <input value={f.name} onChange={(e) => set("name")(e.target.value)} className={inputCls + " mt-1"} /></label>
        {can("assets", "view") && (
          <label className="text-sm font-medium">Asset
            <select value={f.asset_id} onChange={(e) => set("asset_id")(e.target.value)} className={inputCls + " mt-1"}>
              <option value="">— none —</option>
              {(assets.data ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select></label>)}
        <label className="text-sm font-medium">Exposure
          <select value={f.exposure} onChange={(e) => set("exposure")(e.target.value)} className={inputCls + " mt-1"}
            aria-label="Exposure">
            <option value="">Infer from the IP address</option>
            {EXPOSURES.map((x) => <option key={x} value={x}>{EXPOSURE_LABEL[x]}</option>)}
          </select>
          <span className="mt-1 block text-caption font-normal text-txt3">Severity rules use it. Private addresses are taken
            as internal, any other as internet: set it for a NAT'd public service you scan from inside, or for a DMZ.</span>
        </label>
        <label className="text-sm font-medium">Notes
          <input value={f.notes} onChange={(e) => set("notes")(e.target.value)} placeholder="Change ticket, scope letter…"
            className={inputCls + " mt-1"} /></label>
        <label className="flex items-start gap-2 rounded-md border border-warn bg-warn-bg p-3 text-label">
          <input type="checkbox" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} className="mt-0.5"
            data-testid="target-authorised" />
          <span>I confirm this organisation owns this target or has written authorisation to scan it. The approval is
            recorded against my name.</span>
        </label>
        <Err msg={err} />
        <button disabled={!authorised || !f.value.trim() || m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Adding…" : "Approve target"}</button>
      </form>
    </Modal>
  );
}

function TargetsTab() {
  const can = useCan();
  const qc = useQueryClient();
  const targets = useTargets();
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const act = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled?: boolean }) =>
      enabled === undefined ? api.delete(`/vulnerabilities/targets/${id}`) : api.patch(`/vulnerabilities/targets/${id}`, { enabled }),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["vuln-targets"] }); },
    onError: (e: any) => setErr(errText(e, "Could not update the target.")),
  });
  const expo = useMutation({
    mutationFn: ({ id, exposure }: { id: string; exposure: Exposure | null }) =>
      api.patch(`/vulnerabilities/targets/${id}`, { exposure }),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["vuln-targets"] }); },
    onError: (e: any) => setErr(errText(e, "Could not update the exposure.")),
  });
  const approve = can("vulnerabilities", "approve");
  const rows = targets.data ?? [];
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between">
        <p className="text-label text-txt2">Bundled scans can only reach targets on this allow-list. Each was approved by an Admin.</p>
        {approve && <button className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={14} /> Add target</button>}
      </div>
      <Err msg={err} />
      {targets.isLoading ? <Loading /> : rows.length === 0 ? <Empty>No approved targets yet.</Empty> : (
        <Table head={["Name", "Kind", "Value", "Asset", "Exposure", "Approved", "Enabled", ""]}>
          {rows.map((t) => (
            <tr key={t.id}>
              <Td className="font-medium">{t.name}</Td>
              <Td className="text-txt2">{t.kind.toLowerCase()}</Td>
              <Td className="font-mono text-caption">{t.value}</Td>
              <Td className="text-txt2">{t.asset_name ?? "—"}</Td>
              <Td>{approve && t.kind !== "IMAGE" ? (
                <select value={t.exposure ?? ""} aria-label={`Exposure of ${t.name}`} className={cn(inputCls, "w-auto py-1")}
                  title="Used by the severity rules. Inferred: private addresses internal, any other internet."
                  onChange={(e) => expo.mutate({ id: t.id, exposure: (e.target.value || null) as Exposure | null })}>
                  <option value="">Inferred</option>
                  {EXPOSURES.map((x) => <option key={x} value={x}>{EXPOSURE_LABEL[x]}</option>)}
                </select>) : <span className="text-txt2">{t.exposure ? EXPOSURE_LABEL[t.exposure] : "Inferred"}</span>}</Td>
              <Td className="text-caption text-txt3">{t.approved_by_name ?? "—"} · {fmtDate(t.approved_at)}</Td>
              <Td>{approve ? <input type="checkbox" checked={t.enabled} aria-label={`Enable ${t.name}`}
                onChange={(e) => act.mutate({ id: t.id, enabled: e.target.checked })} /> : t.enabled ? "Yes" : "No"}</Td>
              <Td className="text-right">{approve && (
                <button aria-label="Remove target" className="text-txt3 hover:text-bad"
                  onClick={() => { if (confirm(`Remove ${t.value} from the allow-list?`)) act.mutate({ id: t.id }); }}>
                  <Trash2 size={14} /></button>)}</Td>
            </tr>))}
        </Table>)}
      {adding && <AddTargetModal onClose={() => setAdding(false)} />}
    </div>
  );
}

// ─────────────────────────────────────────────────────────── imports tab
function ImportsTab() {
  const can = useCan();
  const qc = useQueryClient();
  const formats = useQuery({ queryKey: ["vuln-formats"], queryFn: () => get<{ key: string; label: string }[]>("/vulnerabilities/imports/formats") });
  const imports = useQuery({ queryKey: ["vuln-scans", "imports"], queryFn: () => get<Scan[]>("/vulnerabilities/imports") });
  const [file, setFile] = useState<File | null>(null);
  const [fmt, setFmt] = useState("auto");
  const [date, setDate] = useState("");
  const [info, setInfo] = useState(true);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append("file", file!);
      fd.append("format", fmt);
      fd.append("include_info", info ? "true" : "false");
      if (date) fd.append("scan_date", date);
      return api.post<{ duplicate: boolean; counts: Scan["counts"] }>("/vulnerabilities/imports", fd).then((r) => r.data);
    },
    onSuccess: (d) => {
      setErr(""); setFile(null);
      setMsg(d.duplicate ? "This exact file was imported before — nothing changed."
        : `Imported: ${d.counts.new ?? 0} new, ${d.counts.seen_again ?? 0} seen again, ${d.counts.reopened ?? 0} reopened, ${d.counts.closed ?? 0} closed as not detected.`);
      invalidateAll(qc);
    },
    onError: (e: any) => { setMsg(""); setErr(errText(e, "Could not import the report.")); },
  });
  return (
    <div className="flex flex-col gap-4">
      {can("vulnerabilities", "add") && (
        <Card>
          <div className="eyebrow mb-2">Import a scanner report</div>
          <form onSubmit={(e) => { e.preventDefault(); if (file) m.mutate(); }} className="flex flex-col gap-3">
            <div className="grid grid-cols-3 gap-3">
              <label className="col-span-3 flex cursor-pointer items-center justify-center gap-2 rounded-md border border-dashed border-bd py-5 text-label text-txt2 hover:border-accent hover:text-accent">
                <FileUp size={16} /> {file ? file.name : "Choose a report (max 25 MB; .gz and .zip accepted)"}
                <input type="file" className="hidden" data-testid="vuln-import-file"
                  onChange={(e) => { setFile(e.target.files?.[0] ?? null); setMsg(""); setErr(""); }} />
              </label>
              <label className="text-sm font-medium">Format
                <select value={fmt} onChange={(e) => setFmt(e.target.value)} className={inputCls + " mt-1"} aria-label="Format">
                  <option value="auto">Detect automatically</option>
                  {(formats.data ?? []).map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}
                </select></label>
              <label className="text-sm font-medium">Scan date
                <input type="date" value={date} onChange={(e) => setDate(e.target.value)} className={inputCls + " mt-1"} /></label>
              <label className="mt-6 flex items-center gap-2 text-label">
                <input type="checkbox" checked={info} onChange={(e) => setInfo(e.target.checked)} /> Include informational</label>
            </div>
            <p className="text-caption text-txt3">Nessus, OpenVAS/Greenbone, Burp, Nmap XML, Nuclei, naabu, Trivy, SARIF, CSV or JSON.
              The file is kept as evidence. Importing the same file twice changes nothing.</p>
            {msg && <div className="flex items-center gap-2 rounded-md bg-ok-bg px-3 py-2 text-label text-ok"><CheckCircle2 size={15} /> {msg}</div>}
            <Err msg={err} />
            <button disabled={!file || m.isPending} className="btn btn-primary self-start disabled:opacity-50">
              <Upload size={14} /> {m.isPending ? "Importing…" : "Import"}</button>
          </form>
        </Card>)}
      <div>
        <div className="eyebrow mb-2">Imported reports</div>
        {imports.isLoading ? <Loading /> : <ScanTable scans={imports.data ?? []} />}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────── SLA tab
function SlaTab() {
  const can = useCan();
  const qc = useQueryClient();
  const pol = useQuery({ queryKey: ["vuln-sla"], queryFn: () => get<{ policies: SlaPolicy[]; warn_days: number }>("/vulnerabilities/sla-policies") });
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: (body: { days?: Record<string, number | null>; reset?: string[] }) =>
      api.put<{ recomputed: number }>("/vulnerabilities/sla-policies", body).then((r) => r.data),
    onSuccess: (d) => { setErr(""); setDraft({}); setMsg(`Saved. ${d.recomputed} due date(s) recalculated.`);
      qc.invalidateQueries({ queryKey: ["vuln-sla"] }); invalidateAll(qc); },
    onError: (e: any) => { setMsg(""); setErr(errText(e, "Could not save the SLA policy.")); },
  });
  const approve = can("vulnerabilities", "approve");
  if (!pol.data) return <Loading />;
  const save = () => {
    const days: Record<string, number | null> = {};
    for (const [k, v] of Object.entries(draft)) days[k] = v.trim() === "" ? null : Number(v);
    m.mutate({ days });
  };
  return (
    <Card>
      <div className="eyebrow mb-2">Remediation SLA</div>
      <p className="mb-3 text-label text-txt2">Days from first detection to fix, per severity. Owners get a bell
        {` ${pol.data.warn_days}`} days before and on the day an SLA is breached.</p>
      <Table head={["Severity", "Days", "Default", ""]}>
        {pol.data.policies.map((p) => (
          <tr key={p.severity}>
            <Td><SevPill s={p.severity} /></Td>
            <Td>{approve ? (
              <input type="number" min={1} max={3650} aria-label={`${p.severity} days`}
                value={draft[p.severity] ?? (p.days == null ? "" : String(p.days))} placeholder="no SLA"
                onChange={(e) => setDraft((d) => ({ ...d, [p.severity]: e.target.value }))} className={cn(inputCls, "w-28")} />
            ) : <span className="tnum">{p.days ?? "No SLA"}</span>}</Td>
            <Td className="text-txt3">{p.default ?? "none"}</Td>
            <Td className="text-right">{p.overridden && approve && (
              <button className="text-label text-txt3 hover:text-accent" onClick={() => m.mutate({ reset: [p.severity] })}>Reset to default</button>)}</Td>
          </tr>))}
      </Table>
      {approve && <button className="btn btn-primary mt-3 disabled:opacity-50" disabled={!Object.keys(draft).length || m.isPending} onClick={save}>
        {m.isPending ? "Saving…" : "Save SLA policy"}</button>}
      {msg && <p className="mt-2 text-label text-ok">{msg}</p>}
      {err && <div className="mt-2"><Err msg={err} /></div>}
    </Card>
  );
}

// ─────────────────────────────────────────────────────────── page
export default function Vulnerabilities() {
  const nav = useNavigate();
  const { id: openId } = useParams();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "register";
  const [kpi, setKpi] = useState(params.get("sla") ? `sla:${params.get("sla")}` : "");
  const summary = useQuery({ queryKey: ["vulnerabilities", "summary"], queryFn: () => get<VulnSummary>("/vulnerabilities/summary") });
  const setTab = (t: Tab) => setParams(t === "register" ? {} : { tab: t });
  return (
    <>
      <PageHead eyebrow="Security" title="Vulnerabilities"
        lead="Every vulnerability from imported scanner reports and bundled scans — deduplicated, owned, on an SLA, and tied back to controls, findings, risks and tasks." />
      <Kpis s={summary.data} active={kpi} onPick={(k) => { setKpi(k); setTab("register"); }} />
      <div className="mb-4 flex gap-1 border-b border-bd">
        {TABS.map((tb) => (
          <button key={tb.key} onClick={() => setTab(tb.key)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
              tab === tb.key ? "border-accent text-ink" : "border-transparent text-txt2")}>{tb.label}</button>))}
      </div>
      {tab === "register" && <RegisterTab kpi={kpi} setKpi={setKpi} />}
      {tab === "scans" && <ScansTab />}
      {tab === "targets" && <TargetsTab />}
      {tab === "imports" && <ImportsTab />}
      {tab === "sla" && <SlaTab />}
      {tab === "rules" && <SeverityRulesTab />}
      {openId && <VulnDrawer id={openId} onClose={() => nav(`/vulnerabilities${tab !== "register" ? `?tab=${tab}` : ""}`)} />}
    </>
  );
}
