import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { ControlPicker } from "../../components/ControlPicker";
import { DataTable, Column } from "../../components/DataTable";
import { Card, cn, Drawer, inputCls, Loading, PageHead, Pill } from "../../lib/ui";
import { OwnerSelect } from "../registers/Registers";
import { SEV_LABEL, SEV_TONE, Severity, fmtDate } from "../../lib/vulnerabilities";

type Source = "audit" | "vulnerability" | "control_test" | "manual" | "vendor";
type FindingStatus = "open" | "remediation" | "closed" | "accepted" | "false_positive";

type Finding = {
  id: string; reference: string | null; title: string; description: string | null;
  recommendation: string | null; kind: string | null; risk_rating: string | null;
  source: Source; control_id: string | null; control_code: string | null;
  owner_person_id: string | null; owner_name: string | null; due_at: string | null;
  status: FindingStatus; closed_at: string | null; overdue: boolean;
  root_cause: string | null; corrective_action: string | null; effectiveness_check: string | null;
  effectiveness_checked_at: string | null; created_at: string;
};
type FindingDetail = Finding & {
  assessments: { id: string; title: string; raised_at: string }[];
  vulnerabilities: { id: string; title: string; severity: Severity; status: string; host: string | null;
    ip_address: string | null; port: number | null;
    /** #95: the scanner's own grade beside the effective one, and who changed it. */
    scanner_severity: Severity; severity_source: "SCANNER" | "RULE" | "MANUAL"; severity_reason: string | null }[];
  risk: { id: string; reference: string | null; title: string } | null;
  control_tests?: { id: string; name: string; last_result: string | null; opened_at: string;
    resolved_at: string | null }[];
  vendor_questionnaires?: { id: string; template_name: string; third_party_id: string; third_party_name: string }[];
};

const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open", remediation: "In remediation", closed: "Closed", accepted: "Accepted", false_positive: "False positive",
};
const STATUS_TONE: Record<FindingStatus, string> = {
  open: "bad", remediation: "warn", closed: "ok", accepted: "na", false_positive: "na",
};
const SOURCE_LABEL: Record<Source, string> = {
  audit: "Audit", vulnerability: "Vulnerability", control_test: "Control test", manual: "Manual",
  // [1.5.0 #34 source]
  // `Source` is declared outside this slot, so the key is spread in rather than typed there.
  ...({ privacy: "Privacy" } as Record<string, string>),
  // [1.5.0 #35 source]
  vendor: "Vendor",
};

function Field({ label, value, onSave, disabled, rows = 3 }: {
  label: string; value: string | null; onSave: (v: string) => void; disabled?: boolean; rows?: number;
}) {
  const [val, setVal] = useState(value ?? "");
  const dirty = val !== (value ?? "");
  return (
    <label className="flex flex-col gap-1 text-sm font-medium">{label}
      <textarea value={val} disabled={disabled} rows={rows} onChange={(e) => setVal(e.target.value)} className={inputCls} />
      {dirty && !disabled && <button type="button" onClick={() => onSave(val)} className="btn self-end">Save</button>}
    </label>
  );
}

function CapaDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const [picking, setPicking] = useState(false);
  const { data: f, isError } = useQuery({ queryKey: ["findings", "detail", id], queryFn: () => get<FindingDetail>(`/findings/${id}`) });
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/findings/${id}`, body),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["findings"] }); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  if (isError) return <Drawer open onClose={onClose} title="Not found"><p className="text-sm text-txt2">This finding does not exist, or it belongs to another organisation.</p></Drawer>;
  if (!f) return <Drawer open onClose={onClose} title="Loading…"><div /></Drawer>;
  const edit = can("audits", "edit");
  return (
    <Drawer open onClose={onClose} sub={`${f.reference ?? "FINDING"} · ${SOURCE_LABEL[f.source].toUpperCase()}`} title={f.title}>
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={STATUS_TONE[f.status]}>{STATUS_LABEL[f.status]}</Pill>
        {f.risk_rating && <Pill tone={f.risk_rating}>{f.risk_rating}</Pill>}
        {f.overdue && <Pill tone="overdue">Overdue</Pill>}
      </div>
      <Card>
        <div className="eyebrow mb-2">Ownership</div>
        <div className="grid grid-cols-3 gap-3">
          <label className="text-sm font-medium">Status
            <select disabled={!edit} value={f.status} onChange={(e) => patch.mutate({ status: e.target.value })}
              className={inputCls + " mt-1"} aria-label="Finding status">
              {(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
            </select></label>
          <label className="text-sm font-medium">Owner
            {edit ? <OwnerSelect value={f.owner_person_id ?? ""} label="Finding owner"
              onChange={(v) => patch.mutate({ owner_person_id: v || null })} />
              : <div className="mt-1 text-label">{f.owner_name ?? "—"}</div>}</label>
          <label className="text-sm font-medium">Due
            <input type="date" disabled={!edit} value={f.due_at ? f.due_at.slice(0, 10) : ""} aria-label="Due date"
              onChange={(e) => patch.mutate({ due_at: e.target.value || null })} className={inputCls + " mt-1"} /></label>
        </div>
        <div className="mt-3 flex items-center gap-2 text-label">
          <span className="w-20 text-txt3">Control</span>
          {f.control_id ? <Link to={`/controls/view/${f.control_id}`} className="font-mono font-semibold text-accent hover:underline">{f.control_code}</Link>
            : <span className="text-txt3">None</span>}
          {edit && !picking && <button className="text-label text-txt3 hover:text-accent" onClick={() => setPicking(true)}>
            {f.control_id ? "Change" : "Map to a control"}</button>}
          {edit && f.control_id && !picking && <button className="text-label text-txt3 hover:text-bad"
            onClick={() => patch.mutate({ control_id: null })}>Clear</button>}
        </div>
        {picking && <div className="mt-2"><ControlPicker onClose={() => setPicking(false)}
          onPick={(c) => { setPicking(false); patch.mutate({ control_id: c.id }); }} /></div>}
        {err && <div className="mt-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      </Card>
      {(f.description || f.recommendation) && (
        <Card>
          {f.description && <><div className="eyebrow mb-1">Description</div>
            <p className="whitespace-pre-wrap text-label text-txt2">{f.description}</p></>}
          {f.recommendation && <><div className="eyebrow mb-1 mt-3">Recommendation</div>
            <p className="whitespace-pre-wrap text-label text-txt2">{f.recommendation}</p></>}
        </Card>)}
      <Card>
        <div className="eyebrow mb-2">Corrective & preventive action (CAPA)</div>
        <div className="flex flex-col gap-3" key={f.id}>
          <Field label="Root cause" value={f.root_cause} disabled={!edit} onSave={(v) => patch.mutate({ root_cause: v })} />
          <Field label="Corrective action" value={f.corrective_action} disabled={!edit} onSave={(v) => patch.mutate({ corrective_action: v })} />
          <Field label="Effectiveness check" value={f.effectiveness_check} disabled={!edit} rows={2}
            onSave={(v) => patch.mutate({ effectiveness_check: v })} />
          {f.effectiveness_checked_at && <p className="text-caption text-txt3">Effectiveness checked {fmtDate(f.effectiveness_checked_at)}</p>}
        </div>
      </Card>
      {(f.assessments.length > 0 || f.vulnerabilities.length > 0 || f.risk || (f.control_tests ?? []).length > 0
        || (f.vendor_questionnaires ?? []).length > 0) && (
        <Card>
          <div className="eyebrow mb-2">Raised from</div>
          <div className="flex flex-col">
            {f.assessments.map((a) => (
              <Link key={a.id} to={`/audits/${a.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                <span className="w-24 text-caption text-txt3">Audit</span><span className="flex-1 truncate">{a.title}</span>
                <span className="text-caption text-txt3">{fmtDate(a.raised_at)}</span></Link>))}
            {f.vulnerabilities.map((v) => (
              <Link key={v.id} to={`/vulnerabilities/view/${v.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                <span className="w-24 text-caption text-txt3">Vulnerability</span><span className="flex-1 truncate">{v.title}</span>
                <span className="font-mono text-caption text-txt3">{v.host ?? v.ip_address}{v.port != null ? `:${v.port}` : ""}</span>
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap"
                  title={v.severity_source === "SCANNER" ? undefined : v.severity_reason ?? undefined}>
                  <Pill tone={SEV_TONE[v.severity]}>{SEV_LABEL[v.severity]}</Pill>
                  {v.scanner_severity && v.scanner_severity !== v.severity &&
                    <span className="text-caption text-txt3">scanner: {SEV_LABEL[v.scanner_severity]}</span>}
                </span></Link>))}
            {(f.control_tests ?? []).map((t) => (
              <Link key={t.id} to={`/control-tests/${t.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                <span className="w-24 text-caption text-txt3">Control test</span><span className="flex-1 truncate">{t.name}</span>
                <span className="text-caption text-txt3">{t.resolved_at ? `passing since ${fmtDate(t.resolved_at)}` : "still failing"}</span></Link>))}
            {(f.vendor_questionnaires ?? []).map((q) => (
              <Link key={q.id} to={`/third-parties/questionnaires/${q.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                <span className="w-24 text-caption text-txt3">Vendor</span><span className="flex-1 truncate">{q.third_party_name}</span>
                <span className="text-caption text-txt3">{q.template_name}</span></Link>))}
            {f.risk && (
              <Link to={`/risks/view/${f.risk.id}`} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                <span className="w-24 text-caption text-txt3">Risk</span><span className="flex-1 truncate">{f.risk.reference ? `${f.risk.reference} · ` : ""}{f.risk.title}</span></Link>)}
          </div>
        </Card>)}
    </Drawer>
  );
}

export default function Findings() {
  const can = useCan();
  const nav = useNavigate();
  const { id: openId } = useParams();
  const [status, setStatus] = useState("active");
  const [source, setSource] = useState("");
  const [owner, setOwner] = useState("");
  const [overdue, setOverdue] = useState(false);
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<{ id: string; full_name: string }[]>("/people"),
    enabled: can("people", "view") });
  const qs = useMemo(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (source) p.set("source", source);
    if (owner) p.set("owner", owner);
    if (overdue) p.set("overdue", "true");
    if (q) p.set("q", q);
    return p.toString();
  }, [status, source, owner, overdue, q]);
  const list = useQuery({ queryKey: ["findings", "list", qs], queryFn: () => get<Finding[]>(`/findings${qs ? `?${qs}` : ""}`),
    placeholderData: keepPreviousData });
  const columns: Column<Finding>[] = [
    { key: "ref", label: "Reference", sortValue: (f) => f.reference, render: (f) => <span className="font-mono text-txt2">{f.reference ?? "—"}</span> },
    { key: "title", label: "Title", sortValue: (f) => f.title.toLowerCase(), render: (f) => <span className="font-medium">{f.title}</span> },
    { key: "source", label: "Source", sortValue: (f) => f.source, render: (f) => <span className="text-txt2">{SOURCE_LABEL[f.source]}</span> },
    { key: "control", label: "Control", sortValue: (f) => f.control_code, render: (f) => <span className="font-mono text-txt2">{f.control_code ?? "—"}</span> },
    { key: "owner", label: "Owner", sortValue: (f) => f.owner_name, render: (f) => <span className="text-txt2">{f.owner_name ?? "—"}</span> },
    { key: "due", label: "Due", sortValue: (f) => f.due_at ?? "9999",
      render: (f) => <span className={cn("tnum", f.overdue ? "font-medium text-bad" : "text-txt2")}>{fmtDate(f.due_at)}</span> },
    { key: "status", label: "Status", sortValue: (f) => f.status, render: (f) => <Pill tone={STATUS_TONE[f.status]}>{STATUS_LABEL[f.status]}</Pill> },
  ];
  const filtered = !!(source || owner || overdue || q || status !== "active");
  const sel = "w-auto min-w-[9rem]";
  return (
    <>
      <PageHead eyebrow="Compliance" title="Findings"
        lead="Every finding in the organisation — raised in an audit, from a vulnerability, or by hand — with its owner, due date and corrective action." />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status" className={cn(inputCls, sel, status !== "active" && "border-accent")}>
          <option value="active">Status: still open</option>
          <option value="">Status: any</option>
          {(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Source" className={cn(inputCls, sel, source && "border-accent")}>
          <option value="">Source: any</option>
          {(Object.keys(SOURCE_LABEL) as Source[]).map((s) => <option key={s} value={s}>{SOURCE_LABEL[s]}</option>)}
        </select>
        {can("people", "view") && (
          <select value={owner} onChange={(e) => setOwner(e.target.value)} aria-label="Owner" className={cn(inputCls, sel, owner && "border-accent")}>
            <option value="">Owner: any</option>
            <option value="none">Unassigned</option>
            {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
          </select>)}
        <label className="flex items-center gap-2 text-label">
          <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> Overdue only</label>
        {filtered && <button onClick={() => { setStatus("active"); setSource(""); setOwner(""); setOverdue(false); }}
          className="text-label text-txt3 hover:text-accent">Clear filters</button>}
      </div>
      {list.isLoading ? <Loading /> : (
        <DataTable rows={list.data ?? []} getId={(f) => f.id} columns={columns}
          onSearch={setQ} searchPlaceholder="Search reference or title…"
          onRowClick={(f) => nav(`/findings/view/${f.id}`)}
          emptyMessage="No findings. Raise one from an audit or from a vulnerability."
          noMatchMessage="Nothing matches these filters." />)}
      {openId && <CapaDrawer id={openId} onClose={() => nav("/findings")} />}
    </>
  );
}
