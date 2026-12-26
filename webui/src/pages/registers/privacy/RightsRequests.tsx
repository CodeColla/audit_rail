import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Plus, Settings2 } from "lucide-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { DataTable, Column } from "../../../components/DataTable";
import { Drawer, inputCls, Loading, Modal, Pill } from "../../../lib/ui";
import {
  Activity, OPEN_STATUSES, OUTCOMES, OUTCOME_LABEL, PrivacySummary, REGIME_LABEL, REGIMES, RR_STATUS_LABEL, Regime,
  RightsRequest, RightsRequestDetail, fmtDate,
} from "../../../lib/privacy";
import { LookupSelect, OwnerSelect } from "../Registers";
import { DeadlinePoliciesModal, DueCell, ErrorNote, Facts, Field, RegimePill, ReportMenu } from "./shared";

const today = () => new Date().toISOString().slice(0, 10);

function useRefresh() {
  const qc = useQueryClient();
  return () => { qc.invalidateQueries({ queryKey: ["privacy"] }); qc.invalidateQueries({ queryKey: ["dashboard"] }); };
}

function NewRequestModal({ onClose }: { onClose: () => void }) {
  const refresh = useRefresh();
  const nav = useNavigate();
  const acts = useQuery({ queryKey: ["privacy", "activities", ""], queryFn: () => get<Activity[]>("/privacy/processing-activities") });
  const [f, setF] = useState({ regime: "GDPR" as Regime, request_type: "", channel: "", requester_name: "", requester_email: "",
    requester_phone: "", requester_reference: "", on_behalf_of: "", received_at: today(), assignee_person_id: "",
    processing_activity_id: "" });
  const [err, setErr] = useState("");
  const set = (p: Partial<typeof f>) => setF((x) => ({ ...x, ...p }));
  const preview = useQuery({ queryKey: ["privacy", "due-preview", f.regime, f.received_at], enabled: !!f.received_at,
    queryFn: () => get<{ due_at: string; latest_extension: string; due_days: number }>(
      `/privacy/rights-requests/due-preview?regime=${f.regime}&received_at=${f.received_at}`) });
  const m = useMutation({
    mutationFn: () => {
      const n = (v: string) => (v.trim() === "" ? null : v.trim());
      return api.post<{ id: string }>("/privacy/rights-requests", {
        regime: f.regime, request_type: f.request_type.trim(), channel: n(f.channel), requester_name: f.requester_name.trim(),
        requester_email: n(f.requester_email), requester_phone: n(f.requester_phone), requester_reference: n(f.requester_reference),
        on_behalf_of: n(f.on_behalf_of), received_at: n(f.received_at), assignee_person_id: n(f.assignee_person_id),
        processing_activity_id: n(f.processing_activity_id),
      }).then((r) => r.data);
    },
    onSuccess: (r) => { refresh(); onClose(); nav(`/data/requests/view/${r.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title="Log a rights request" size="lg">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="grid grid-cols-2 gap-3">
        <Field label="Regime">
          <select value={f.regime} onChange={(e) => set({ regime: e.target.value as Regime })} className={inputCls + " mt-1"}>
            {REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
          </select>
        </Field>
        <Field label="Received on"><input type="date" max={today()} value={f.received_at} onChange={(e) => set({ received_at: e.target.value })}
          className={inputCls + " mt-1"} required /></Field>
        <Field label="Request type"><LookupSelect kind="rights_request_type" value={f.request_type} onChange={(v) => set({ request_type: v })} /></Field>
        <Field label="Channel"><LookupSelect kind="rights_request_channel" value={f.channel} onChange={(v) => set({ channel: v })} /></Field>
        <Field label="Requester name"><input value={f.requester_name} onChange={(e) => set({ requester_name: e.target.value })}
          className={inputCls + " mt-1"} required /></Field>
        <Field label="Requester email"><input type="email" value={f.requester_email} onChange={(e) => set({ requester_email: e.target.value })}
          className={inputCls + " mt-1"} /></Field>
        <Field label="Phone"><input value={f.requester_phone} onChange={(e) => set({ requester_phone: e.target.value })} className={inputCls + " mt-1"} /></Field>
        <Field label="Customer / account ref"><input value={f.requester_reference} onChange={(e) => set({ requester_reference: e.target.value })}
          className={inputCls + " mt-1"} /></Field>
        <Field label="On behalf of (guardian, agent…)" wide><input value={f.on_behalf_of} onChange={(e) => set({ on_behalf_of: e.target.value })}
          className={inputCls + " mt-1"} /></Field>
        <Field label="Assignee"><OwnerSelect value={f.assignee_person_id} onChange={(v) => set({ assignee_person_id: v })} label="Assignee" /></Field>
        <Field label="Processing activity">
          <select value={f.processing_activity_id} onChange={(e) => set({ processing_activity_id: e.target.value })} className={inputCls + " mt-1"}>
            <option value="">— none —</option>
            {(acts.data ?? []).map((a) => <option key={a.id} value={a.id}>{a.reference} {a.name}</option>)}
          </select>
        </Field>
        <div className="col-span-2 rounded-md bg-canvas px-3 py-2 text-label text-txt2" data-testid="due-preview">
          {preview.data ? <>Due <b>{preview.data.due_at}</b> ({preview.data.due_days} days)
            {preview.data.latest_extension !== preview.data.due_at ? <>; can be extended to {preview.data.latest_extension}</> : <>; no extension allowed</>}</>
            : "Pick a received date to see the deadline."}
        </div>
        <div className="col-span-2"><ErrorNote msg={err} /></div>
        <div className="col-span-2 flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button type="submit" disabled={m.isPending || !f.request_type || !f.requester_name.trim()} className="btn btn-primary">
            {m.isPending ? "Saving…" : "Log request"}</button>
        </div>
      </form>
    </Modal>
  );
}

function RequestDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const refresh = useRefresh();
  const { data: r, isLoading, error } = useQuery({ queryKey: ["privacy", "request", id],
    queryFn: () => get<RightsRequestDetail>(`/privacy/rights-requests/${id}`) });
  const evidence = useQuery({ queryKey: ["evidence", ""], enabled: can("privacy", "edit") && can("evidence", "view"),
    queryFn: () => get<{ id: string; title: string }[]>("/evidence") });
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [panel, setPanel] = useState<"" | "extend" | "complete" | "reject">("");
  const [ext, setExt] = useState({ date: "", reason: "" });
  const [done, setDone] = useState({ outcome: "FULFILLED", notes: "", reason: "" });
  useEffect(() => { setPanel(""); setErr(""); }, [id]);
  const act = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => { setErr(""); setPanel(""); setNote(""); refresh(); },
    onError: (e) => setErr(errText(e)),
  });
  const del = useMutation({
    mutationFn: () => api.delete(`/privacy/rights-requests/${id}`),
    onSuccess: () => { refresh(); onClose(); },
    onError: (e) => setErr(errText(e)),
  });
  const open = !!r && OPEN_STATUSES.includes(r.status);
  const edit = can("privacy", "edit") && open;
  return (
    <Drawer open onClose={onClose} title={r ? r.request_type : "Rights request"} sub={r?.reference}>
      {isLoading ? <Loading /> : error || !r ? <ErrorNote msg={errText(error, "Not found.")} /> : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <RegimePill regime={r.regime} /><Pill tone={r.status.toLowerCase()}>{RR_STATUS_LABEL[r.status]}</Pill><DueCell r={r} />
          </div>
          <ErrorNote msg={err} />
          <Facts rows={[
            ["Requester", r.requester_name], ["Email", r.requester_email], ["Phone", r.requester_phone],
            ["Account ref", r.requester_reference], ["On behalf of", r.on_behalf_of], ["Channel", r.channel],
            ["Received", fmtDate(r.received_at)], ["Due", fmtDate(r.due_at)],
            ["Extended to", r.extended_due_at ? `${fmtDate(r.extended_due_at)} — ${r.extension_reason}` : null],
            ["Identity verified", r.identity_verified_at ? fmtDate(r.identity_verified_at) : "Not yet"],
            ["Activity", r.processing_activity_id ? <Link className="hover:text-accent" to={`/data/processing/view/${r.processing_activity_id}`}>
              {r.activity_reference} {r.activity_name}</Link> : null],
            ["Outcome", r.outcome ? `${OUTCOME_LABEL[r.outcome]}${r.outcome_notes ? ` — ${r.outcome_notes}` : ""}` : r.rejection_reason ? `Rejected — ${r.rejection_reason}` : null],
            ["Closed", r.completed_at ? fmtDate(r.completed_at) : null],
          ]} />
          {edit && (
            <div className="grid grid-cols-2 gap-3">
              <Field label="Status">
                <select value={r.status} disabled={r.status === "EXTENDED"} className={inputCls + " mt-1"}
                  onChange={(e) => act.mutate(() => api.patch(`/privacy/rights-requests/${id}`, { status: e.target.value }))}>
                  <option value="OPEN">Open</option><option value="IN_PROGRESS">In progress</option>
                  {r.status === "EXTENDED" && <option value="EXTENDED">Extended</option>}
                </select>
              </Field>
              <Field label="Assignee"><OwnerSelect value={r.assignee_person_id ?? ""} label="Assignee"
                onChange={(v) => act.mutate(() => api.patch(`/privacy/rights-requests/${id}`, { assignee_person_id: v || null }))} /></Field>
              {!r.identity_verified_at && <button className="btn col-span-2" onClick={() => act.mutate(() =>
                api.patch(`/privacy/rights-requests/${id}`, { identity_verified_at: today() }))}>Mark identity verified today</button>}
            </div>
          )}
          {edit && (
            <div className="flex flex-wrap gap-2">
              {r.latest_extension && r.latest_extension > r.due_at.slice(0, 10) &&
                <button className="btn" onClick={() => setPanel("extend")}>Extend…</button>}
              <button className="btn btn-primary" onClick={() => setPanel("complete")}>Complete…</button>
              <button className="btn" onClick={() => setPanel("reject")}>Reject…</button>
            </div>
          )}
          {panel === "extend" && (
            <div className="flex flex-col gap-2 rounded-lg border border-bd p-3">
              <Field label={`New due date (latest ${r.latest_extension})`}><input type="date" min={r.due_at.slice(0, 10)} max={r.latest_extension ?? undefined}
                value={ext.date} onChange={(e) => setExt({ ...ext, date: e.target.value })} className={inputCls + " mt-1"} /></Field>
              <Field label="Reason (told to the requester)"><input value={ext.reason} onChange={(e) => setExt({ ...ext, reason: e.target.value })}
                className={inputCls + " mt-1"} /></Field>
              <button className="btn btn-primary self-end" disabled={!ext.date || !ext.reason.trim()} onClick={() => act.mutate(() =>
                api.post(`/privacy/rights-requests/${id}/extend`, { extended_due_at: ext.date, reason: ext.reason.trim() }))}>Extend</button>
            </div>
          )}
          {panel === "complete" && (
            <div className="flex flex-col gap-2 rounded-lg border border-bd p-3">
              <Field label="Outcome"><select value={done.outcome} onChange={(e) => setDone({ ...done, outcome: e.target.value })} className={inputCls + " mt-1"}>
                {OUTCOMES.map((o) => <option key={o} value={o}>{OUTCOME_LABEL[o]}</option>)}</select></Field>
              <Field label="What was provided"><textarea rows={2} value={done.notes} onChange={(e) => setDone({ ...done, notes: e.target.value })}
                className={inputCls + " mt-1"} /></Field>
              <button className="btn btn-primary self-end" onClick={() => act.mutate(() => api.post(`/privacy/rights-requests/${id}/complete`,
                { outcome: done.outcome, outcome_notes: done.notes.trim() || null }))}>Complete</button>
            </div>
          )}
          {panel === "reject" && (
            <div className="flex flex-col gap-2 rounded-lg border border-bd p-3">
              <Field label="Reason"><textarea rows={2} value={done.reason} onChange={(e) => setDone({ ...done, reason: e.target.value })}
                className={inputCls + " mt-1"} /></Field>
              <button className="btn self-end text-bad" disabled={!done.reason.trim()} onClick={() => act.mutate(() =>
                api.post(`/privacy/rights-requests/${id}/reject`, { reason: done.reason.trim() }))}>Reject</button>
            </div>
          )}
          <div>
            <div className="eyebrow mb-1">Evidence of the response</div>
            {r.evidence.length === 0 && <div className="text-label text-txt3">None linked.</div>}
            {r.evidence.map((e) => (
              <div key={e.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0">
                <span className="flex-1 truncate">{e.title}</span>
                {can("privacy", "edit") && <button className="text-caption text-bad" onClick={() =>
                  act.mutate(() => api.delete(`/privacy/rights-requests/${id}/evidence/${e.id}`))}>Remove</button>}
              </div>
            ))}
            {can("privacy", "edit") && evidence.data && (
              <select value="" aria-label="Link evidence" className={inputCls + " mt-1"}
                onChange={(e) => { const v = e.target.value; if (v) act.mutate(() => api.post(`/privacy/rights-requests/${id}/evidence`, { evidence_id: v })); }}>
                <option value="">Link evidence…</option>
                {evidence.data.filter((x) => !r.evidence.some((e) => e.id === x.id)).map((x) => <option key={x.id} value={x.id}>{x.title}</option>)}
              </select>
            )}
          </div>
          <div>
            <div className="eyebrow mb-1">Timeline</div>
            {r.timeline.map((t) => (
              <div key={t.id} className="border-t border-bd py-1.5 text-label first:border-t-0">
                <span className="text-txt3">{t.created_at.slice(0, 16).replace("T", " ")} · {t.actor_name ?? "system"}</span>
                <div className="text-sm">{t.kind === "STATUS" ? `Status → ${RR_STATUS_LABEL[t.to_status as keyof typeof RR_STATUS_LABEL] ?? t.to_status}` :
                  t.kind === "CREATED" ? "Logged" : t.kind === "EXTENDED" ? `Extended: ${t.body ?? ""}` : t.body ?? t.kind.toLowerCase()}</div>
              </div>
            ))}
            {can("privacy", "edit") && (
              <form className="mt-1 flex gap-2" onSubmit={(e) => { e.preventDefault();
                if (note.trim()) act.mutate(() => api.post(`/privacy/rights-requests/${id}/notes`, { body: note.trim() })); }}>
                <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note" aria-label="Add a note" className={inputCls} />
                <button className="btn" type="submit" disabled={!note.trim()}>Add</button>
              </form>
            )}
          </div>
          {can("privacy", "delete") && <button className="btn self-start text-bad" onClick={() => {
            if (confirm(`Delete ${r.reference}? Its timeline goes with it.`)) del.mutate();
          }}>Delete request</button>}
        </>
      )}
    </Drawer>
  );
}

const VIEWS = [
  { id: "active", label: "Open" }, { id: "overdue", label: "Overdue" }, { id: "due7", label: "Due in 7 days" },
  { id: "closed", label: "Closed" }, { id: "all", label: "All" },
];

export default function RightsRequests() {
  const can = useCan();
  const nav = useNavigate();
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const [policies, setPolicies] = useState(false);
  const view = params.get("view") ?? "active";
  const regime = params.get("regime") ?? "";
  const qs = new URLSearchParams({
    ...(q ? { q } : {}), ...(regime ? { regime } : {}),
    ...(view === "active" || view === "due7" ? { status: "active" } : view === "closed" ? { status: "closed" } : {}),
    ...(view === "overdue" ? { overdue: "true" } : {}), ...(view === "due7" ? { due_within: "7" } : {}),
  }).toString();
  const { data, isLoading } = useQuery({ queryKey: ["privacy", "requests", qs], placeholderData: keepPreviousData,
    queryFn: () => get<RightsRequest[]>(`/privacy/rights-requests?${qs}`) });
  const summary = useQuery({ queryKey: ["privacy", "summary"], queryFn: () => get<PrivacySummary>("/privacy/summary") });
  const setFilter = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next, { replace: true });
  };
  const columns: Column<RightsRequest>[] = [
    { key: "ref", label: "Ref", sortValue: (r) => r.reference, render: (r) => <span className="font-mono text-caption">{r.reference}</span> },
    { key: "type", label: "Request", sortValue: (r) => r.request_type, render: (r) => <span className="font-medium">{r.request_type}</span> },
    { key: "who", label: "Requester", sortValue: (r) => r.requester_name.toLowerCase(), render: (r) => <span className="text-txt2">{r.requester_name}</span> },
    { key: "regime", label: "Regime", sortValue: (r) => r.regime, render: (r) => <RegimePill regime={r.regime} /> },
    { key: "received", label: "Received", sortValue: (r) => r.received_at, render: (r) => <span className="tnum text-txt2">{fmtDate(r.received_at)}</span> },
    { key: "due", label: "Due", sortValue: (r) => r.effective_due, render: (r) => <span className="tnum">{r.effective_due}</span> },
    { key: "left", label: "Deadline", sortValue: (r) => r.days_left ?? 9999, render: (r) => <DueCell r={r} /> },
    { key: "assignee", label: "Assignee", sortValue: (r) => r.assignee_name, render: (r) => <span className="text-txt2">{r.assignee_name ?? "—"}</span> },
    { key: "status", label: "Status", sortValue: (r) => r.status, render: (r) => <Pill tone={r.status.toLowerCase()}>{RR_STATUS_LABEL[r.status]}</Pill> },
  ];
  const t = summary.data?.requests_total;
  return (
    <>
      {t && (
        <div className="mb-4 grid grid-cols-3 gap-3">
          {[["Open", t.open, "active", ""], ["Overdue", t.overdue, "overdue", "text-bad"], ["Due in 7 days", t.due_7d, "due7", "text-warn"]].map(([label, n, v, tone]) => (
            <button key={String(v)} onClick={() => setFilter("view", String(v) === "active" ? "" : String(v))}
              className="card p-3 text-left transition-colors hover:border-accent">
              <div className="eyebrow">{label}</div>
              <div className={"mt-1 text-title font-semibold tnum " + (Number(n) > 0 ? tone : "text-txt3")}>{n}</div>
            </button>
          ))}
        </div>
      )}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div role="tablist" className="flex gap-1">
          {VIEWS.map((v) => (
            <button key={v.id} role="tab" aria-selected={view === v.id} onClick={() => setFilter("view", v.id === "active" ? "" : v.id)}
              className={"rounded-md px-2.5 py-1.5 text-sm " + (view === v.id ? "bg-ink text-white" : "text-txt2 hover:bg-canvas")}>{v.label}</button>
          ))}
        </div>
        <select value={regime} onChange={(e) => setFilter("regime", e.target.value)} aria-label="Filter by regime"
          className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-sm">
          <option value="">All regimes</option>{REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
        </select>
        <div className="ml-auto flex gap-2">
          <button className="btn" onClick={() => setPolicies(true)}><Settings2 size={15} /> Deadlines</button>
          <ReportMenu base="/privacy/rights-requests/report" label="SLA report" filename="rights-requests-sla" dates />
          {can("privacy", "add") && <button className="btn btn-primary" onClick={() => setAdding(true)}>
            <Plus size={15} strokeWidth={2.4} /> Log request</button>}
        </div>
      </div>
      {isLoading ? <Loading /> : (
        <DataTable rows={data ?? []} getId={(r) => r.id} columns={columns} onSearch={setQ}
          searchPlaceholder="Search reference, requester, type…" onRowClick={(r) => nav(`/data/requests/view/${r.id}?${params}`)}
          emptyMessage={view === "active" ? "No open rights requests." : "Nothing here."} noMatchMessage="No requests match." />
      )}
      {adding && <NewRequestModal onClose={() => setAdding(false)} />}
      {policies && <DeadlinePoliciesModal onClose={() => setPolicies(false)} />}
      {id && <RequestDrawer id={id} onClose={() => nav(`/data/requests?${params}`)} />}
    </>
  );
}
