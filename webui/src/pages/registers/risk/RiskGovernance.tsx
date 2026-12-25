import { FormEvent, useState } from "react";
import { Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, cn, inputCls, Modal, Pill } from "../../../lib/ui";
import { APPROVAL_TONE, day, titleCase, useMethodology, when } from "./shared";

type Action = {
  id: string; title: string; description: string | null; owner_person_id: string | null;
  owner_name: string | null; due_at: string | null; status: string; completed_at: string | null;
  completion_note: string | null; evidence_id: string | null; is_overdue: boolean;
};
type Snapshot = Record<string, number | string | null>;
type Review = {
  id: string; reviewed_at: string; reviewer_name: string | null; outcome: string; notes: string | null;
  next_review_at: string | null; inherent_score: number | null; inherent_band: string | null;
  residual_score: number | null; residual_band: string | null; treatment: string | null;
  status: string | null; approval_status: string | null;
  before_scores: Snapshot; actions_snapshot: { id: string; title: string; status: string; due_at: string | null; is_overdue?: boolean }[];
};
type ApprovalEvent = { id: string; action: string; from_status: string | null; to_status: string | null;
  actor_name: string | null; comment: string | null; created_at: string };
type Approvals = {
  approval_status: string; submitted_at: string | null; submitted_by_name: string | null;
  approved_at: string | null; approved_by_name: string | null; approval_comment: string | null;
  events: ApprovalEvent[];
};
type HistoryRow = { id: string; action: string; actor_name: string | null; created_at: string; detail: any };
type RiskLite = {
  id: string; approval_status: string; status: string; treatment: string | null;
  inherent_likelihood: number | null; inherent_impact: number | null;
  residual_likelihood: number | null; residual_impact: number | null;
  next_review_at: string | null; last_reviewed_at: string | null; review_frequency_months: number | null;
};
type Person = { id: string; full_name: string; effective_state: string };

const ACTION_STATUSES = ["PLANNED", "IN_PROGRESS", "DONE", "CANCELLED"];
const ACTION_TONE: Record<string, string> = { PLANNED: "na", IN_PROGRESS: "info", DONE: "ok", CANCELLED: "na" };
const OUTCOMES = ["NO_CHANGE", "RESCORED", "ESCALATED", "CLOSED"];
const TREATMENTS = ["MITIGATED", "ACCEPTED", "AVOIDED", "TRANSFERRED", "PENDING"];

const HISTORY_LABEL: Record<string, string> = {
  "risk.created": "Created", "risk.updated": "Edited", "risk.deleted": "Deleted",
  "risk.reviewed": "Reviewed", "risk.submitted": "Submitted for approval", "risk.approved": "Approved",
  "risk.accepted": "Accepted", "risk.returned": "Returned to draft", "risk.approval_reset": "Approval reset",
  "risk.link_added": "Link added", "risk.link_removed": "Link removed",
  "risk.evidence_attached": "Evidence attached", "risk.evidence_detached": "Evidence detached",
  "risk.treatment_action.created": "Treatment action added",
  "risk.treatment_action.updated": "Treatment action changed",
  "risk.treatment_action.deleted": "Treatment action deleted",
};
const show = (v: unknown) => (v == null || v === "" ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v));
const fieldName = (k: string) => k.replace(/_person_id$/, "").replace(/_/g, " ");

function usePeople() {
  return useQuery({ queryKey: ["people"], queryFn: () => get<Person[]>("/people") });
}

function PersonSelect({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  const people = usePeople();
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className={inputCls + " mt-1"}>
      <option value="">— unassigned —</option>
      {(people.data ?? []).filter((p) => p.effective_state === "ACTIVE" || p.id === value)
        .map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
    </select>
  );
}

function ErrorLine({ text }: { text: string }) {
  return text ? <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{text}</div> : null;
}

// ─────────────────────────────────────────────────────────── approval

function DecisionModal({ riskId, decision, onClose }: { riskId: string; decision: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`/risks/${riskId}/decision`, { decision, comment: comment || null }),
    onSuccess: () => { invalidateRisk(qc, riskId); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not record the decision.")),
  });
  const verb = { APPROVED: "Approve", ACCEPTED: "Accept", RETURNED: "Return" }[decision] ?? decision;
  const needs = decision === "RETURNED";
  return (
    <Modal open onClose={onClose} title={`${verb} this risk`}>
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">
          {decision === "APPROVED" && "Approving signs off the assessment: the scores, treatment and owner as they stand."}
          {decision === "ACCEPTED" && "Accepting records that the organisation tolerates this risk at its current level."}
          {decision === "RETURNED" && "Returning sends the risk back to draft. Say what needs to change."}
        </p>
        <label className="text-sm font-medium">Comment{needs && " *"}
          <textarea value={comment} onChange={(e) => setComment(e.target.value)} required={needs}
            className={cn(inputCls, "mt-1 min-h-[72px]")} /></label>
        <ErrorLine text={err} />
        <button disabled={m.isPending || (needs && !comment.trim())} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : verb}</button>
      </form>
    </Modal>
  );
}

function ApprovalCard({ risk }: { risk: RiskLite }) {
  const can = useCan();
  const qc = useQueryClient();
  const [deciding, setDeciding] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["risk", risk.id, "approvals"], queryFn: () => get<Approvals>(`/risks/${risk.id}/approvals`) });
  const submit = useMutation({
    mutationFn: () => api.post(`/risks/${risk.id}/submit`, {}),
    onSuccess: () => { setErr(""); invalidateRisk(qc, risk.id); },
    onError: (e: any) => setErr(errText(e, "Could not submit.")),
  });
  const a = q.data;
  const status = risk.approval_status;
  return (
    <Card className={cn(status === "SUBMITTED" && "border-info")}>
      <div className="flex flex-wrap items-center gap-2">
        <div className="eyebrow">Approval</div>
        <Pill tone={APPROVAL_TONE[status]}>{titleCase(status)}</Pill>
        <div className="ml-auto flex gap-2">
          {status === "DRAFT" && can("risks", "edit") && (
            <button onClick={() => submit.mutate()} disabled={submit.isPending} className="btn disabled:opacity-50">
              {submit.isPending ? "Submitting…" : "Submit for approval"}</button>)}
          {status === "SUBMITTED" && can("risks", "approve") && (
            <>
              <button onClick={() => setDeciding("APPROVED")} className="btn btn-primary">Approve</button>
              <button onClick={() => setDeciding("ACCEPTED")} className="btn">Accept</button>
              <button onClick={() => setDeciding("RETURNED")} className="btn">Return</button>
            </>)}
        </div>
      </div>
      {a && (
        <div className="mt-2 flex flex-col gap-0.5 text-label text-txt2">
          {a.submitted_at && <div>Submitted {when(a.submitted_at)} by <b>{a.submitted_by_name ?? "—"}</b></div>}
          {a.approved_at && <div>{titleCase(status)} {when(a.approved_at)} by <b>{a.approved_by_name ?? "—"}</b></div>}
          {a.approval_comment && <div className="italic">“{a.approval_comment}”</div>}
          {status === "DRAFT" && !a.events.length && <div className="text-txt3">Not yet submitted. A draft has not been signed off by anyone.</div>}
          {status === "SUBMITTED" && can("risks", "approve") && <div className="text-txt3">Approvers cannot approve or accept a risk they submitted themselves (the Super Admin is the one exception).</div>}
        </div>)}
      <ErrorLine text={err} />
      {a && a.events.length > 0 && (
        <details className="mt-2 text-label">
          <summary className="cursor-pointer text-txt2">Approval trail · {a.events.length}</summary>
          <ol className="mt-1.5 flex flex-col gap-1 border-l border-bd pl-3">
            {a.events.map((e) => (
              <li key={e.id}><b>{titleCase(e.action)}</b> · {e.actor_name ?? "—"} · <span className="text-txt3">{when(e.created_at)}</span>
                {e.comment && <div className="text-txt2">“{e.comment}”</div>}</li>))}
          </ol>
        </details>)}
      {deciding && <DecisionModal riskId={risk.id} decision={deciding} onClose={() => setDeciding(null)} />}
    </Card>
  );
}

// ─────────────────────────────────────────────────────────── treatment actions

function ActionModal({ riskId, action, onClose }: { riskId: string; action?: Action; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({
    title: action?.title ?? "", description: action?.description ?? "",
    owner_person_id: action?.owner_person_id ?? "", due_at: action?.due_at?.slice(0, 10) ?? "",
    status: action?.status ?? "PLANNED", completion_note: action?.completion_note ?? "",
    evidence_id: action?.evidence_id ?? "",
  });
  const [err, setErr] = useState("");
  const evidence = useQuery({ queryKey: ["evidence", ""], enabled: f.status === "DONE",
    queryFn: () => get<{ id: string; title: string }[]>("/evidence") });
  const set = (k: keyof typeof f) => (v: string) => setF({ ...f, [k]: v });
  const m = useMutation({
    mutationFn: () => {
      const body = { title: f.title, description: f.description || null, owner_person_id: f.owner_person_id || null,
        due_at: f.due_at || null, status: f.status, completion_note: f.completion_note || null,
        evidence_id: f.evidence_id || null };
      return action ? api.patch(`/risks/${riskId}/treatment-actions/${action.id}`, body)
        : api.post(`/risks/${riskId}/treatment-actions`, body);
    },
    onSuccess: () => { invalidateRisk(qc, riskId); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not save the action.")),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (f.title.trim()) m.mutate(); };
  return (
    <Modal open onClose={onClose} title={action ? "Edit treatment action" : "Add treatment action"}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="text-sm font-medium">Action *
          <input required value={f.title} onChange={(e) => set("title")(e.target.value)}
            className={inputCls + " mt-1"} placeholder="Enforce MFA on all admin accounts" /></label>
        <label className="text-sm font-medium">Details
          <textarea value={f.description} onChange={(e) => set("description")(e.target.value)}
            className={cn(inputCls, "mt-1 min-h-[56px]")} /></label>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Owner
            <PersonSelect value={f.owner_person_id} onChange={set("owner_person_id")} label="Action owner" /></label>
          <label className="text-sm font-medium">Due
            <input type="date" value={f.due_at} onChange={(e) => set("due_at")(e.target.value)} className={inputCls + " mt-1"} /></label>
        </div>
        <label className="text-sm font-medium">Status
          <select value={f.status} onChange={(e) => set("status")(e.target.value)} className={inputCls + " mt-1"}>
            {ACTION_STATUSES.map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}
          </select></label>
        {f.status === "DONE" && (
          <>
            <label className="text-sm font-medium">Completion note
              <textarea value={f.completion_note} onChange={(e) => set("completion_note")(e.target.value)}
                className={cn(inputCls, "mt-1 min-h-[56px]")} /></label>
            <label className="text-sm font-medium">Evidence (optional)
              <select value={f.evidence_id} onChange={(e) => set("evidence_id")(e.target.value)} className={inputCls + " mt-1"}>
                <option value="">— none —</option>
                {(evidence.data ?? []).map((ev) => <option key={ev.id} value={ev.id}>{ev.title}</option>)}
              </select></label>
          </>)}
        <ErrorLine text={err} />
        <button disabled={!f.title.trim() || m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : action ? "Save" : "Add action"}</button>
      </form>
    </Modal>
  );
}

function ActionsCard({ riskId }: { riskId: string }) {
  const can = useCan();
  const qc = useQueryClient();
  const [editing, setEditing] = useState<Action | "new" | null>(null);
  const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["risk", riskId, "actions"], queryFn: () => get<Action[]>(`/risks/${riskId}/treatment-actions`) });
  const done = useMutation({
    mutationFn: (id: string) => api.patch(`/risks/${riskId}/treatment-actions/${id}`, { status: "DONE" }),
    onSuccess: () => { setErr(""); invalidateRisk(qc, riskId); },
    onError: (e: any) => setErr(errText(e, "Could not update.")),
  });
  const del = useMutation({
    mutationFn: (id: string) => api.delete(`/risks/${riskId}/treatment-actions/${id}`),
    onSuccess: () => { setErr(""); invalidateRisk(qc, riskId); },
    onError: (e: any) => setErr(errText(e, "Could not delete.")),
  });
  const rows = q.data ?? [];
  const open = rows.filter((a) => a.status === "PLANNED" || a.status === "IN_PROGRESS");
  const overdue = rows.filter((a) => a.is_overdue).length;
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="eyebrow">Treatment actions · {open.length} open{overdue ? ` · ${overdue} overdue` : ""}</div>
        {can("risks", "edit") && (
          <button onClick={() => setEditing("new")} className="inline-flex items-center gap-1 text-label font-medium text-accent">
            <Plus size={15} strokeWidth={2.4} /> Add action</button>)}
      </div>
      {rows.length === 0 && <p className="text-label text-txt3">No treatment actions yet. Add what will be done to bring this risk down, who owns it and when.</p>}
      {rows.length > 0 && (
        <table className="w-full text-label">
          <thead>
            <tr className="text-left text-caption text-txt2">
              <th className="py-1 pr-2 font-semibold">Action</th><th className="py-1 pr-2 font-semibold">Owner</th>
              <th className="py-1 pr-2 font-semibold">Due</th><th className="py-1 font-semibold">Status</th><th />
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id} className={cn("border-t border-bd", a.is_overdue && "bg-bad-bg/40")}>
                <td className="py-1.5 pr-2">
                  <button onClick={() => can("risks", "edit") && setEditing(a)} className="text-left font-medium text-ink hover:text-accent">{a.title}</button>
                  {a.completion_note && <div className="text-caption text-txt3">{a.completion_note}</div>}
                </td>
                <td className="py-1.5 pr-2 text-txt2">{a.owner_name ?? "—"}</td>
                <td className={cn("whitespace-nowrap py-1.5 pr-2 tnum", a.is_overdue ? "font-semibold text-bad" : "text-txt2")}>{day(a.due_at)}</td>
                <td className="whitespace-nowrap py-1.5 pr-2">{a.is_overdue ? <Pill tone="overdue">Overdue</Pill>
                  : <Pill tone={ACTION_TONE[a.status]}>{titleCase(a.status)}</Pill>}</td>
                <td className="whitespace-nowrap py-1.5 text-right">
                  {can("risks", "edit") && (a.status === "PLANNED" || a.status === "IN_PROGRESS") && (
                    <button onClick={() => done.mutate(a.id)} className="text-caption font-medium text-accent">Complete</button>)}
                  {can("risks", "delete") && (
                    <button onClick={() => confirm(`Delete “${a.title}”?`) && del.mutate(a.id)} aria-label={`Delete ${a.title}`}
                      className="ml-2 text-txt3 hover:text-bad">✕</button>)}
                </td>
              </tr>))}
          </tbody>
        </table>)}
      <ErrorLine text={err} />
      {editing && <ActionModal riskId={riskId} action={editing === "new" ? undefined : editing} onClose={() => setEditing(null)} />}
    </Card>
  );
}

// ─────────────────────────────────────────────────────────── reviews

function ReviewModal({ risk, onClose }: { risk: RiskLite; onClose: () => void }) {
  const qc = useQueryClient();
  const meth = useMethodology();
  const num = (v: number | null) => (v != null ? String(v) : "");
  const [rescore, setRescore] = useState(false);
  const [f, setF] = useState({
    il: num(risk.inherent_likelihood), ii: num(risk.inherent_impact),
    rl: num(risk.residual_likelihood), ri: num(risk.residual_impact),
    treatment: risk.treatment ?? "", outcome: "", notes: "", reviewer_person_id: "",
    next_review_at: "", review_frequency_months: num(risk.review_frequency_months),
  });
  const [err, setErr] = useState("");
  const set = (k: keyof typeof f) => (v: string) => setF({ ...f, [k]: v });
  const m = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = { notes: f.notes || null, outcome: f.outcome || null,
        reviewer_person_id: f.reviewer_person_id || null, next_review_at: f.next_review_at || null };
      if (f.review_frequency_months) body.review_frequency_months = +f.review_frequency_months;
      if (rescore) {
        if (f.il) body.inherent_likelihood = +f.il; if (f.ii) body.inherent_impact = +f.ii;
        if (f.rl) body.residual_likelihood = +f.rl; if (f.ri) body.residual_impact = +f.ri;
        if (f.treatment) body.treatment = f.treatment;
      }
      return api.post(`/risks/${risk.id}/reviews`, body);
    },
    onSuccess: () => { invalidateRisk(qc, risk.id); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not record the review.")),
  });
  const levelSel = (val: string, on: (v: string) => void, axis: "likelihood" | "impact", label: string) => (
    <select aria-label={label} value={val} onChange={(e) => on(e.target.value)} className={inputCls + " mt-1"}>
      <option value="">—</option>
      {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n} · {meth.data?.[axis].find((x) => x.level === n)?.label ?? ""}</option>)}
    </select>
  );
  const decided = risk.approval_status === "APPROVED" || risk.approval_status === "ACCEPTED";
  return (
    <Modal open onClose={onClose} title="Record a review" size="lg">
      <form onSubmit={(e) => { e.preventDefault(); m.mutate(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">A review snapshots the scores, treatment and actions as they stand. Earlier reviews stay visible below.</p>
        <label className="flex items-center gap-2 text-sm font-medium">
          <input type="checkbox" checked={rescore} onChange={(e) => setRescore(e.target.checked)} /> Rescore this risk</label>
        {rescore && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-md border border-bd p-2.5">
                <div className="eyebrow mb-1">Inherent</div>
                <div className="grid grid-cols-2 gap-2">
                  {levelSel(f.il, set("il"), "likelihood", "Review inherent likelihood")}
                  {levelSel(f.ii, set("ii"), "impact", "Review inherent impact")}
                </div></div>
              <div className="rounded-md border border-bd p-2.5">
                <div className="eyebrow mb-1">Residual</div>
                <div className="grid grid-cols-2 gap-2">
                  {levelSel(f.rl, set("rl"), "likelihood", "Review residual likelihood")}
                  {levelSel(f.ri, set("ri"), "impact", "Review residual impact")}
                </div></div>
            </div>
            <label className="text-sm font-medium">Treatment
              <select value={f.treatment} onChange={(e) => set("treatment")(e.target.value)} className={inputCls + " mt-1"}>
                <option value="">—</option>{TREATMENTS.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
              </select></label>
            {decided && <div className="rounded-md bg-warn-bg px-3 py-2 text-label text-warn">
              This risk is {risk.approval_status.toLowerCase()}. Changing its scores or treatment sends it back to draft for re-approval.</div>}
          </>)}
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Outcome
            <select value={f.outcome} onChange={(e) => set("outcome")(e.target.value)} className={inputCls + " mt-1"}>
              <option value="">Automatic (rescored or no change)</option>
              {OUTCOMES.map((o) => <option key={o} value={o}>{titleCase(o)}</option>)}
            </select></label>
          <label className="text-sm font-medium">Reviewer
            <PersonSelect value={f.reviewer_person_id} onChange={set("reviewer_person_id")} label="Reviewer" /></label>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Review every (months)
            <input type="number" min={1} max={120} value={f.review_frequency_months}
              onChange={(e) => set("review_frequency_months")(e.target.value)} className={inputCls + " mt-1"} /></label>
          <label className="text-sm font-medium">Next review (overrides the schedule)
            <input type="date" value={f.next_review_at} onChange={(e) => set("next_review_at")(e.target.value)} className={inputCls + " mt-1"} /></label>
        </div>
        <label className="text-sm font-medium">Notes
          <textarea value={f.notes} onChange={(e) => set("notes")(e.target.value)} className={cn(inputCls, "mt-1 min-h-[72px]")} /></label>
        <ErrorLine text={err} />
        <button disabled={m.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {m.isPending ? "Saving…" : "Record review"}</button>
      </form>
    </Modal>
  );
}

function ReviewsCard({ risk }: { risk: RiskLite }) {
  const can = useCan();
  const [recording, setRecording] = useState(false);
  const q = useQuery({ queryKey: ["risk", risk.id, "reviews"], queryFn: () => get<Review[]>(`/risks/${risk.id}/reviews`) });
  const rows = q.data ?? [];
  const late = risk.status === "OPEN" && risk.next_review_at && risk.next_review_at.slice(0, 10) < new Date().toISOString().slice(0, 10);
  const scoreLine = (s: Snapshot, basis: "inherent" | "residual") => {
    const score = s[`${basis}_score`] as number | null, band = s[`${basis}_band`] as string | null;
    return score != null ? `${score} ${titleCase(band)}` : "—";
  };
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="eyebrow">Reviews · {rows.length}</div>
        {can("risks", "edit") && <button onClick={() => setRecording(true)} className="inline-flex items-center gap-1 text-label font-medium text-accent">
          <Plus size={15} strokeWidth={2.4} /> Record review</button>}
      </div>
      <div className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-label text-txt2">
        <span>Next review · <b className={cn(late && "text-bad")}>{day(risk.next_review_at)}{late && " (overdue)"}</b></span>
        <span>Last reviewed · <b>{day(risk.last_reviewed_at)}</b></span>
        <span>Schedule · <b>{risk.review_frequency_months ? `every ${risk.review_frequency_months} month${risk.review_frequency_months === 1 ? "" : "s"}` : "none"}</b></span>
      </div>
      {rows.length === 0 && <p className="text-label text-txt3">No reviews recorded yet.</p>}
      <ol className="flex flex-col gap-2 border-l border-bd pl-3">
        {rows.map((r) => {
          const before = r.before_scores ?? {};
          return (
            <li key={r.id} className="text-label">
              <div className="flex flex-wrap items-center gap-2">
                <b>{day(r.reviewed_at)}</b>
                <Pill tone={r.outcome === "RESCORED" ? "info" : r.outcome === "ESCALATED" ? "warn" : "na"}>{titleCase(r.outcome)}</Pill>
                <span className="text-txt3">{r.reviewer_name ?? "—"}</span>
              </div>
              <div className="mt-0.5 text-txt2 tnum">
                Inherent {scoreLine(before, "inherent")} → <b>{scoreLine(r as unknown as Snapshot, "inherent")}</b>
                {" · "}Residual {scoreLine(before, "residual")} → <b>{scoreLine(r as unknown as Snapshot, "residual")}</b>
                {r.treatment && ` · ${titleCase(r.treatment)}`}
              </div>
              {r.notes && <div className="text-txt2">{r.notes}</div>}
              {r.actions_snapshot.length > 0 && (
                <div className="text-caption text-txt3">Actions then: {r.actions_snapshot.map((a) => `${a.title} (${titleCase(a.status)})`).join("; ")}</div>)}
              {r.next_review_at && <div className="text-caption text-txt3">Next review set to {day(r.next_review_at)}</div>}
            </li>);
        })}
      </ol>
      {recording && <ReviewModal risk={risk} onClose={() => setRecording(false)} />}
    </Card>
  );
}

// ─────────────────────────────────────────────────────────── history

function HistoryCard({ riskId }: { riskId: string }) {
  const q = useQuery({ queryKey: ["risk", riskId, "history"], queryFn: () => get<HistoryRow[]>(`/risks/${riskId}/history`) });
  const rows = q.data ?? [];
  return (
    <Card>
      <details>
        <summary className="cursor-pointer"><span className="eyebrow">History · {rows.length}</span></summary>
        <p className="mt-2 text-caption text-txt3">Every change, who made it and when. Changes are recorded from the 1.4.0 upgrade onwards; earlier edits were not logged.</p>
        <ol className="mt-2 flex flex-col gap-2">
          {rows.map((h) => {
            const changes: Record<string, [unknown, unknown]> | undefined = h.detail?.changes;
            return (
              <li key={h.id} className="border-t border-bd pt-1.5 text-label first:border-t-0">
                <div><b>{HISTORY_LABEL[h.action] ?? h.action}</b> · {h.actor_name ?? "system"} · <span className="text-txt3">{when(h.created_at)}</span></div>
                {h.detail?.title && !changes && h.action.startsWith("risk.treatment_action") && <div className="text-txt2">{h.detail.title}</div>}
                {h.detail?.comment && <div className="italic text-txt2">“{h.detail.comment}”</div>}
                {h.detail?.label && <div className="text-txt2">{h.detail.label}</div>}
                {h.detail?.outcome && <div className="text-txt2">Outcome: {titleCase(h.detail.outcome)}</div>}
                {changes && Object.keys(changes).length > 0 && (
                  <ul className="mt-0.5 text-caption text-txt2">
                    {Object.entries(changes).map(([k, [o, n]]) => (
                      <li key={k}><span className="font-medium">{fieldName(k)}</span>: {show(o)} → <b className="text-ink">{show(n)}</b></li>))}
                  </ul>)}
              </li>);
          })}
        </ol>
      </details>
    </Card>
  );
}

function invalidateRisk(qc: ReturnType<typeof useQueryClient>, riskId: string) {
  // ["risk", id] covers the detail and every governance sub-query; the rest are the aggregates.
  for (const k of [["risk", riskId], ["risks"], ["risk-heatmap"], ["risk-analytics"]])
    qc.invalidateQueries({ queryKey: k });
}

/**
 * #66 — the governance sections of the risk drawer, in the blueprint's order: approval banner,
 * treatment actions, reviews, history. Mounted by RiskDrawer with one line.
 */
export function RiskGovernance({ riskId }: { riskId: string }) {
  const q = useQuery({ queryKey: ["risk", riskId], queryFn: () => get<RiskLite & Record<string, unknown>>(`/risks/${riskId}`) });
  if (!q.data) return null;
  const risk = q.data as RiskLite;
  return (
    <>
      <ApprovalCard risk={risk} />
      <ActionsCard riskId={riskId} />
      <ReviewsCard risk={risk} />
      <HistoryCard riskId={riskId} />
    </>
  );
}

