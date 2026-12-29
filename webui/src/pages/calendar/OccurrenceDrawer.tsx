import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { UploadTooLarge, MAX_UPLOAD_MB } from "../../lib/evidence";
import { inputCls, Card, Drawer, Loading, Pill, Segment } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { AttachmentLink } from "../../components/AttachmentLink";
import { ActivityModal } from "./ActivityModal";
import { Activity, Ev, Occurrence, SETTABLE, STATUS_LABEL, STATUS_TONE, invalidateCalendar } from "./compliance";

/** One compliance calendar occurrence: status, notes, reschedule, evidence and its series
 * (1.4.0 #67). Moved here from admin/AnnualCalendar.tsx in 1.6.0 #91, which re-exports it. */

function EvidenceAttach({ occ, onDone }: { occ: Occurrence; onDone: () => void }) {
  const can = useCan();
  const [file, setFile] = useState<File | null>(null);
  const [evId, setEvId] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const evList = useQuery({ queryKey: ["evidence", ""], queryFn: () => get<Ev[]>("/evidence") });
  const isDone = occ.effective_status === "DONE";

  async function submit() {
    setBusy(true); setErr("");
    try {
      if (file && file.size > MAX_UPLOAD_MB * 1024 * 1024) throw new UploadTooLarge();
      const fd = new FormData();
      if (file) fd.append("file", file);
      if (evId) fd.append("evidence_id", evId);
      await api.post(`/compliance-calendar/occurrences/${occ.id}/complete`, fd);
      setFile(null); setEvId("");
      onDone();
    } catch (e: any) {
      setErr(e instanceof UploadTooLarge ? e.message : errText(e, "Could not attach the evidence."));
    } finally { setBusy(false); }
  }

  return (
    <div className="flex flex-col gap-2">
      {can("evidence", "add") && (
        <label className="btn w-full cursor-pointer justify-center py-1.5 text-label">
          {file ? `Selected: ${file.name}` : "⬆ Upload a file"}
          <input type="file" className="hidden" disabled={busy}
            onChange={(e) => {
              const picked = e.target.files?.[0] ?? null;   // snapshot before the reset
              e.target.value = "";
              setFile(picked); setErr("");
              if (picked) setEvId("");
            }} />
        </label>)}
      <select value={evId} disabled={!!file} onChange={(e) => setEvId(e.target.value)}
        aria-label="Pick evidence from the vault" className={inputCls + " disabled:opacity-50"}>
        <option value="">{can("evidence", "add") ? "…or pick from the vault" : "Pick from the vault"}</option>
        {(evList.data ?? []).map((e) => <option key={e.id} value={e.id}>{e.title}</option>)}
      </select>
      {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <button onClick={submit} disabled={busy || (!file && !evId)} className="btn btn-primary justify-center py-1.5 disabled:opacity-50">
        {busy ? "Saving…" : isDone ? "Attach evidence" : "Attach & mark done"}</button>
    </div>
  );
}

export function OccurrenceDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const occ = useQuery({ queryKey: ["compliance-calendar", "occurrence", id],
    queryFn: () => get<Occurrence>(`/compliance-calendar/occurrences/${id}`) });
  const activityId = occ.data?.activity_id;
  const act = useQuery({ queryKey: ["compliance-calendar", "activity", activityId],
    queryFn: () => get<Activity>(`/compliance-calendar/activities/${activityId}`), enabled: !!activityId });
  const [notes, setNotes] = useState<string | null>(null);
  const [due, setDue] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  const refresh = () => { invalidateCalendar(qc); qc.invalidateQueries({ queryKey: ["evidence"] }); };
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.patch(`/compliance-calendar/occurrences/${id}`, body),
    onSuccess: () => { setErr(""); setMsg("Saved."); setNotes(null); setDue(null); refresh(); },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  const series = useMutation({
    mutationFn: (op: "archive" | "restore" | "delete" | "task") => {
      const base = `/compliance-calendar/activities/${activityId}`;
      if (op === "delete") return api.delete(base);
      if (op === "task") return api.post(`${base}/create-task`, {});
      return api.patch(base, { status: op === "archive" ? "ARCHIVED" : "ACTIVE" });
    },
    onSuccess: (_r, op) => {
      setErr(""); refresh(); qc.invalidateQueries({ queryKey: ["tasks"] });
      if (op === "delete" || op === "archive") onClose();
      else setMsg(op === "task" ? "Linked task created." : "Series restored.");
    },
    onError: (e: any) => setErr(errText(e, "Could not update the series.")),
  });

  const o = occ.data;
  if (occ.isError) return <Drawer open onClose={onClose} title="Not found"><p className="text-sm text-txt3">This occurrence no longer exists.</p></Drawer>;
  if (!o) return <Drawer open onClose={onClose} title="Loading…"><Loading /></Drawer>;
  const a = act.data;
  const editable = can("tasks", "edit");
  const noteValue = notes ?? o.notes ?? "";
  const dueValue = due ?? o.due_date;

  return (
    <Drawer open onClose={onClose} sub={`${o.activity_type ?? "ACTIVITY"} · ${o.recurrence}`} title={o.title}>
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={STATUS_TONE[o.effective_status]}>{STATUS_LABEL[o.effective_status]}</Pill>
        <span className="font-mono text-label text-txt2">Due {o.due_date}</span>
        {o.rescheduled_from && <span className="text-caption text-txt3">(moved from {o.rescheduled_from})</span>}
      </div>
      {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {msg && !err && <div role="status" className="text-label text-ok">{msg}</div>}

      <Card>
        <div className="eyebrow mb-2">Status</div>
        {editable ? (
          <Segment value={o.status} onChange={(v) => { setMsg(""); patch.mutate({ status: v }); }} options={SETTABLE} />
        ) : <Pill tone={STATUS_TONE[o.effective_status]}>{STATUS_LABEL[o.effective_status]}</Pill>}
        {o.effective_status === "OVERDUE" && (
          <p className="mt-2 text-caption text-bad">Past its due date and not done or skipped.</p>)}
        {o.completed_at && <p className="mt-2 text-caption text-txt3">Completed {o.completed_at.slice(0, 10)}</p>}
      </Card>

      <Card>
        <div className="eyebrow mb-2">Notes</div>
        <textarea value={noteValue} readOnly={!editable} onChange={(e) => setNotes(e.target.value)}
          aria-label="Notes" className={inputCls + " min-h-[64px]"} placeholder={editable ? "What was done, findings, follow-ups…" : ""} />
        {editable && notes !== null && notes !== (o.notes ?? "") && (
          <button onClick={() => patch.mutate({ notes: notes || null })} disabled={patch.isPending}
            className="btn mt-2 py-1.5 disabled:opacity-50">Save notes</button>)}
      </Card>

      {editable && (
        <Card>
          <div className="eyebrow mb-2">Reschedule</div>
          <div className="flex items-center gap-2">
            <input type="date" value={dueValue} onChange={(e) => setDue(e.target.value)}
              aria-label="New due date" className={inputCls + " max-w-[180px]"} />
            <button onClick={() => patch.mutate({ due_date: dueValue })}
              disabled={patch.isPending || !dueValue || dueValue === o.due_date}
              className="btn py-1.5 disabled:opacity-50">Move</button>
          </div>
          <p className="mt-1 text-caption text-txt3">Moves this occurrence only; the rest of the series keeps its dates.</p>
        </Card>)}

      <Card>
        <div className="eyebrow mb-2">Evidence</div>
        {o.evidence_id && o.evidence_title
          ? <div className="mb-2"><AttachmentLink id={o.evidence_id} title={o.evidence_title} /></div>
          : <p className="mb-2 text-label text-txt3">No evidence attached.</p>}
        {editable && <EvidenceAttach occ={o} onDone={() => { setMsg("Evidence attached."); refresh(); }} />}
      </Card>

      <Card>
        <div className="eyebrow mb-2">Linked task run</div>
        {o.task_run_id ? (
          <div className="flex items-center gap-2 text-label">
            <span className="font-medium">{o.task_title ?? "Task"}</span>
            {o.task_run_status && <Pill tone={o.task_run_status}>{o.task_run_status}</Pill>}
            <span className="text-txt3">— complete it from the Tasks list</span>
          </div>
        ) : (
          <p className="text-label text-txt3">{o.task_title ? `Task “${o.task_title}” has no run on this date.` : "No linked task."}</p>
        )}
      </Card>

      <Card>
        <div className="eyebrow mb-2">Series</div>
        {!a ? <Loading /> : (
          <>
            <dl className="grid grid-cols-[120px_1fr] gap-y-1 text-label">
              <dt className="text-txt3">Type</dt><dd>{a.activity_type}</dd>
              <dt className="text-txt3">Department</dt><dd>{a.department ?? "—"}</dd>
              <dt className="text-txt3">Owner</dt><dd>{a.owner_name ?? "—"}</dd>
              <dt className="text-txt3">Recurrence</dt><dd>{a.recurrence}</dd>
              <dt className="text-txt3">Starts</dt><dd className="font-mono">{a.start_date.slice(0, 10)}</dd>
              {a.end_date && <><dt className="text-txt3">Ends</dt><dd className="font-mono">{a.end_date.slice(0, 10)}</dd></>}
              {a.control_code && <><dt className="text-txt3">Control</dt><dd><span className="font-mono text-accent">{a.control_code}</span> {a.control_statement}</dd></>}
              <dt className="text-txt3">Task</dt><dd>{a.task_title ?? "—"}</dd>
              {a.status === "ARCHIVED" && <><dt className="text-txt3">State</dt><dd><Pill tone="na">Archived</Pill></dd></>}
            </dl>
            {a.description && <p className="mt-2 text-label text-txt2">{a.description}</p>}
            <div className="mt-3 flex flex-wrap gap-2">
              {editable && <button onClick={() => setEditing(true)} className="btn py-1.5">Edit series</button>}
              {can("tasks", "add") && !a.task_id && (
                <button onClick={() => series.mutate("task")} disabled={series.isPending} className="btn py-1.5 disabled:opacity-50">Create linked task</button>)}
              {editable && a.status === "ACTIVE" && (
                <button onClick={() => { if (confirm(`Archive "${a.title}"? Open future occurrences are removed; history is kept.`)) series.mutate("archive"); }}
                  disabled={series.isPending} className="btn py-1.5 disabled:opacity-50">Archive series</button>)}
              {editable && a.status === "ARCHIVED" && (
                <button onClick={() => series.mutate("restore")} disabled={series.isPending} className="btn py-1.5 disabled:opacity-50">Restore series</button>)}
              {can("tasks", "delete") && (
                <button onClick={() => { if (confirm(`Delete the whole "${a.title}" series? This cannot be undone.`)) series.mutate("delete"); }}
                  disabled={series.isPending} className="btn py-1.5 text-bad hover:border-bad disabled:opacity-50">Delete series</button>)}
            </div>
          </>
        )}
      </Card>
      {editing && a && <ActivityModal activity={a} onClose={() => setEditing(false)} />}
    </Drawer>
  );
}
