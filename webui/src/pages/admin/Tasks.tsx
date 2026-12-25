import { FormEvent, useState } from "react";
import { Plus } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { uploadEvidence, UploadTooLarge } from "../../lib/evidence";
import { inputCls, cn, Card, Drawer, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { OwnerSelect } from "../registers/Registers";
import { AttachmentLink } from "../../components/AttachmentLink";
import AnnualCalendar from "./AnnualCalendar";

type LastDoneRun = {
  id: string; due_at: string; completed_at: string | null; evidence_id: string | null;
};
type Task = {
  id: string; title: string; description: string | null;
  cadence_months: number | null; frequency: string | null; interval_count: number | null;
  next_due_at: string | null; status: string; assignee_person_id: string | null;
  risk_id: string | null;
  run_status: string; next_run: { id: string } | null;
  // issue #13: a recurring task's own `status` never becomes "completed" — this is how the
  // Completed tab shows its most recent finished occurrence anyway (see list_tasks).
  last_done_run: LastDoneRun | null;
};
type Run = {
  id: string; due_at: string; status: string; notes: string | null;
  evidence_id: string | null; evidence_title: string | null;
};
type TaskDetail = Task & { runs: Run[] };
type CalendarRun = { id: string; due_at: string; status: string; title: string; task_id: string };
type Ev = { id: string; title: string };
type Risk = { id: string; title: string };

const FREQUENCIES = ["DAILY", "WEEKLY", "MONTHLY", "QUARTERLY", "YEARLY"] as const;
const STATUS_TABS = ["active", "paused", "completed", "all"] as const;
const nice = (s: string) => s.replace(/_/g, " ").toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());

const UNIT_ONE: Record<string, string> = { DAILY: "day", WEEKLY: "week", MONTHLY: "month", QUARTERLY: "quarter", YEARLY: "year" };
const UNIT_MANY: Record<string, string> = { DAILY: "days", WEEKLY: "weeks", MONTHLY: "months", QUARTERLY: "quarters", YEARLY: "years" };

/** "Every 2 weeks", "Every quarter", "Every 1 month" — cadence_months is the legacy
 * control-generated shape, never editable here; frequency/interval is what a
 * hand-created task uses. Only one of the two is ever set (the API enforces it). */
function cadenceLabel(t: Pick<Task, "cadence_months" | "frequency" | "interval_count">): string {
  if (t.frequency && t.interval_count) {
    return t.interval_count === 1
      ? `Every ${UNIT_ONE[t.frequency]}`
      : `Every ${t.interval_count} ${UNIT_MANY[t.frequency]}`;
  }
  if (t.cadence_months) return `Every ${t.cadence_months} mo`;
  return "One-off";
}

/** Shared by create and edit — recurrence, assignee, and the optional risk link. */
function RecurrenceFields({ f, set, cadenceMonths }: {
  f: { frequency: string; interval_count: string; assignee_person_id: string; risk_id: string };
  set: (k: string) => (v: string) => void;
  /** issue #13: a control-generated recurring task uses the legacy `cadence_months` column,
   * never `frequency`/`interval_count` — rendering the editable Recurrence select for one of
   * those always read "One-off", no matter how it actually recurs (the list/drawer already
   * show the real cadence correctly via `cadenceLabel()`; only this form's initializer never
   * looked at the column at all). Passed only from EditTaskModal — a brand-new task can never
   * have this set yet. */
  cadenceMonths?: number | null;
}) {
  const risks = useQuery({ queryKey: ["risks"], queryFn: () => get<Risk[]>("/risks") });
  return (
    <>
      <div className="grid grid-cols-2 gap-3">
        {cadenceMonths ? (
          <div className="text-sm font-medium">Recurrence
            <div className={inputCls + " mt-1 text-txt2"}>
              Every {cadenceMonths} mo — set by the control this task came from, not editable here
            </div>
          </div>
        ) : (
          <>
            <label className="text-sm font-medium">Recurrence
              <select value={f.frequency} onChange={(e) => set("frequency")(e.target.value)}
                className={inputCls + " mt-1"}>
                <option value="">One-off</option>
                {FREQUENCIES.map((fr) => <option key={fr} value={fr}>{nice(fr)}</option>)}
              </select></label>
            {f.frequency && (
              <label className="text-sm font-medium">Every
                <input type="number" min={1} value={f.interval_count}
                  onChange={(e) => set("interval_count")(e.target.value)}
                  className={inputCls + " mt-1"} placeholder="1" /></label>)}
          </>
        )}
        <label className="text-sm font-medium">Assignee
          <OwnerSelect value={f.assignee_person_id} onChange={set("assignee_person_id")} /></label>
      </div>
      <label className="text-sm font-medium">Related risk <span className="text-txt3">(optional)</span>
        <select value={f.risk_id} onChange={(e) => set("risk_id")(e.target.value)} className={inputCls + " mt-1"}>
          <option value="">— none —</option>
          {(risks.data ?? []).map((r) => <option key={r.id} value={r.id}>{r.title}</option>)}
        </select></label>
    </>
  );
}

function NewTaskModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ title: "", description: "", frequency: "", interval_count: "1",
    next_due_at: "", assignee_person_id: "", risk_id: "" });
  const [err, setErr] = useState("");
  const set = (k: string) => (v: string) => setF({ ...f, [k]: v });
  const create = useMutation({
    mutationFn: () => api.post("/tasks", {
      title: f.title, description: f.description || null,
      frequency: f.frequency || null, interval_count: f.frequency ? +f.interval_count : null,
      next_due_at: f.next_due_at || null,
      assignee_person_id: f.assignee_person_id || null, risk_id: f.risk_id || null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not create.")),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (f.title.trim()) create.mutate(); };
  return (
    <Modal open onClose={onClose} title="New task" size="lg">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="text-sm font-medium">Title *
          <input required value={f.title} onChange={(e) => set("title")(e.target.value)}
            className={inputCls + " mt-1"} placeholder="Quarterly access review" /></label>
        <label className="text-sm font-medium">Description
          <textarea value={f.description} onChange={(e) => set("description")(e.target.value)}
            className={inputCls + " mt-1 min-h-[56px]"} /></label>
        <RecurrenceFields f={f} set={set} />
        <label className="text-sm font-medium">{f.frequency ? "First due" : "Due"}
          <input type="date" value={f.next_due_at} onChange={(e) => set("next_due_at")(e.target.value)}
            className={inputCls + " mt-1"} /></label>
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!f.title.trim() || create.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {create.isPending ? "Creating…" : "Create task"}</button>
      </form>
    </Modal>
  );
}

function EditTaskModal({ task, onClose }: { task: TaskDetail; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ title: task.title, description: task.description ?? "",
    frequency: task.frequency ?? "", interval_count: String(task.interval_count ?? "1"),
    assignee_person_id: task.assignee_person_id ?? "", risk_id: task.risk_id ?? "" });
  const [err, setErr] = useState("");
  const set = (k: string) => (v: string) => setF({ ...f, [k]: v });
  const save = useMutation({
    mutationFn: () => api.patch(`/tasks/${task.id}`, {
      title: f.title, description: f.description || null,
      frequency: f.frequency || null, interval_count: f.frequency ? +f.interval_count : null,
      assignee_person_id: f.assignee_person_id || null, risk_id: f.risk_id || null }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tasks"] });
      qc.invalidateQueries({ queryKey: ["task", task.id] });
      onClose();
    },
    onError: (e: any) => setErr(errText(e, "Could not save.")),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); if (f.title.trim()) save.mutate(); };
  return (
    <Modal open onClose={onClose} title="Edit task" size="lg">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="text-sm font-medium">Title *
          <input required value={f.title} onChange={(e) => set("title")(e.target.value)}
            className={inputCls + " mt-1"} /></label>
        <label className="text-sm font-medium">Description
          <textarea value={f.description} onChange={(e) => set("description")(e.target.value)}
            className={inputCls + " mt-1 min-h-[56px]"} /></label>
        <RecurrenceFields f={f} set={set} cadenceMonths={task.cadence_months} />
        <p className="text-caption text-txt3">
          The next run's due date isn't editable here — complete the current run to roll it forward, or pause the task instead.</p>
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!f.title.trim() || save.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {save.isPending ? "Saving…" : "Save"}</button>
      </form>
    </Modal>
  );
}

function CompleteModal({ task, onClose }: { task: Task; onClose: () => void }) {
  const qc = useQueryClient();
  const [evId, setEvId] = useState(""); const [notes, setNotes] = useState("");
  // P5-S3: the proof of a completed task usually does not exist in the vault yet — before
  // this you could only PICK something already uploaded, which is how a task once got closed
  // out against a three-day-old unrelated PDF (see docs/phase5/01-findings.md §4e).
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // issue #13: completing a recurring task immediately opens the NEXT occurrence as
  // pending, which is correct — but with no acknowledgement of the action that just
  // succeeded, that legitimate "still pending" pill reads as "nothing happened". This is
  // the acknowledgement; the list/drawer pill logic is untouched, and rightly so.
  const [done, setDone] = useState(false);
  // A native <select>; no search box to feed, so it holds the unfiltered slot of the key.
  const evList = useQuery({ queryKey: ["evidence", ""], queryFn: () => get<Ev[]>("/evidence") });

  async function submit() {
    setBusy(true); setErr("");
    try {
      // Upload first, then complete with the resulting id — two calls the API already has,
      // rather than a multipart variant of `complete`. If the second call fails the file is
      // still in the vault (unlinked, not lost), which is the cheap failure direction.
      let evidenceId = evId || null;
      if (file) evidenceId = (await uploadEvidence(file,
        { evidenceType: "report", sourceTaskRunId: task.next_run!.id })).id;
      await api.post(`/tasks/${task.id}/runs/${task.next_run!.id}/complete`,
        { evidence_id: evidenceId, notes: notes || null });
      qc.invalidateQueries({ queryKey: ["tasks"] });
      qc.invalidateQueries({ queryKey: ["task", task.id] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      qc.invalidateQueries({ queryKey: ["evidence"] });
      setDone(true);
      setTimeout(onClose, 1400);
    } catch (e: any) {
      // Report the real failure. Uploading and completing fail for different reasons, and
      // "Could not complete" on a rejected upload would send the user hunting in the wrong
      // place entirely.
      setErr(e instanceof UploadTooLarge ? e.message
        : errText(e, file ? "Could not upload that file." : "Could not complete the task."));
    } finally { setBusy(false); }
  }

  if (done) return (
    <Modal open onClose={onClose} title="Complete task">
      <div role="status" className="flex flex-col items-center gap-2 py-8 text-center">
        <span className="grid h-11 w-11 place-items-center rounded-full bg-ok-bg text-title text-ok">✓</span>
        <p className="text-sm font-medium">Task completed</p>
        <p className="text-caption text-txt3">{task.title}</p>
      </div>
    </Modal>
  );

  return (
    <Modal open onClose={onClose} title="Complete task">
      <p className="mb-3 text-sm font-medium">{task.title}</p>

      <div className="text-sm font-medium">Attach produced evidence <span className="text-txt3">(optional)</span></div>
      <label className="btn mt-1 w-full cursor-pointer justify-center py-1.5 text-label">
        {file ? `Selected: ${file.name}` : "⬆ Upload a new file"}
        <input type="file" className="hidden" disabled={busy}
          onChange={(e) => {
            // Snapshot before the input is reset — `files` is a live FileList (the P5-S1
            // evidence-upload race).
            const f = e.target.files?.[0] ?? null;
            e.target.value = "";
            setFile(f); setErr("");
            if (f) setEvId("");     // a new upload replaces any vault pick, never both
          }} />
      </label>
      {file && (
        <button onClick={() => setFile(null)} className="mt-1 text-caption text-txt3 underline">
          Remove file
        </button>
      )}

      <div className="mt-2 text-caption text-txt3">…or pick something already in the vault</div>
      <select value={evId} disabled={!!file}
        onChange={(e) => setEvId(e.target.value)} className={inputCls + " mt-1 disabled:opacity-50"}>
        <option value="">— none —</option>
        {(evList.data ?? []).map((e) => <option key={e.id} value={e.id}>{e.title}</option>)}
      </select>

      <textarea value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Notes…" className={inputCls + " mt-3 min-h-[60px]"} />
      {err && <div role="alert" className="mt-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <button disabled={busy} onClick={submit} className="btn btn-primary mt-3 w-full justify-center disabled:opacity-50">
        {busy ? (file ? "Uploading…" : "Completing…") : "Mark complete & roll forward"}
      </button>
    </Modal>
  );
}

/** #20 S4. Attach several files to ONE past year of a recurring task (backlogged evidence).
 * Deliberately not a completion: the schedule does not move, so the modal says so and can be
 * reused for another year without touching the pending run. */
function BackfillModal({ task, onClose }: { task: Task; onClose: () => void }) {
  const qc = useQueryClient();
  const thisYear = new Date().getFullYear();
  const years = Array.from({ length: thisYear - 2000 + 1 }, (_, i) => thisYear - i);
  const [year, setYear] = useState(String(thisYear));
  const [evidenceType, setEvidenceType] = useState("report");
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");

  async function submit() {
    setBusy(true); setErr(""); setDone("");
    try {
      const fd = new FormData();
      fd.append("period_year", year);
      fd.append("evidence_type", evidenceType.trim());
      files.forEach((f) => fd.append("files", f));
      const r = await api.post(`/tasks/${task.id}/backfill`, fd);
      setDone(`${r.data.evidence.length} file(s) attached to ${year}.`);
      setFiles([]);
      qc.invalidateQueries({ queryKey: ["tasks"] });
      qc.invalidateQueries({ queryKey: ["task", task.id] });
      qc.invalidateQueries({ queryKey: ["evidence"] });
    } catch (e: any) {
      setErr(errText(e, "Could not attach the files."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal open onClose={onClose} title="Backfill evidence">
      <form onSubmit={(e: FormEvent) => { e.preventDefault(); submit(); }} className="flex flex-col gap-3">
        <p className="text-label text-txt2">
          Attach evidence for a past year to “{task.title}”. This does not complete a run and does
          not move the schedule.
        </p>
        <label className="flex flex-col gap-1 text-label">Year
          <select value={year} onChange={(e) => setYear(e.target.value)} className={inputCls}>
            {years.map((y) => <option key={y} value={y}>{y}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-label">Evidence type
          <input value={evidenceType} onChange={(e) => setEvidenceType(e.target.value)}
            maxLength={100} className={inputCls} />
        </label>
        <label className="flex flex-col gap-1 text-label">Files
          <input type="file" multiple disabled={busy}
            onChange={(e) => { setFiles(Array.from(e.target.files ?? [])); setDone(""); }} />
        </label>
        {files.length > 0 && <div className="text-caption text-txt3">{files.length} file(s) selected</div>}
        {err && <div role="alert" className="text-label text-bad">{err}</div>}
        {done && <div role="status" className="text-label text-ok">{done}</div>}
        <button disabled={busy || files.length === 0 || !evidenceType.trim()}
          className="btn btn-primary justify-center disabled:opacity-50">
          {busy ? "Attaching…" : "Attach files"}
        </button>
      </form>
    </Modal>
  );
}

/** The list row's inline shortcut — the drawer offers the same action, this just saves a
 * click for the common case of "I did the thing, mark it done". */
function CompleteButton({ task }: { task: Task }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)} className="btn py-1.5">Complete</button>
      {open && <CompleteModal task={task} onClose={() => setOpen(false)} />}
    </>
  );
}

function TaskDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const [editing, setEditing] = useState(false);
  const [completing, setCompleting] = useState(false);
  const [backfilling, setBackfilling] = useState(false);
  const [err, setErr] = useState("");
  const { data: task } = useQuery({ queryKey: ["task", id], queryFn: () => get<TaskDetail>(`/tasks/${id}`) });

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["tasks"] });
    qc.invalidateQueries({ queryKey: ["task", id] });
  };
  const pause = useMutation({ mutationFn: () => api.post(`/tasks/${id}/pause`, {}),
    onSuccess: () => { setErr(""); refresh(); },
    onError: (e: any) => setErr(errText(e, "Could not pause.")) });
  const resume = useMutation({ mutationFn: () => api.post(`/tasks/${id}/resume`, {}),
    onSuccess: () => { setErr(""); refresh(); },
    onError: (e: any) => setErr(errText(e, "Could not resume.")) });
  const del = useMutation({
    mutationFn: () => api.delete(`/tasks/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["tasks"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not delete.")),
  });

  if (!task) return <Drawer open onClose={onClose} title="Loading…"><div /></Drawer>;
  return (
    <Drawer open onClose={onClose} sub={`TASK · ${cadenceLabel(task)}`} title={task.title}>
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={task.status}>{nice(task.status)}</Pill>
        {task.next_run && <Pill tone={task.run_status}>{nice(task.run_status)}</Pill>}
        {can("tasks", "edit") && !editing && (
          <button onClick={() => setEditing(true)} className="text-label font-medium text-accent">Edit</button>)}
      </div>
      {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {task.description && <p className="text-sm text-txt2">{task.description}</p>}

      <Card>
        <div className="eyebrow mb-2">Run history</div>
        {task.runs.length === 0 ? <p className="text-label text-txt3">No runs yet.</p> : (
          <div className="flex flex-col gap-1.5">
            {task.runs.map((r) => (
              <div key={r.id} className="border-t border-bd py-1.5 text-label first:border-t-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-txt2">{r.due_at.slice(0, 10)}</span>
                  <Pill tone={r.status}>{nice(r.status)}</Pill>
                  {r.notes && <span className="min-w-0 flex-1 truncate text-txt3">{r.notes}</span>}
                </div>
                {/* issue #13: the evidence produced by completing this run was never shown
                    anywhere in the task view at all — see uploadEvidence's sourceTaskRunId. */}
                {r.evidence_id && r.evidence_title && (
                  <div className="mt-1 pl-0.5">
                    <AttachmentLink id={r.evidence_id} title={r.evidence_title} />
                  </div>
                )}
              </div>))}
          </div>)}
      </Card>

      <div className="flex flex-wrap gap-2">
        {task.next_run && can("tasks", "edit") && (
          <button onClick={() => setCompleting(true)} className="btn btn-primary py-1.5">Complete</button>)}
        {Boolean(task.frequency || task.cadence_months) && can("tasks", "edit") && can("evidence", "add") && (
          <button onClick={() => setBackfilling(true)} className="btn py-1.5">Backfill evidence</button>)}
        {can("tasks", "edit") && task.status === "active" && (
          <button onClick={() => pause.mutate()} disabled={pause.isPending} className="btn py-1.5 disabled:opacity-50">Pause</button>)}
        {can("tasks", "edit") && task.status === "paused" && (
          <button onClick={() => resume.mutate()} disabled={resume.isPending} className="btn py-1.5 disabled:opacity-50">Resume</button>)}
        {can("tasks", "delete") && (
          <button onClick={() => { if (confirm(`Delete "${task.title}"? This cannot be undone.`)) del.mutate(); }}
            disabled={del.isPending} className="btn py-1.5 text-bad hover:border-bad disabled:opacity-50">Delete</button>)}
      </div>

      {editing && <EditTaskModal task={task} onClose={() => setEditing(false)} />}
      {completing && task.next_run && <CompleteModal task={task} onClose={() => setCompleting(false)} />}
      {backfilling && <BackfillModal task={task} onClose={() => setBackfilling(false)} />}
    </Drawer>
  );
}

function TaskList() {
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const [status, setStatus] = useState<typeof STATUS_TABS[number]>("active");
  const { data, isLoading } = useQuery({
    queryKey: ["tasks", status], queryFn: () => get<Task[]>(`/tasks?status=${status}`) });
  const rows = data ?? [];

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex gap-1">
          {STATUS_TABS.map((s) => (
            <button key={s} onClick={() => setStatus(s)}
              className={cn("rounded-full px-3 py-1 text-label font-medium capitalize",
                status === s ? "bg-ink text-paper" : "bg-canvas text-txt2 hover:bg-hair")}>
              {s}</button>))}
        </div>
        {can("tasks", "add") && (
          <button onClick={() => setAdding(true)} className="btn btn-primary"><Plus size={15} strokeWidth={2.4} /> New task</button>)}
      </div>
      {isLoading ? <Loading /> : rows.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-8 text-center text-sm text-txt3">
          {status === "active" ? "No active tasks. Recurring controls generate their own; create one directly for anything else."
            : `No ${status} tasks.`}
        </div>
      ) : (
        <Table head={["Task", "Recurrence", "Next due", "Status", ""]}>
          {rows.map((t) => (
            <tr key={t.id} className="cursor-pointer hover:bg-canvas" onClick={() => setOpenId(t.id)}>
              <Td className="font-medium">{t.title}</Td>
              <Td className="text-txt2">{cadenceLabel(t)}</Td>
              <Td className="font-mono text-txt2">{t.next_due_at?.slice(0, 10) ?? "—"}</Td>
              <Td>
                {/* issue #13: viewing the Completed tab, a still-active recurring task
                    would otherwise show its NEXT occurrence's "Pending" pill here — the
                    exact "still shows pending" confusion. Show when it was last completed
                    instead; the Active tab's own pill logic is untouched. */}
                {status === "completed" && t.last_done_run ? (
                  <Pill tone="ok">Completed {(t.last_done_run.completed_at ?? t.last_done_run.due_at).slice(0, 10)}</Pill>
                ) : (
                  <Pill tone={t.status === "active" ? t.run_status : t.status}>
                    {nice(t.status === "active" ? t.run_status : t.status)}</Pill>
                )}
              </Td>
              <Td><span onClick={(e) => e.stopPropagation()}>
                {t.next_run && t.status === "active" && can("tasks", "edit") && <CompleteButton task={t} />}</span></Td>
            </tr>
          ))}
        </Table>
      )}
      {adding && <NewTaskModal onClose={() => setAdding(false)} />}
      {openId && <TaskDrawer id={openId} onClose={() => setOpenId(null)} />}
    </>
  );
}

function CalendarView() {
  const now = new Date();
  const [month, setMonth] = useState(`${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`);
  const { data, isLoading } = useQuery({
    queryKey: ["tasks-calendar", month], queryFn: () => get<CalendarRun[]>(`/tasks/calendar?month=${month}`) });
  const shift = (delta: number) => {
    const [y, m] = month.split("-").map(Number);
    const d = new Date(y, m - 1 + delta, 1);
    setMonth(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`);
  };
  const monthLabel = new Date(`${month}-01T00:00:00`).toLocaleDateString(undefined, { month: "long", year: "numeric" });
  const rows = data ?? [];
  const byDay = new Map<string, CalendarRun[]>();
  for (const r of rows) {
    const day = r.due_at.slice(0, 10);
    byDay.set(day, [...(byDay.get(day) ?? []), r]);
  }
  const days = [...byDay.keys()].sort();

  return (
    <>
      <div className="mb-4 flex items-center gap-3">
        <button onClick={() => shift(-1)} className="btn py-1.5 px-2.5">←</button>
        <div className="text-body font-semibold">{monthLabel}</div>
        <button onClick={() => shift(1)} className="btn py-1.5 px-2.5">→</button>
      </div>
      {isLoading ? <Loading /> : days.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-8 text-center text-sm text-txt3">
          Nothing due in {monthLabel}.
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {days.map((day) => (
            <Card key={day}>
              <div className="eyebrow mb-2">{new Date(`${day}T00:00:00`).toLocaleDateString(undefined,
                { weekday: "long", day: "numeric", month: "long" })}</div>
              <div className="flex flex-col gap-1.5">
                {(byDay.get(day) ?? []).map((r) => (
                  <div key={r.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
                    <span className="min-w-0 flex-1 truncate font-medium">{r.title}</span>
                    <Pill tone={r.status}>{nice(r.status)}</Pill>
                  </div>))}
              </div>
            </Card>))}
        </div>
      )}
    </>
  );
}

// 1.4.0 #67: the tab lives in the URL so `/tasks?tab=annual&year=2027` deep-links.
const TABS = { list: "list", calendar: "calendar", annual: "Annual calendar" } as const;
type TabKey = keyof typeof TABS;

export default function Tasks() {
  const [params, setParams] = useSearchParams();
  const tab: TabKey = (params.get("tab") ?? "") in TABS ? (params.get("tab") as TabKey) : "list";
  const setTab = (tt: TabKey) => setParams(tt === "list" ? {} : { tab: tt });
  return (
    <>
      <PageHead eyebrow="Compliance calendar" title="Tasks"
        lead="Recurring obligations generate dated tasks. Completing one attaches the artifact it produces — turning cadence into evidence." />
      <div className="mb-5 flex gap-1 border-b border-bd">
        {(Object.keys(TABS) as TabKey[]).map((tt) => (
          <button key={tt} onClick={() => setTab(tt)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium capitalize",
              tab === tt ? "border-accent text-ink" : "border-transparent text-txt2")}>
            {TABS[tt]}</button>))}
      </div>
      {tab === "list" ? <TaskList /> : tab === "calendar" ? <CalendarView /> : <AnnualCalendar />}
    </>
  );
}
