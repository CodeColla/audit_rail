import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ChevronDown, Download, Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { UploadTooLarge, MAX_UPLOAD_MB } from "../../lib/evidence";
import { cn, inputCls, Card, Drawer, Loading, Modal, Pill, Segment } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { LookupSelect, OwnerSelect } from "../registers/Registers";
import { AttachmentLink } from "../../components/AttachmentLink";
import { DataTable, Column } from "../../components/DataTable";
import { ControlPicker } from "../../components/ControlPicker";

/**
 * 1.4.0 #67 — the annual cybersecurity calendar, the third tab of Tasks (`?tab=annual`).
 *
 * The year and the Calendar/List view live in the URL (`&year=&view=`) so a link to "the
 * 2027 list" opens exactly that. Filters are page state: they reset with the tab, and every
 * export sends the same query string the screen used, so a download is what is on screen.
 */

type EffStatus = "PLANNED" | "IN_PROGRESS" | "DONE" | "SKIPPED" | "OVERDUE";
type Occurrence = {
  id: string; kind: "activity" | "task_run"; activity_id: string | null; title: string;
  activity_type: string | null; department: string | null;
  owner_person_id: string | null; owner_name: string | null;
  due_date: string; rescheduled_from: string | null;
  status: string; effective_status: EffStatus;
  frequency: string | null; interval_count: number | null; recurrence: string;
  notes: string | null; completed_at: string | null;
  evidence_id: string | null; evidence_title: string | null;
  task_id: string | null; task_title: string | null;
  task_run_id: string | null; task_run_status: string | null;
  control_id: string | null; activity_status: string | null; read_only: boolean;
};
type Activity = {
  id: string; title: string; description: string | null; activity_type: string;
  department: string | null; owner_person_id: string | null; owner_name: string | null;
  start_date: string; end_date: string | null;
  frequency: string | null; interval_count: number | null; recurrence: string;
  task_id: string | null; task_title: string | null;
  control_id: string | null; control_code: string | null; control_statement: string | null;
  status: "ACTIVE" | "ARCHIVED";
};
type Filters = {
  activity_type: string; department: string; owner_person_id: string; status: string;
  include_tasks: boolean;
};
type TaskLite = { id: string; title: string };
type Ev = { id: string; title: string };

const EMPTY_FILTERS: Filters = {
  activity_type: "", department: "", owner_person_id: "", status: "", include_tasks: false,
};
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
  "September", "October", "November", "December"];
const STATUS_LABEL: Record<EffStatus, string> = {
  PLANNED: "Planned", IN_PROGRESS: "In progress", DONE: "Done", SKIPPED: "Skipped", OVERDUE: "Overdue",
};
/** The PLAN §6.2 colours: overdue = bad, done = ok, planned = na, in progress = info. */
const STATUS_TONE: Record<EffStatus, string> = {
  PLANNED: "na", IN_PROGRESS: "info", DONE: "ok", SKIPPED: "na", OVERDUE: "bad",
};
const SETTABLE: { v: string; label: string; tone: string }[] = [
  { v: "PLANNED", label: "Planned", tone: "na" },
  { v: "IN_PROGRESS", label: "In progress", tone: "info" },
  { v: "DONE", label: "Done", tone: "ok" },
  { v: "SKIPPED", label: "Skipped", tone: "na" },
];

/** UI presets over the API's frequency × interval. Half-yearly is MONTHLY × 6 (PLAN §5.2). */
const PRESETS = [
  { key: "once", label: "One-off", frequency: "", interval: 1 },
  { key: "monthly", label: "Monthly", frequency: "MONTHLY", interval: 1 },
  { key: "quarterly", label: "Quarterly", frequency: "QUARTERLY", interval: 1 },
  { key: "half", label: "Half-yearly", frequency: "MONTHLY", interval: 6 },
  { key: "yearly", label: "Yearly", frequency: "YEARLY", interval: 1 },
  { key: "custom", label: "Custom", frequency: "", interval: 1 },
] as const;
const FREQUENCIES = ["DAILY", "WEEKLY", "MONTHLY", "QUARTERLY", "YEARLY"] as const;
const UNIT: Record<string, string> = {
  DAILY: "day(s)", WEEKLY: "week(s)", MONTHLY: "month(s)", QUARTERLY: "quarter(s)", YEARLY: "year(s)",
};

function presetOf(frequency: string | null, interval: number | null): string {
  if (!frequency) return "once";
  const hit = PRESETS.find((p) => p.key !== "custom" && p.frequency === frequency && p.interval === interval);
  return hit ? hit.key : "custom";
}

function queryString(year: number, f: Filters): string {
  const p = new URLSearchParams({ year: String(year) });
  if (f.activity_type) p.set("activity_type", f.activity_type);
  if (f.department) p.set("department", f.department);
  if (f.owner_person_id) p.set("owner_person_id", f.owner_person_id);
  if (f.status) p.set("status", f.status);
  if (f.include_tasks) p.set("include_tasks", "true");
  return p.toString();
}

const fmtDay = (d: string) =>
  new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" });

function invalidateCalendar(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: ["compliance-calendar"] });
}

// ── header pieces ──────────────────────────────────────────────────────────────────────

function ExportMenu({ year, filters }: { year: number; filters: Filters }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  async function run(ext: "csv" | "pdf" | "ics") {
    setOpen(false); setBusy(ext); setErr("");
    try {
      await downloadFile(`/compliance-calendar/export.${ext}?${queryString(year, filters)}`,
        `compliance-calendar-${year}.${ext}`);
    } catch (e: any) {
      setErr(await blobErrText(e, "Could not export."));
    } finally { setBusy(""); }
  }

  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} disabled={!!busy} aria-haspopup="menu" aria-expanded={open}
        className="btn disabled:opacity-50">
        <Download size={15} /> {busy ? `Exporting ${busy.toUpperCase()}…` : "Export"} <ChevronDown size={14} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-20 mt-1 w-44 overflow-hidden rounded-md border border-bd bg-paper shadow-drawer">
          {([["csv", "CSV (spreadsheet)"], ["pdf", "PDF (report)"], ["ics", "ICS (calendar app)"]] as const).map(([ext, label]) => (
            <button key={ext} role="menuitem" onClick={() => run(ext)}
              className="block w-full px-3 py-2 text-left text-label hover:bg-canvas">{label}</button>
          ))}
        </div>
      )}
      {err && <div role="alert" className="absolute right-0 mt-1 w-64 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
    </div>
  );
}

function FiltersBar({ f, set }: { f: Filters; set: (next: Filters) => void }) {
  const on = (k: keyof Filters) => (v: string) => set({ ...f, [k]: v });
  const active = f.activity_type || f.department || f.owner_person_id || f.status || f.include_tasks;
  return (
    <div className="mb-4 grid grid-cols-2 items-end gap-3 rounded-xl border border-bd bg-paper p-3 md:grid-cols-6">
      <label className="text-label font-medium text-txt2">Activity type
        <LookupSelect kind="calendar_activity_type" value={f.activity_type} onChange={on("activity_type")} /></label>
      <label className="text-label font-medium text-txt2">Department
        <LookupSelect kind="department" value={f.department} onChange={on("department")} /></label>
      <label className="text-label font-medium text-txt2">Owner
        <OwnerSelect value={f.owner_person_id} onChange={on("owner_person_id")} label="Owner filter" /></label>
      <label className="text-label font-medium text-txt2">Status
        <select value={f.status} onChange={(e) => on("status")(e.target.value)} className={inputCls + " mt-1"}>
          <option value="">All</option>
          <option value="planned">Planned</option>
          <option value="in_progress">In progress</option>
          <option value="done">Done</option>
          <option value="skipped">Skipped</option>
          <option value="overdue">Overdue</option>
        </select></label>
      <label className="flex items-center gap-2 pb-2 text-label font-medium text-txt2">
        <input type="checkbox" checked={f.include_tasks}
          onChange={(e) => set({ ...f, include_tasks: e.target.checked })} />
        Show tasks</label>
      <div className="pb-2 text-right">
        {active && (
          <button onClick={() => set(EMPTY_FILTERS)} className="text-label text-accent hover:underline">
            Clear filters</button>)}
      </div>
    </div>
  );
}

// ── views ──────────────────────────────────────────────────────────────────────────────

function OccurrencePill({ o, onOpen }: { o: Occurrence; onOpen: (o: Occurrence) => void }) {
  const label = `${fmtDay(o.due_date)} · ${o.title}`;
  if (o.read_only) {
    // A task run, overlaid for context only: greyed and inert; it is managed on the List tab.
    return (
      <div className="min-w-0 opacity-50" title={`Task · ${STATUS_LABEL[o.effective_status]} (read-only)`}>
        <Pill tone="na"><span className="truncate">{label}</span></Pill>
      </div>
    );
  }
  return (
    <button onClick={() => onOpen(o)} className="min-w-0 max-w-full text-left"
      title={`${o.title} — ${STATUS_LABEL[o.effective_status]}`}>
      <Pill tone={STATUS_TONE[o.effective_status]}><span className="truncate">{label}</span></Pill>
    </button>
  );
}

function YearGrid({ year, rows, onOpen }: { year: number; rows: Occurrence[]; onOpen: (o: Occurrence) => void }) {
  const byMonth = useMemo(() => {
    const m: Occurrence[][] = Array.from({ length: 12 }, () => []);
    for (const r of rows) m[Number(r.due_date.slice(5, 7)) - 1].push(r);
    return m;
  }, [rows]);
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      {MONTHS.map((name, i) => (
        <Card key={name} className="min-h-[140px]">
          <div className="mb-2 flex items-center justify-between">
            <div className="eyebrow">{name} {year}</div>
            {byMonth[i].length > 0 && <span className="text-caption text-txt3">{byMonth[i].length}</span>}
          </div>
          {byMonth[i].length === 0 ? (
            <p className="text-caption text-txt3">Nothing scheduled.</p>
          ) : (
            <div className="flex flex-col items-start gap-1">
              {byMonth[i].map((o) => <OccurrencePill key={`${o.kind}:${o.id}`} o={o} onOpen={onOpen} />)}
            </div>
          )}
        </Card>
      ))}
    </div>
  );
}

function YearList({ rows, onOpen }: { rows: Occurrence[]; onOpen: (o: Occurrence) => void }) {
  const muted = (o: Occurrence) => (o.read_only ? "text-txt3" : "");
  const columns: Column<Occurrence>[] = [
    { key: "due", label: "Due", sortValue: (o) => o.due_date,
      render: (o) => <span className={cn("font-mono text-txt2", muted(o))}>{o.due_date}</span> },
    { key: "title", label: "Activity", sortValue: (o) => o.title.toLowerCase(),
      render: (o) => (
        <span className={cn("font-medium", muted(o))}>
          {o.read_only && <span className="mr-1 text-caption font-semibold uppercase">Task ·</span>}{o.title}
        </span>) },
    { key: "type", label: "Type", sortValue: (o) => o.activity_type ?? "",
      render: (o) => <span className={muted(o)}>{o.activity_type ?? "—"}</span> },
    { key: "dept", label: "Department", sortValue: (o) => o.department ?? "",
      render: (o) => <span className={muted(o)}>{o.department ?? "—"}</span> },
    { key: "owner", label: "Owner", sortValue: (o) => o.owner_name ?? "",
      render: (o) => <span className={muted(o)}>{o.owner_name ?? "—"}</span> },
    { key: "recurrence", label: "Recurrence", render: (o) => <span className="text-txt2">{o.recurrence}</span> },
    { key: "status", label: "Status", sortValue: (o) => o.effective_status,
      render: (o) => <Pill tone={o.read_only ? "na" : STATUS_TONE[o.effective_status]}>{STATUS_LABEL[o.effective_status]}</Pill> },
    { key: "task", label: "Linked task",
      render: (o) => <span className="text-txt2">{o.read_only ? "—" : (o.task_title ?? "—")}</span> },
  ];
  return (
    <DataTable rows={rows} getId={(o) => `${o.kind}:${o.id}`} columns={columns}
      onRowClick={(o) => { if (!o.read_only) onOpen(o); }}
      emptyMessage="Nothing scheduled for this year with these filters." />
  );
}

// ── add / edit an activity ─────────────────────────────────────────────────────────────

function ActivityModal({ activity, onClose, onSaved }: {
  activity?: Activity; onClose: () => void; onSaved?: (id: string) => void;
}) {
  const qc = useQueryClient();
  const editing = !!activity;
  const [f, setF] = useState({
    title: activity?.title ?? "", activity_type: activity?.activity_type ?? "",
    department: activity?.department ?? "", owner_person_id: activity?.owner_person_id ?? "",
    start_date: activity?.start_date?.slice(0, 10) ?? "", end_date: activity?.end_date?.slice(0, 10) ?? "",
    description: activity?.description ?? "",
    preset: presetOf(activity?.frequency ?? null, activity?.interval_count ?? null),
    frequency: activity?.frequency ?? "MONTHLY", interval_count: String(activity?.interval_count ?? 1),
    task_id: activity?.task_id ?? "", create_task: false, scope: "future",
  });
  const [control, setControl] = useState<{ id: string; code: string } | null>(
    activity?.control_id ? { id: activity.control_id, code: activity.control_code ?? "control" } : null);
  const [picking, setPicking] = useState(false);
  const [err, setErr] = useState("");
  const set = (k: keyof typeof f) => (v: string | boolean) => setF((cur) => ({ ...cur, [k]: v }));
  const tasks = useQuery({ queryKey: ["tasks", "all"], queryFn: () => get<TaskLite[]>("/tasks?status=all") });

  const recurrence = (): { frequency: string | null; interval_count: number | null } => {
    if (f.preset === "custom") return { frequency: f.frequency, interval_count: Math.max(1, +f.interval_count || 1) };
    const p = PRESETS.find((x) => x.key === f.preset)!;
    return p.frequency ? { frequency: p.frequency, interval_count: p.interval } : { frequency: null, interval_count: null };
  };
  const rec = recurrence();
  const scheduleChanged = editing && (
    f.start_date !== activity!.start_date.slice(0, 10) || (f.end_date || null) !== (activity!.end_date?.slice(0, 10) ?? null)
    || rec.frequency !== activity!.frequency || rec.interval_count !== activity!.interval_count);

  const save = useMutation({
    mutationFn: async () => {
      const body = {
        title: f.title, activity_type: f.activity_type, department: f.department || null,
        owner_person_id: f.owner_person_id || null, start_date: f.start_date,
        end_date: rec.frequency ? (f.end_date || null) : null, description: f.description || null,
        ...rec, task_id: f.task_id || null, control_id: control?.id ?? null,
      };
      if (editing) {
        await api.patch(`/compliance-calendar/activities/${activity!.id}?scope=${f.scope}`, body);
        return activity!.id;
      }
      const r = await api.post("/compliance-calendar/activities",
        { ...body, create_task: f.create_task && !f.task_id });
      return r.data.id as string;
    },
    onSuccess: (id) => {
      invalidateCalendar(qc);
      qc.invalidateQueries({ queryKey: ["tasks"] });
      onSaved?.(id);
      onClose();
    },
    onError: (e: any) => setErr(errText(e, editing ? "Could not save the activity." : "Could not add the activity.")),
  });
  const ready = f.title.trim() && f.activity_type && f.start_date;
  const submit = (e: FormEvent) => { e.preventDefault(); setErr(""); if (ready) save.mutate(); };

  return (
    <Modal open onClose={onClose} title={editing ? "Edit series" : "Add activity"} size="lg">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="text-sm font-medium">Title *
          <input required value={f.title} onChange={(e) => set("title")(e.target.value)}
            className={inputCls + " mt-1"} placeholder="Quarterly VAPT of internet-facing systems" /></label>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Type *
            <LookupSelect kind="calendar_activity_type" value={f.activity_type} onChange={set("activity_type")} /></label>
          <label className="text-sm font-medium">Department
            <LookupSelect kind="department" value={f.department} onChange={set("department")} /></label>
          <label className="text-sm font-medium">Owner
            <OwnerSelect value={f.owner_person_id} onChange={set("owner_person_id")} label="Activity owner" /></label>
          <label className="text-sm font-medium">{rec.frequency ? "Starts on *" : "Due on *"}
            <input type="date" required value={f.start_date} onChange={(e) => set("start_date")(e.target.value)}
              className={inputCls + " mt-1"} /></label>
          <label className="text-sm font-medium">Recurrence
            <select value={f.preset} onChange={(e) => set("preset")(e.target.value)} className={inputCls + " mt-1"}>
              {PRESETS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
            </select></label>
          {rec.frequency ? (
            <label className="text-sm font-medium">Ends on <span className="text-txt3">(optional)</span>
              <input type="date" value={f.end_date} min={f.start_date || undefined}
                onChange={(e) => set("end_date")(e.target.value)} className={inputCls + " mt-1"} /></label>
          ) : <div />}
          {f.preset === "custom" && (
            <div className="col-span-2 flex items-end gap-2 text-sm font-medium">
              <label className="w-24">Every
                <input type="number" min={1} value={f.interval_count}
                  onChange={(e) => set("interval_count")(e.target.value)} className={inputCls + " mt-1"} /></label>
              <label className="flex-1">Unit
                <select value={f.frequency} onChange={(e) => set("frequency")(e.target.value)} className={inputCls + " mt-1"}>
                  {FREQUENCIES.map((fr) => <option key={fr} value={fr}>{UNIT[fr]}</option>)}
                </select></label>
            </div>)}
        </div>
        <label className="text-sm font-medium">Description
          <textarea value={f.description} onChange={(e) => set("description")(e.target.value)}
            className={inputCls + " mt-1 min-h-[56px]"} /></label>

        <div className="grid grid-cols-2 gap-3">
          <div className="text-sm font-medium">Linked control <span className="text-txt3">(optional)</span>
            <div className="mt-1 flex items-center gap-2">
              {control ? (
                <>
                  <span className="font-mono text-label font-semibold text-accent">{control.code}</span>
                  <button type="button" onClick={() => setControl(null)} className="text-caption text-txt3 underline">Remove</button>
                </>
              ) : (
                <button type="button" onClick={() => setPicking((p) => !p)} className="btn py-1.5 text-label">Link a control</button>
              )}
            </div>
          </div>
          <label className="text-sm font-medium">Linked task <span className="text-txt3">(optional)</span>
            <select value={f.task_id} onChange={(e) => set("task_id")(e.target.value)} className={inputCls + " mt-1"}>
              <option value="">— none —</option>
              {(tasks.data ?? []).map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
            </select></label>
        </div>
        {picking && <ControlPicker onPick={(c) => { setControl({ id: c.id, code: c.code }); setPicking(false); }}
          onClose={() => setPicking(false)} />}
        {!editing && (
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={f.create_task && !f.task_id} disabled={!!f.task_id}
              onChange={(e) => set("create_task")(e.target.checked)} />
            Create linked task <span className="text-caption text-txt3">— a task with the same recurrence, assigned to the owner</span>
          </label>)}
        {scheduleChanged && (
          <fieldset className="rounded-md border border-bd p-3 text-sm">
            <legend className="px-1 text-label font-medium">Apply the new schedule to</legend>
            <label className="flex items-center gap-2"><input type="radio" checked={f.scope === "future"}
              onChange={() => set("scope")("future")} /> Open occurrences from today onwards</label>
            <label className="mt-1 flex items-center gap-2"><input type="radio" checked={f.scope === "all"}
              onChange={() => set("scope")("all")} /> Every open occurrence, overdue ones included</label>
            <p className="mt-1 text-caption text-txt3">Done and skipped occurrences are always kept as they are.</p>
          </fieldset>)}
        {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!ready || save.isPending} className="btn btn-primary justify-center disabled:opacity-50">
          {save.isPending ? "Saving…" : editing ? "Save series" : "Add activity"}</button>
      </form>
    </Modal>
  );
}

// ── the occurrence drawer ──────────────────────────────────────────────────────────────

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

function OccurrenceDrawer({ id, onClose }: { id: string; onClose: () => void }) {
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

// ── the tab ────────────────────────────────────────────────────────────────────────────

export default function AnnualCalendar() {
  const can = useCan();
  const [params, setParams] = useSearchParams();
  const thisYear = new Date().getFullYear();
  const year = Number(params.get("year")) || thisYear;
  const view = params.get("view") === "list" ? "list" : "calendar";
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);

  const setParam = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    next.set("tab", "annual");
    next.set(k, v);
    setParams(next, { replace: true });
  };

  const years = useQuery({ queryKey: ["compliance-calendar", "years"],
    queryFn: () => get<{ years: number[]; current: number }>("/compliance-calendar/years") });
  const yearOptions = useMemo(
    () => [...new Set([...(years.data?.years ?? [thisYear, thisYear + 1]), year])].sort((a, b) => a - b),
    [years.data, year, thisYear]);
  const qs = queryString(year, filters);
  const occ = useQuery({ queryKey: ["compliance-calendar", "occurrences", qs],
    queryFn: () => get<{ occurrences: Occurrence[] }>(`/compliance-calendar/occurrences?${qs}`) });
  const rows = occ.data?.occurrences ?? [];
  const open = (o: Occurrence) => setOpenId(o.id);

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-label font-medium text-txt2">Year
            <select value={year} onChange={(e) => setParam("year", e.target.value)} aria-label="Year"
              className={inputCls + " w-28"}>
              {yearOptions.map((y) => <option key={y} value={y}>{y}</option>)}
            </select></label>
          <Segment value={view} onChange={(v) => setParam("view", v)}
            options={[{ v: "calendar", label: "Calendar", tone: "info" }, { v: "list", label: "List", tone: "info" }]} />
        </div>
        <div className="flex items-center gap-2">
          <ExportMenu year={year} filters={filters} />
          {can("tasks", "add") && (
            <button onClick={() => setAdding(true)} className="btn btn-primary">
              <Plus size={15} strokeWidth={2.4} /> Add activity</button>)}
        </div>
      </div>
      <FiltersBar f={filters} set={setFilters} />
      {occ.isLoading ? <Loading /> : occ.isError ? (
        <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{errText(occ.error, "Could not load the calendar.")}</div>
      ) : view === "calendar" ? (
        <YearGrid year={year} rows={rows} onOpen={open} />
      ) : (
        <YearList rows={rows} onOpen={open} />
      )}
      {adding && <ActivityModal onClose={() => setAdding(false)} />}
      {openId && <OccurrenceDrawer id={openId} onClose={() => setOpenId(null)} />}
    </>
  );
}
