import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, Download, Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { cn, inputCls, Loading, Pill } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { LookupSelect, OwnerSelect } from "../registers/Registers";
import { DataTable, Column } from "../../components/DataTable";
import { ActivityModal } from "../calendar/ActivityModal";
import { OccurrenceDrawer } from "../calendar/OccurrenceDrawer";
import { Activity, Occurrence, STATUS_LABEL, STATUS_TONE, invalidateCalendar } from "../calendar/compliance";

/**
 * 1.4.0 #67 — the annual cybersecurity calendar's management side.
 *
 * 1.6.0 #91 merged its year grid into the Cyber calendar (pages/calendar/), so this file no
 * longer renders a tab. What stays is everything that manages the series and its reports, shown
 * as the Cyber calendar's "Compliance activities" panel: the series list (add, edit, archive,
 * delete), the occurrence list, the filters, and the CSV/PDF/ICS exports. Filters are panel
 * state, and every export sends the same query string the panel shows, so a download is what is
 * on screen. The endpoints are unchanged.
 */

// Old imports keep working: the drawer and the series form moved to pages/calendar/.
export { OccurrenceDrawer } from "../calendar/OccurrenceDrawer";
export { ActivityModal } from "../calendar/ActivityModal";

type Filters = {
  activity_type: string; department: string; owner_person_id: string; status: string;
  include_tasks: boolean;
};

const EMPTY_FILTERS: Filters = {
  activity_type: "", department: "", owner_person_id: "", status: "", include_tasks: false,
};

function queryString(year: number, f: Filters): string {
  const p = new URLSearchParams({ year: String(year) });
  if (f.activity_type) p.set("activity_type", f.activity_type);
  if (f.department) p.set("department", f.department);
  if (f.owner_person_id) p.set("owner_person_id", f.owner_person_id);
  if (f.status) p.set("status", f.status);
  if (f.include_tasks) p.set("include_tasks", "true");
  return p.toString();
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

// ── the occurrence list ────────────────────────────────────────────────────────────────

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

// ── the series list ────────────────────────────────────────────────────────────────────

function SeriesActions({ a, onEdit }: { a: Activity; onEdit: (a: Activity) => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const [err, setErr] = useState("");
  const op = useMutation({
    mutationFn: (kind: "archive" | "restore" | "delete") => {
      const base = `/compliance-calendar/activities/${a.id}`;
      if (kind === "delete") return api.delete(base);
      return api.patch(base, { status: kind === "archive" ? "ARCHIVED" : "ACTIVE" });
    },
    onSuccess: () => { setErr(""); invalidateCalendar(qc); },
    onError: (e: any) => setErr(errText(e, "Could not update the series.")),
  });
  const btn = "rounded-md px-2 py-1 text-label font-medium text-txt2 hover:bg-canvas hover:text-ink disabled:opacity-50";
  return (
    <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
      {can("tasks", "edit") && <button className={btn} onClick={() => onEdit(a)}>Edit</button>}
      {can("tasks", "edit") && a.status === "ACTIVE" && (
        <button className={btn} disabled={op.isPending}
          onClick={() => { if (confirm(`Archive "${a.title}"? Open future occurrences are removed; history is kept.`)) op.mutate("archive"); }}>
          Archive</button>)}
      {can("tasks", "edit") && a.status === "ARCHIVED" && (
        <button className={btn} disabled={op.isPending} onClick={() => op.mutate("restore")}>Restore</button>)}
      {can("tasks", "delete") && (
        <button className={cn(btn, "hover:text-bad")} disabled={op.isPending}
          onClick={() => { if (confirm(`Delete the whole "${a.title}" series? This cannot be undone.`)) op.mutate("delete"); }}>
          Delete</button>)}
      {err && <span role="alert" className="ml-1 max-w-[220px] text-caption text-bad">{err}</span>}
    </div>
  );
}

function SeriesList({ rows, onEdit }: { rows: Activity[]; onEdit: (a: Activity) => void }) {
  const can = useCan();
  const n = (a: Activity, k: keyof NonNullable<Activity["counts"]>) => a.counts?.[k] ?? 0;
  const columns: Column<Activity>[] = [
    { key: "title", label: "Series", sortValue: (a) => a.title.toLowerCase(),
      render: (a) => (
        <div className="min-w-0">
          <div className={cn("font-medium", a.status === "ARCHIVED" && "text-txt3")}>{a.title}</div>
          <div className="text-caption text-txt3">{a.activity_type}{a.department ? ` · ${a.department}` : ""}</div>
        </div>) },
    { key: "recurrence", label: "Recurrence", sortValue: (a) => a.recurrence,
      render: (a) => <span className="text-txt2">{a.recurrence}</span> },
    { key: "owner", label: "Owner", sortValue: (a) => a.owner_name ?? "",
      render: (a) => <span className="text-txt2">{a.owner_name ?? "—"}</span> },
    { key: "progress", label: "This year", sortValue: (a) => n(a, "OVERDUE") * 1000 + n(a, "PLANNED"),
      render: (a) => (
        <div className="flex flex-wrap gap-1">
          {n(a, "OVERDUE") > 0 && <Pill tone="bad">{n(a, "OVERDUE")} overdue</Pill>}
          {n(a, "PLANNED") + n(a, "IN_PROGRESS") > 0 && <Pill tone="na">{n(a, "PLANNED") + n(a, "IN_PROGRESS")} open</Pill>}
          {n(a, "DONE") > 0 && <Pill tone="ok">{n(a, "DONE")} done</Pill>}
          {a.status === "ARCHIVED" && <Pill tone="na">Archived</Pill>}
        </div>) },
    { key: "task", label: "Linked task", render: (a) => <span className="text-txt2">{a.task_title ?? "—"}</span> },
    { key: "actions", label: "", render: (a) => <SeriesActions a={a} onEdit={onEdit} /> },
  ];
  return (
    <DataTable rows={rows} getId={(a) => a.id} columns={columns}
      onRowClick={can("tasks", "edit") ? onEdit : undefined}
      emptyMessage="No compliance activities in this year with these filters." />
  );
}

// ── the panel ──────────────────────────────────────────────────────────────────────────

/** The Cyber calendar's "Compliance activities" panel. `onBusyChange` tells the host modal that
 * a nested drawer or form is open, so one Escape closes only the innermost layer. */
export function ComplianceActivities({ initialYear, onBusyChange }: {
  initialYear: number; onBusyChange?: (busy: boolean) => void;
}) {
  const can = useCan();
  const thisYear = new Date().getFullYear();
  const [year, setYear] = useState(initialYear);
  const [view, setView] = useState<"series" | "occurrences">("series");
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<Activity | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const busy = adding || !!editing || !!openId;
  useEffect(() => { onBusyChange?.(busy); }, [busy, onBusyChange]);

  const years = useQuery({ queryKey: ["compliance-calendar", "years"],
    queryFn: () => get<{ years: number[]; current: number }>("/compliance-calendar/years") });
  const yearOptions = useMemo(
    () => [...new Set([...(years.data?.years ?? [thisYear, thisYear + 1]), year])].sort((a, b) => a - b),
    [years.data, year, thisYear]);
  const qs = queryString(year, filters);
  const occ = useQuery({ queryKey: ["compliance-calendar", "occurrences", qs], enabled: view === "occurrences",
    queryFn: () => get<{ occurrences: Occurrence[] }>(`/compliance-calendar/occurrences?${qs}`) });
  // The series list takes the same filters minus include_tasks (series are never task runs).
  const actQs = (() => { const p = new URLSearchParams(qs); p.delete("include_tasks"); return p.toString(); })();
  const acts = useQuery({ queryKey: ["compliance-calendar", "activities", actQs], enabled: view === "series",
    queryFn: () => get<Activity[]>(`/compliance-calendar/activities?${actQs}`) });
  const current = view === "series" ? acts : occ;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-label font-medium text-txt2">Year
            <select value={year} onChange={(e) => setYear(Number(e.target.value))} aria-label="Year"
              className={inputCls + " w-28"}>
              {yearOptions.map((y) => <option key={y} value={y}>{y}</option>)}
            </select></label>
          <div role="tablist" aria-label="Show" className="inline-flex rounded-lg border border-bd bg-canvas p-0.5">
            {(["series", "occurrences"] as const).map((v) => (
              <button key={v} role="tab" aria-selected={view === v} onClick={() => setView(v)}
                className={cn("rounded-md px-3 py-1 text-label font-semibold",
                  view === v ? "bg-paper text-ink shadow-card" : "text-txt2 hover:text-ink")}>
                {v === "series" ? "Series" : "Occurrences"}</button>))}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <ExportMenu year={year} filters={filters} />
          {can("tasks", "add") && (
            <button onClick={() => setAdding(true)} className="btn btn-primary">
              <Plus size={15} strokeWidth={2.4} /> Add activity</button>)}
        </div>
      </div>
      <FiltersBar f={filters} set={setFilters} />
      {current.isLoading ? <Loading /> : current.isError ? (
        <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{errText(current.error, "Could not load the calendar.")}</div>
      ) : view === "series" ? (
        <SeriesList rows={acts.data ?? []} onEdit={setEditing} />
      ) : (
        <YearList rows={occ.data?.occurrences ?? []} onOpen={(o) => setOpenId(o.id)} />
      )}
      {adding && <ActivityModal onClose={() => setAdding(false)} />}
      {editing && <ActivityModal activity={editing} onClose={() => setEditing(null)} />}
      {openId && <OccurrenceDrawer id={openId} onClose={() => setOpenId(null)} />}
    </div>
  );
}
