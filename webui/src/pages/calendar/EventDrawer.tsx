import { FormEvent, ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { cn, inputCls, Card, Drawer, Loading, Modal, Pill } from "../../lib/ui";
import { useCan } from "../../lib/auth";
import { LookupSelect, OwnerSelect } from "../registers/Registers";
import { AgendaRow } from "./AgendaList";
import { LayerDot } from "./EventPill";
import { FeedEvent, LAYER_META, STATUS_META, dayOrder, longDay, whenLabel } from "./model";

export type CustomEvent = {
  id: string; title: string; description: string | null; category: string;
  starts_on: string; ends_on: string; all_day: boolean;
  owner_person_id: string | null; owner_name: string | null;
  created_at: string; updated_at: string; event: FeedEvent;
};

/** What "Open record" is called and what you do there, per source. */
const RECORD: Record<string, { noun: string; hint?: string }> = {
  task_run: { noun: "task", hint: "Complete it, attach its evidence or backfill a year from the task." },
  finding: { noun: "finding", hint: "Track the corrective action and close it from the finding." },
  treatment_action: { noun: "risk", hint: "Treatment actions are updated on their risk." },
  document_review: { noun: "document", hint: "Publishing a reviewed version sets the next review date." },
  policy_review: { noun: "policies" },
  risk_review: { noun: "risk", hint: "Re-score the risk to record the review." },
  vapt_scan: { noun: "scan schedules", hint: "Scheduled scans start on their own on this day." },
  certificate: { noun: "certificate", hint: "Renewing it records the successor and its new expiry." },
  vendor_assessment: { noun: "third party", hint: "Reassess the vendor before this date." },
  training: { noun: "training", hint: "Assignments are tracked per person on the Training page." },
  audit_period: { noun: "audit" },
  rights_request: { noun: "rights request", hint: "The statutory deadline; extend or close it from the request." },
  dpia_review: { noun: "DPIA", hint: "Amend the approved DPIA to record its review." },
};

const invalidateFeed = (qc: ReturnType<typeof useQueryClient>) =>
  qc.invalidateQueries({ queryKey: ["cyber-calendar"] });

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[104px_1fr] gap-x-3 gap-y-2 text-label">
      {rows.filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-txt3">{k}</dt><dd className="min-w-0 break-words text-ink">{v}</dd>
        </div>))}
    </dl>
  );
}

function Badges({ e }: { e: FeedEvent }) {
  const st = STATUS_META[e.status];
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2 py-[3px] text-caption font-semibold",
        LAYER_META[e.layer].chipOn, LAYER_META[e.layer].text)}>
        <LayerDot layer={e.layer} /> {LAYER_META[e.layer].label}</span>
      <Pill tone={st.tone}>{st.label}</Pill>
    </div>
  );
}

/** Any feed item that is not a compliance occurrence or a custom event: read-only facts and a
 * way to the record that owns it, which is where it is worked. */
export function EventDrawer({ e, onClose }: { e: FeedEvent; onClose: () => void }) {
  const rec = RECORD[e.source] ?? { noun: "record" };
  return (
    <Drawer open onClose={onClose} sub={e.kind.toUpperCase()} title={e.title}>
      <Badges e={e} />
      <Card>
        <Facts rows={[["When", whenLabel(e)], ["Type", e.kind], ["Owner", e.owner ?? "—"], ["Details", e.detail]]} />
      </Card>
      {e.status === "overdue" && (
        <p className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">Past its date and still open.</p>)}
      {rec.hint && <p className="text-label text-txt2">{rec.hint}</p>}
      {e.href && (
        <Link to={e.href} className="btn btn-primary w-fit">
          Open {rec.noun} <ArrowUpRight size={15} strokeWidth={2.2} /></Link>)}
    </Drawer>
  );
}

// ── custom events ───────────────────────────────────────────────────────────────────────

export function CustomEventDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["cyber-calendar", "custom-event", id],
    queryFn: () => get<CustomEvent>(`/cyber-calendar/custom-events/${id}`), retry: false });
  const del = useMutation({
    mutationFn: () => api.delete(`/cyber-calendar/custom-events/${id}`),
    onSuccess: () => {
      onClose();
      qc.removeQueries({ queryKey: ["cyber-calendar", "custom-event", id] });
      invalidateFeed(qc);
    },
    onError: (e: any) => setErr(errText(e, "Could not delete the event.")),
  });
  if (q.isError) return (
    <Drawer open onClose={onClose} title="Event not found">
      <p className="text-sm text-txt3">This event no longer exists, or it belongs to another organisation.</p>
    </Drawer>);
  const ev = q.data;
  if (!ev) return <Drawer open onClose={onClose} title="Loading…"><Loading /></Drawer>;
  return (
    // While the edit form is open, Escape belongs to the form alone.
    <Drawer open onClose={editing ? () => {} : onClose} sub={ev.category.toUpperCase()} title={ev.title}>
      <Badges e={ev.event} />
      {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <Card>
        <Facts rows={[["When", whenLabel(ev.event)], ["Category", ev.category], ["Owner", ev.owner_name ?? "—"],
          ["Visible to", "Everyone in the organisation who can see the calendar"]]} />
      </Card>
      {ev.description && (
        <Card>
          <div className="eyebrow mb-1.5">Notes</div>
          <p className="whitespace-pre-wrap text-sm text-txt2">{ev.description}</p>
        </Card>)}
      <div className="flex flex-wrap gap-2">
        {can("tasks", "edit") && <button onClick={() => setEditing(true)} className="btn btn-primary py-1.5">Edit event</button>}
        {can("tasks", "delete") && (
          <button onClick={() => { if (confirm(`Delete "${ev.title}"? This cannot be undone.`)) del.mutate(); }}
            disabled={del.isPending} className="btn py-1.5 text-bad hover:border-bad disabled:opacity-50">Delete</button>)}
      </div>
      {editing && <EventFormModal existing={ev} onClose={() => setEditing(false)} />}
    </Drawer>
  );
}

export function EventFormModal({ existing, day, onClose, onSaved }: {
  existing?: CustomEvent; day?: string; onClose: () => void; onSaved?: (id: string) => void;
}) {
  const qc = useQueryClient();
  const start = existing?.starts_on ?? day ?? "";
  const end = existing?.ends_on ?? start;
  const [f, setF] = useState({
    title: existing?.title ?? "", category: existing?.category ?? "Org event",
    all_day: existing?.all_day ?? true,
    start_day: start.slice(0, 10), end_day: end.slice(0, 10),
    start_time: start.length > 10 ? start.slice(11, 16) : "09:00",
    end_time: end.length > 10 ? end.slice(11, 16) : "10:00",
    owner_person_id: existing?.owner_person_id ?? "", description: existing?.description ?? "",
  });
  const [err, setErr] = useState("");
  const set = <K extends keyof typeof f>(k: K) => (v: (typeof f)[K]) => setF((cur) => ({ ...cur, [k]: v }));
  const startsOn = f.all_day ? f.start_day : `${f.start_day}T${f.start_time}`;
  const endsOn = f.all_day ? (f.end_day || f.start_day) : `${f.end_day || f.start_day}T${f.end_time}`;
  const backwards = !!f.start_day && endsOn < startsOn;

  const save = useMutation({
    mutationFn: async () => {
      const body = { title: f.title, category: f.category || null, all_day: f.all_day,
        starts_on: startsOn, ends_on: endsOn, owner_person_id: f.owner_person_id || null,
        description: f.description || null };
      const r = existing ? await api.patch(`/cyber-calendar/custom-events/${existing.id}`, body)
        : await api.post("/cyber-calendar/custom-events", body);
      return r.data.id as string;
    },
    onSuccess: (id) => { invalidateFeed(qc); onSaved?.(id); onClose(); },
    onError: (e: any) => setErr(errText(e, existing ? "Could not save the event." : "Could not add the event.")),
  });
  const ready = f.title.trim() && f.start_day && !backwards;
  const submit = (e: FormEvent) => { e.preventDefault(); setErr(""); if (ready) save.mutate(); };

  return (
    <Modal open onClose={onClose} title={existing ? "Edit event" : "New event"} size="lg">
      <form onSubmit={submit} className="flex flex-col gap-3.5">
        <label className="text-sm font-medium">Title *
          <input required autoFocus value={f.title} onChange={(e) => set("title")(e.target.value)}
            className={inputCls + " mt-1"} placeholder="Year-end change freeze" maxLength={200} /></label>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="text-sm font-medium">Category
            <LookupSelect kind="calendar_event_category" value={f.category} onChange={set("category")} /></label>
          <label className="text-sm font-medium">Owner <span className="text-txt3">(optional)</span>
            <OwnerSelect value={f.owner_person_id} onChange={set("owner_person_id")} label="Event owner" /></label>
        </div>
        <fieldset className="rounded-lg border border-bd p-3">
          <legend className="px-1 text-label font-medium text-txt2">When</legend>
          <label className="mb-2.5 flex w-fit items-center gap-2 text-sm">
            <input type="checkbox" checked={f.all_day} onChange={(e) => set("all_day")(e.target.checked)} />
            All day</label>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex gap-2">
              <label className="flex-1 text-sm font-medium">Starts *
                <input type="date" required value={f.start_day}
                  onChange={(e) => {
                    const v = e.target.value;
                    // Keep a one-day event one day long while its start is being picked.
                    setF((cur) => ({ ...cur, start_day: v,
                      end_day: !cur.end_day || cur.end_day === cur.start_day || cur.end_day < v ? v : cur.end_day }));
                  }}
                  className={inputCls + " mt-1"} /></label>
              {!f.all_day && (
                <label className="w-28 text-sm font-medium">Time
                  <input type="time" required value={f.start_time} onChange={(e) => set("start_time")(e.target.value)}
                    className={inputCls + " mt-1"} /></label>)}
            </div>
            <div className="flex gap-2">
              <label className="flex-1 text-sm font-medium">Ends
                <input type="date" value={f.end_day} min={f.start_day || undefined}
                  onChange={(e) => set("end_day")(e.target.value)} className={inputCls + " mt-1"} /></label>
              {!f.all_day && (
                <label className="w-28 text-sm font-medium">Time
                  <input type="time" required value={f.end_time} onChange={(e) => set("end_time")(e.target.value)}
                    className={inputCls + " mt-1"} /></label>)}
            </div>
          </div>
          {backwards && <p role="alert" className="mt-2 text-caption text-bad">The end is before the start.</p>}
        </fieldset>
        <label className="text-sm font-medium">Notes <span className="text-txt3">(optional)</span>
          <textarea value={f.description} onChange={(e) => set("description")(e.target.value)} maxLength={4000}
            className={inputCls + " mt-1 min-h-[72px]"} placeholder="Scope, who is affected, where to find details…" /></label>
        <p className="text-caption text-txt3">Everyone in the organisation who can open the calendar sees this event.</p>
        {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button disabled={!ready || save.isPending} className="btn btn-primary disabled:opacity-50">
            {save.isPending ? "Saving…" : existing ? "Save event" : "Add event"}</button>
        </div>
      </form>
    </Modal>
  );
}

// ── one day, everything on it ───────────────────────────────────────────────────────────

export function DayListModal({ day, events, onOpen, onAdd, onClose }: {
  day: string; events: FeedEvent[]; onOpen: (e: FeedEvent) => void;
  onAdd?: () => void; onClose: () => void;
}) {
  const sorted = [...events].sort(dayOrder);
  return (
    <Modal open onClose={onClose} title={longDay(day)} size="lg">
      {sorted.length === 0 ? (
        <div className="flex flex-col items-center gap-3 py-6 text-center">
          <p className="text-sm text-txt3">Nothing on this day for the layers you have on.</p>
          {onAdd && <button onClick={onAdd} className="btn"><Plus size={15} strokeWidth={2.4} /> New event on this day</button>}
        </div>
      ) : (
        <>
          <p className="mb-2 text-caption text-txt3">{sorted.length} item{sorted.length === 1 ? "" : "s"}</p>
          <ul className="-mx-2.5 flex flex-col">
            {sorted.map((e) => <AgendaRow key={e.id} e={e} onOpen={onOpen} dense />)}
          </ul>
          {onAdd && (
            <div className="mt-3 border-t border-bd pt-3">
              <button onClick={onAdd} className="btn py-1.5"><Plus size={15} strokeWidth={2.4} /> New event on this day</button>
            </div>)}
        </>
      )}
    </Modal>
  );
}
