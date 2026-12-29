import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { inputCls, Modal } from "../../lib/ui";
import { LookupSelect, OwnerSelect } from "../registers/Registers";
import { ControlPicker } from "../../components/ControlPicker";
import { Activity, FREQUENCIES, PRESETS, TaskLite, UNIT, invalidateCalendar, presetOf } from "./compliance";

/** Add or edit a compliance calendar series (1.4.0 #67). Moved here unchanged from
 * admin/AnnualCalendar.tsx in 1.6.0 #91. */
export function ActivityModal({ activity, onClose, onSaved }: {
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
