import { FormEvent, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download, ExternalLink, Lock, Plus, Upload } from "lucide-react";
import { api, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { AttachmentLink } from "../../components/AttachmentLink";
import { Bar, Card, cn, Drawer, Empty, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { fmtDay } from "../../lib/answerLibrary";
import {
  Assignment, contentLabel, Me, repeatsLabel, STATUS_LABEL, STATUS_TONE, todayIso, Training as TrainingT,
} from "../../lib/training";

// #31 — Training and security awareness (mockups 05 and 06). Buttons are hidden by permission;
// the API is the boundary, and it alone decides who may complete an assignment.

type Summary = { active_trainings: number; open_assignments: number; overdue: number; completed_this_year: number };
type Person = { id: string; full_name: string; department: string | null; effective_state: string };
type Dept = { department: string; count: number };

const TABS = [
  { key: "catalogue", label: "Catalogue", needsView: true },
  { key: "assignments", label: "Assignments", needsView: true },
  { key: "mine", label: "My training", needsView: false },
] as const;

function useInvalidate() {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["training"] });
    qc.invalidateQueries({ queryKey: ["dashboard"] });
  };
}

export default function Training() {
  const can = useCan();
  const canView = can("training", "view");
  const [params, setParams] = useSearchParams();
  const requested = params.get("tab") ?? (canView ? "catalogue" : "mine");
  const tab = canView ? requested : "mine";
  const [creating, setCreating] = useState(false);
  const [reportErr, setReportErr] = useState("");

  return (
    <>
      <PageHead eyebrow="Organisation" title="Training"
        lead="Security awareness and role training. Assign a course to people, track who has finished it, and keep completion as evidence."
        action={canView ? (
          <div className="flex gap-2">
            <button className="btn" data-testid="training-report"
              onClick={() => downloadFile("/training/report.pdf", "training-completion.pdf")
                .then(() => setReportErr(""), (e) => setReportErr(errText(e)))}>
              <Download size={15} /> Completion report</button>
            {can("training", "add") && (
              <button className="btn btn-primary" data-testid="training-new" onClick={() => setCreating(true)}>
                <Plus size={16} strokeWidth={2.4} /> New training</button>
            )}
          </div>
        ) : undefined} />
      {reportErr && <div role="alert" className="mb-3 text-label text-bad">{reportErr}</div>}

      {canView && <Kpis />}

      <div className="mb-4 flex gap-6 border-b border-bd" role="tablist">
        {TABS.filter((t) => canView || !t.needsView).map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} data-testid={`training-tab-${t.key}`}
            onClick={() => setParams(t.key === "catalogue" ? {} : { tab: t.key })}
            className={cn("-mb-px border-b-2 px-1 pb-2.5 text-sm",
              tab === t.key ? "border-accent font-semibold text-ink" : "border-transparent text-txt2 hover:text-ink")}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "catalogue" && <Catalogue />}
      {tab === "assignments" && <Assignments />}
      {tab === "mine" && <MyTraining />}
      {creating && <TrainingForm onClose={() => setCreating(false)} />}
    </>
  );
}

function Kpis() {
  const { data } = useQuery({ queryKey: ["training", "summary"], queryFn: () => get<Summary>("/training/summary") });
  const cards: [string, number | undefined, string][] = [
    ["Active trainings", data?.active_trainings, ""],
    ["Open assignments", data?.open_assignments, ""],
    ["Overdue", data?.overdue, "text-bad"],
    ["Completed this year", data?.completed_this_year, "text-ok"],
  ];
  return (
    <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
      {cards.map(([label, v, tone]) => (
        <Card key={label}>
          <div className="eyebrow mb-2">{label}</div>
          <div data-testid={`training-kpi-${label.toLowerCase().replace(/ /g, "-")}`}
            className={cn("text-display font-semibold leading-none tnum", tone)}>{v ?? "—"}</div>
        </Card>
      ))}
    </div>
  );
}

// ── catalogue ───────────────────────────────────────────────────────────────────────────

function Catalogue() {
  const can = useCan();
  const [openId, setOpenId] = useState<string | null>(null);
  const { data, isLoading } = useQuery({ queryKey: ["training", "list"], queryFn: () => get<TrainingT[]>("/trainings") });
  if (isLoading) return <Loading />;
  const rows = data ?? [];
  return (
    <>
      {rows.length === 0 ? (
        <Empty>{can("training", "add") ? "No trainings yet. Create one with New training." : "No trainings yet."}</Empty>
      ) : (
        <Table head={["Training", "Repeats", "Content", "Completed", "Overdue", "Status"]}>
          {rows.map((t) => {
            const required = t.counts.people_owed;
            const pct = required ? Math.round((100 * t.counts.people_done) / required) : 0;
            return (
              <tr key={t.id} data-testid="training-row" data-title={t.title} onClick={() => setOpenId(t.id)}
                className={cn("cursor-pointer hover:bg-canvas", t.status === "RETIRED" && "opacity-70")}>
                <Td className="font-medium">{t.title}</Td>
                <Td>{repeatsLabel(t.cadence_months)}</Td>
                <Td>{contentLabel(t)}</Td>
                <Td className="min-w-[180px]">
                  <div className="flex items-center gap-2.5">
                    <div className="w-28"><Bar pct={pct} /></div>
                    <span className="text-caption text-txt2 tnum" data-testid="training-completed">{t.counts.people_done}/{required}</span>
                  </div>
                </Td>
                <Td>{t.counts.overdue
                  ? <Pill tone="overdue">{t.counts.overdue} overdue</Pill>
                  : <span className="text-caption text-txt3">none</span>}</Td>
                <Td><Pill tone={t.status === "ACTIVE" ? "active" : "retired"}>{t.status.toLowerCase()}</Pill></Td>
              </tr>
            );
          })}
        </Table>
      )}
      {openId && <TrainingDrawer key={openId} id={openId} onClose={() => setOpenId(null)} />}
    </>
  );
}

function ContentLinks({ t }: { t: { id?: string; training_id?: string; content_url: string | null; has_pdf: boolean; title: string } }) {
  const id = t.training_id ?? t.id!;
  return (
    <div className="flex flex-wrap items-center gap-3">
      {t.content_url && (
        <a href={t.content_url} target="_blank" rel="noopener noreferrer" data-testid="training-open-link"
          className="inline-flex items-center gap-1.5 text-label font-medium text-accent hover:underline">
          <ExternalLink size={14} /> Open course link</a>
      )}
      {t.has_pdf && <AttachmentLink id={id} title={`${t.title} (PDF)`} mimeType="application/pdf"
        fileUrl={`/trainings/${id}/content`} />}
      {!t.content_url && !t.has_pdf && <span className="text-caption text-txt3">No content attached.</span>}
    </div>
  );
}

function TrainingDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const invalidate = useInvalidate();
  const { data } = useQuery({ queryKey: ["training", "detail", id], queryFn: () => get<TrainingT>(`/trainings/${id}`) });
  const [editing, setEditing] = useState(false);
  const [assigning, setAssigning] = useState(false);
  const [err, setErr] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);
  const act = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => { setErr(""); invalidate(); },
    onError: (e) => setErr(errText(e)),
  });
  if (!data) return <Drawer open onClose={onClose} title="Loading…"><div /></Drawer>;
  const canEdit = can("training", "edit");
  return (
    <Drawer open onClose={onClose} sub="TRAINING" title={data.title}>
      <div className="flex flex-wrap gap-2">
        <Pill tone={data.status === "ACTIVE" ? "active" : "retired"}>{data.status.toLowerCase()}</Pill>
        {data.counts.overdue > 0 && <Pill tone="overdue">{data.counts.overdue} overdue</Pill>}
      </div>
      <Card>
        <div className="eyebrow mb-2">Details</div>
        {data.description && <p className="mb-2 whitespace-pre-wrap text-sm text-txt2">{data.description}</p>}
        {[["Repeats", repeatsLabel(data.cadence_months)], ["Owner", data.owner_name],
          ["Assigned", String(data.counts.open + data.counts.completed + data.counts.waived)],
          ["Completed", String(data.counts.completed)], ["Open", String(data.counts.open)],
          ["Waived", String(data.counts.waived)]].map(([k, v]) => (
          <div key={k as string} className="flex gap-3 py-1 text-sm">
            <span className="w-28 shrink-0 text-txt3">{k}</span><span className="font-medium">{v || "—"}</span>
          </div>
        ))}
      </Card>
      <Card>
        <div className="eyebrow mb-2">Content</div>
        <ContentLinks t={data} />
        {canEdit && (
          <div className="mt-3 flex flex-wrap gap-2">
            <input ref={fileRef} type="file" accept="application/pdf,.pdf" className="hidden" data-testid="training-pdf-input"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                const fd = new FormData();
                fd.append("file", f);
                act.mutate(() => api.post(`/trainings/${id}/content`, fd));
              }} />
            <button className="btn" onClick={() => fileRef.current?.click()} data-testid="training-pdf-upload">
              <Upload size={14} /> {data.has_pdf ? "Replace PDF" : "Upload PDF"}</button>
            {data.has_pdf && (
              <button className="btn" data-testid="training-pdf-remove"
                onClick={() => act.mutate(() => api.delete(`/trainings/${id}/content`))}>Remove PDF</button>
            )}
          </div>
        )}
      </Card>
      {err && <div role="alert" className="text-label text-bad">{err}</div>}
      <div className="flex flex-wrap gap-2">
        {canEdit && data.status === "ACTIVE" && (
          <button className="btn btn-primary" data-testid="training-assign" onClick={() => setAssigning(true)}>Assign training</button>
        )}
        {canEdit && <button className="btn" data-testid="training-edit" onClick={() => setEditing(true)}>Edit</button>}
        {canEdit && (data.status === "ACTIVE"
          ? <button className="btn" data-testid="training-retire"
              onClick={() => act.mutate(() => api.post(`/trainings/${id}/retire`))}>Retire</button>
          : <button className="btn" data-testid="training-reactivate"
              onClick={() => act.mutate(() => api.post(`/trainings/${id}/reactivate`))}>Reactivate</button>)}
        <button className="btn" onClick={() => downloadFile(`/training/report.csv?training_id=${id}`, "training.csv")}>
          <Download size={14} /> Report (CSV)</button>
        {can("training", "delete") && (
          <button className="btn text-bad" data-testid="training-delete"
            onClick={() => {
              if (!window.confirm(`Delete "${data.title}"? This cannot be undone.`)) return;
              act.mutate(() => api.delete(`/trainings/${id}`).then(onClose));
            }}>Delete</button>
        )}
      </div>
      {editing && <TrainingForm editing={data} onClose={() => setEditing(false)} />}
      {assigning && <AssignModal training={data} onClose={() => setAssigning(false)} />}
    </Drawer>
  );
}

function TrainingForm({ editing, onClose }: { editing?: TrainingT; onClose: () => void }) {
  const can = useCan();
  const invalidate = useInvalidate();
  const people = useQuery({ queryKey: ["people", "for-training"], queryFn: () => get<Person[]>("/people"),
                            enabled: can("people", "view") });
  const [f, setF] = useState({
    title: editing?.title ?? "", description: editing?.description ?? "",
    cadence_months: editing?.cadence_months ? String(editing.cadence_months) : "",
    owner_person_id: editing?.owner_person_id ?? "", content_url: editing?.content_url ?? "",
  });
  const [pdf, setPdf] = useState<File | null>(null);
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: async () => {
      const body = {
        title: f.title, description: f.description || null,
        cadence_months: f.cadence_months ? Number(f.cadence_months) : null,
        owner_person_id: f.owner_person_id || null, content_url: f.content_url || null,
      };
      const tid = editing
        ? (await api.patch(`/trainings/${editing.id}`, body), editing.id)
        : (await api.post("/trainings", body)).data.id;
      if (pdf) {
        const fd = new FormData();
        fd.append("file", pdf);
        await api.post(`/trainings/${tid}/content`, fd);
      }
    },
    onSuccess: () => { invalidate(); onClose(); },
    onError: (e) => setErr(errText(e)),
  });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  function submit(e: FormEvent) {
    e.preventDefault();
    if (!f.title.trim()) return setErr("Give the training a title.");
    save.mutate();
  }
  return (
    <Modal open onClose={onClose} title={editing ? "Edit training" : "New training"} size="lg">
      <form onSubmit={submit} className="grid gap-3">
        <label className="grid gap-1 text-label font-medium">Title
          <input className={inputCls} value={f.title} onChange={set("title")} aria-label="Title" autoFocus /></label>
        <label className="grid gap-1 text-label font-medium">Description
          <textarea className={inputCls} rows={3} value={f.description} onChange={set("description")} aria-label="Description" /></label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="grid gap-1 text-label font-medium">Repeat every (months)
            <input className={inputCls} type="number" min={1} max={120} placeholder="One-off"
              value={f.cadence_months} onChange={set("cadence_months")} aria-label="Repeat every (months)" /></label>
          {can("people", "view") && (
            <label className="grid gap-1 text-label font-medium">Owner
              <select className={inputCls} value={f.owner_person_id} onChange={set("owner_person_id")} aria-label="Owner">
                <option value="">No owner</option>
                {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
              </select></label>
          )}
        </div>
        <label className="grid gap-1 text-label font-medium">Course link
          <input className={inputCls} type="url" placeholder="https://…" value={f.content_url}
            onChange={set("content_url")} aria-label="Course link" /></label>
        <label className="grid gap-1 text-label font-medium">Course PDF {editing?.has_pdf && <span className="font-normal text-txt3">(uploading replaces the current one)</span>}
          <input type="file" accept="application/pdf,.pdf" aria-label="Course PDF" className="text-label"
            onChange={(e) => setPdf(e.target.files?.[0] ?? null)} /></label>
        <p className="text-caption text-txt3">Content is a link, a PDF, or both. There is no course player: people open the link or the PDF.</p>
        {err && <div role="alert" className="text-label text-bad">{err}</div>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={save.isPending} data-testid="training-save">
            {editing ? "Save changes" : "Create training"}</button>
        </div>
      </form>
    </Modal>
  );
}

function AssignModal({ training, onClose }: { training: TrainingT; onClose: () => void }) {
  const invalidate = useInvalidate();
  const people = useQuery({ queryKey: ["people", "active"], queryFn: () => get<Person[]>("/people?state=ACTIVE") });
  const depts = useQuery({ queryKey: ["people", "departments"], queryFn: () => get<Dept[]>("/people/departments") });
  const [mode, setMode] = useState<"people" | "department" | "all">("people");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [dept, setDept] = useState("");
  const [due, setDue] = useState("");
  const [q, setQ] = useState("");
  const [err, setErr] = useState("");
  const [result, setResult] = useState<{ created: number; skipped: { full_name: string; reason: string }[] } | null>(null);
  const shown = (people.data ?? []).filter((p) => !q || p.full_name.toLowerCase().includes(q.toLowerCase()));
  const go = useMutation({
    mutationFn: () => api.post(`/trainings/${training.id}/assign`, {
      due_at: due,
      ...(mode === "people" ? { person_ids: [...picked] } : mode === "department" ? { department: dept } : { all_active: true }),
    }).then((r) => r.data),
    onSuccess: (d) => { setResult(d); invalidate(); },
    onError: (e) => setErr(errText(e)),
  });
  function submit(e: FormEvent) {
    e.preventDefault();
    if (!due) return setErr("Choose a due date.");
    if (mode === "people" && picked.size === 0) return setErr("Pick at least one person.");
    if (mode === "department" && !dept) return setErr("Choose a department.");
    setErr("");
    go.mutate();
  }
  return (
    <Modal open onClose={onClose} title={`Assign · ${training.title}`} size="lg">
      {result ? (
        <div className="grid gap-3" data-testid="assign-result">
          <p className="text-sm">Assigned to <b>{result.created}</b> {result.created === 1 ? "person" : "people"}.</p>
          {result.skipped.length > 0 && (
            <div className="text-label text-txt2">Skipped {result.skipped.length}:
              <ul className="mt-1 list-disc pl-5">{result.skipped.map((s, i) => <li key={i}>{s.full_name}: {s.reason}</li>)}</ul>
            </div>
          )}
          <div className="flex justify-end"><button className="btn btn-primary" onClick={onClose}>Done</button></div>
        </div>
      ) : (
        <form onSubmit={submit} className="grid gap-3">
          <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Assign to">
            {([["people", "Selected people"], ["department", "A department"], ["all", "Everyone active"]] as const).map(([k, l]) => (
              <button key={k} type="button" role="radio" aria-checked={mode === k} onClick={() => setMode(k)}
                className={cn("rounded-full border px-3 py-1.5 text-label font-medium",
                  mode === k ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2")}>{l}</button>
            ))}
          </div>
          {mode === "people" && (
            <div className="grid gap-2">
              <input className={inputCls} placeholder="Search people…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search people" />
              <div className="max-h-56 overflow-y-auto rounded-md border border-bd">
                {shown.map((p) => (
                  <label key={p.id} className="flex items-center gap-2.5 border-b border-bd px-3 py-2 text-sm last:border-b-0">
                    <input type="checkbox" checked={picked.has(p.id)} aria-label={p.full_name}
                      onChange={(e) => {
                        const n = new Set(picked);
                        if (e.target.checked) n.add(p.id); else n.delete(p.id);
                        setPicked(n);
                      }} />
                    <span className="font-medium">{p.full_name}</span>
                    <span className="text-caption text-txt3">{p.department}</span>
                  </label>
                ))}
                {shown.length === 0 && <div className="p-3 text-label text-txt3">No active people match.</div>}
              </div>
            </div>
          )}
          {mode === "department" && (
            <select className={inputCls} value={dept} onChange={(e) => setDept(e.target.value)} aria-label="Department">
              <option value="">Choose a department…</option>
              {(depts.data ?? []).map((d) => <option key={d.department} value={d.department}>{d.department} ({d.count})</option>)}
            </select>
          )}
          {mode === "all" && <p className="text-label text-txt2">Everyone currently active. People who already have this training open are skipped.</p>}
          <label className="grid gap-1 text-label font-medium">Due date
            <input type="date" className={inputCls} value={due} onChange={(e) => setDue(e.target.value)} aria-label="Due date" /></label>
          {err && <div role="alert" className="text-label text-bad">{err}</div>}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn" onClick={onClose}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={go.isPending} data-testid="assign-submit">Assign</button>
          </div>
        </form>
      )}
    </Modal>
  );
}

// ── assignments ─────────────────────────────────────────────────────────────────────────

export function AssignmentAction({ a, onComplete }: { a: Assignment; onComplete: (a: Assignment) => void }) {
  if (a.can_complete || a.can_waive)
    return <button className="btn whitespace-nowrap py-1.5 text-caption" data-testid="mark-complete"
      onClick={() => onComplete(a)}>Mark complete</button>;
  if (a.status === "COMPLETED" && a.evidence_id && a.evidence_has_file)
    return <AttachmentLink id={a.evidence_id} title={a.evidence_title ?? "Evidence"} fileUrl={`/training-assignments/${a.id}/evidence`} />;
  if (a.status === "COMPLETED" && a.completion_note)
    return <span className="text-caption text-txt3" title={a.completion_note}>Note: {a.completion_note.slice(0, 40)}</span>;
  if (a.status === "WAIVED")
    return <span className="text-caption text-txt3" title={a.waive_note ?? ""}>Waived: {a.waive_note}</span>;
  return null;
}

export function AssignmentRows({ rows, showTraining = true, showPerson = true }:
  { rows: Assignment[]; showTraining?: boolean; showPerson?: boolean }) {
  const [completing, setCompleting] = useState<Assignment | null>(null);
  const head = [showPerson && "Person", showTraining && "Training", "Due", "Completed", "Status", ""].filter(Boolean) as string[];
  return (
    <>
      <Table head={head}>
        {rows.map((a) => (
          <tr key={a.id} data-testid="assignment-row" data-status={a.status} data-person={a.full_name} data-training={a.title}>
            {showPerson && <Td><div className="font-medium">{a.full_name}</div>
              <div className="text-caption text-txt3">{a.department}</div></Td>}
            {showTraining && <Td>{a.title}</Td>}
            <Td className="whitespace-nowrap">{a.due_at ? fmtDay(a.due_at) : "—"}</Td>
            <Td className="whitespace-nowrap">{a.completed_at ? fmtDay(a.completed_at) : "—"}</Td>
            <Td><Pill tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Pill></Td>
            <Td><AssignmentAction a={a} onComplete={setCompleting} /></Td>
          </tr>
        ))}
      </Table>
      {completing && <CompleteDialog a={completing} onClose={() => setCompleting(null)} />}
    </>
  );
}

function Assignments() {
  const can = useCan();
  const [training, setTraining] = useState("");
  const [status, setStatus] = useState("");
  const [dept, setDept] = useState("");
  const trainings = useQuery({ queryKey: ["training", "list"], queryFn: () => get<TrainingT[]>("/trainings") });
  const qs = new URLSearchParams();
  if (training) qs.set("training_id", training);
  if (status) qs.set("status", status);
  if (dept) qs.set("department", dept);
  const { data, isLoading } = useQuery({
    queryKey: ["training", "assignments", qs.toString()],
    queryFn: () => get<Assignment[]>(`/training-assignments${qs.toString() ? `?${qs}` : ""}`),
  });
  const all = useQuery({ queryKey: ["training", "assignments", ""], queryFn: () => get<Assignment[]>("/training-assignments") });
  const departments = useMemo(
    () => [...new Set((all.data ?? []).map((a) => a.department).filter(Boolean) as string[])].sort(), [all.data]);
  return (
    <>
      {!can("training", "edit") && (
        <div data-testid="training-view-only" className="card mb-4 flex items-center gap-2.5 px-4 py-2.5 text-label text-txt2">
          <Lock size={15} className="shrink-0 text-txt3" />
          View only. You can mark your own training (and your direct reports') complete; other changes need permission to edit Training.
        </div>
      )}
      <div className="mb-4 flex flex-wrap gap-2">
        <select className={cn(inputCls, "w-auto")} value={training} onChange={(e) => setTraining(e.target.value)} aria-label="Filter by training">
          <option value="">All trainings</option>
          {(trainings.data ?? []).map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
        </select>
        <select className={cn(inputCls, "w-auto")} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option>
          <option value="OPEN">Open (assigned or overdue)</option>
          <option value="OVERDUE">Overdue</option>
          <option value="ASSIGNED">Assigned</option>
          <option value="COMPLETED">Completed</option>
          <option value="WAIVED">Waived</option>
        </select>
        <select className={cn(inputCls, "w-auto")} value={dept} onChange={(e) => setDept(e.target.value)} aria-label="Filter by department">
          <option value="">All departments</option>
          {departments.map((d) => <option key={d} value={d}>{d}</option>)}
        </select>
      </div>
      {isLoading ? <Loading /> : (data ?? []).length === 0
        ? <Empty>{training || status || dept ? "No assignments match these filters." : "Nothing assigned yet. Open a training in the Catalogue and assign it."}</Empty>
        : <AssignmentRows rows={data ?? []} />}
    </>
  );
}

// ── my training ─────────────────────────────────────────────────────────────────────────

function MyTraining() {
  const { data, isLoading } = useQuery({ queryKey: ["training", "me"], queryFn: () => get<Me>("/training/me") });
  const [completing, setCompleting] = useState<Assignment | null>(null);
  if (isLoading || !data) return <Loading />;
  if (!data.person)
    return <Empty>Your login is not linked to a person in People, so no training can be assigned to you.</Empty>;
  const open = data.mine.filter((a) => a.status === "ASSIGNED" || a.status === "OVERDUE");
  const past = data.mine.filter((a) => !(a.status === "ASSIGNED" || a.status === "OVERDUE"));
  return (
    <div className="grid gap-6">
      <section>
        <h2 className="mb-3 text-body font-semibold">Assigned to you</h2>
        {open.length === 0 ? <Empty>Nothing to do right now.</Empty> : (
          <div className="grid gap-3">
            {open.map((a) => (
              <Card key={a.id} className="flex flex-wrap items-start gap-4">
                <div data-testid="my-training-card" data-training={a.title} className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{a.title}</span>
                    <Pill tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Pill>
                  </div>
                  <div className={cn("mt-0.5 text-caption", a.status === "OVERDUE" ? "text-bad" : "text-txt3")}>
                    {a.due_at ? `${a.status === "OVERDUE" ? "Was due" : "Due"} ${fmtDay(a.due_at)}` : "No due date"}
                  </div>
                  {a.description && <p className="mt-2 text-label text-txt2">{a.description}</p>}
                  <div className="mt-2"><ContentLinks t={a} /></div>
                </div>
                {a.can_complete && (
                  <button className="btn btn-primary" data-testid="mark-complete" onClick={() => setCompleting(a)}>
                    <Check size={15} /> Mark complete</button>
                )}
              </Card>
            ))}
          </div>
        )}
      </section>
      {past.length > 0 && (
        <section>
          <h2 className="mb-3 text-body font-semibold">History</h2>
          <AssignmentRows rows={past} showPerson={false} />
        </section>
      )}
      {data.team.length > 0 && (
        <section data-testid="my-team">
          <h2 className="mb-1 text-body font-semibold">My team</h2>
          <p className="mb-3 text-label text-txt2">Your direct reports. As their manager you can mark their training complete.</p>
          <AssignmentRows rows={data.team} />
        </section>
      )}
      {completing && <CompleteDialog a={completing} onClose={() => setCompleting(null)} />}
    </div>
  );
}

// ── the Mark complete dialog (mockup 06) ────────────────────────────────────────────────

type Ev = { id: string; title: string };

export function CompleteDialog({ a, onClose }: { a: Assignment; onClose: () => void }) {
  const can = useCan();
  const invalidate = useInvalidate();
  const canPick = can("evidence", "view");
  const [completedOn, setCompletedOn] = useState(todayIso());
  const [file, setFile] = useState<File | null>(null);
  const [evidenceId, setEvidenceId] = useState("");
  const [picking, setPicking] = useState(false);
  const [note, setNote] = useState("");
  const [waiving, setWaiving] = useState(false);
  const [waiveNote, setWaiveNote] = useState("");
  const [err, setErr] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);
  const evidence = useQuery({ queryKey: ["evidence", ""], queryFn: () => get<Ev[]>("/evidence"), enabled: canPick && picking });
  const done = () => { invalidate(); onClose(); };
  const complete = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append("completed_on", completedOn);
      if (note.trim()) fd.append("note", note.trim());
      if (file) fd.append("file", file);
      else if (evidenceId) fd.append("evidence_id", evidenceId);
      return api.post(`/training-assignments/${a.id}/complete`, fd);
    },
    onSuccess: done, onError: (e) => setErr(errText(e)),
  });
  const waive = useMutation({
    mutationFn: () => api.post(`/training-assignments/${a.id}/waive`, { note: waiveNote }),
    onSuccess: done, onError: (e) => setErr(errText(e)),
  });
  const chosenName = file?.name ?? (evidence.data ?? []).find((e) => e.id === evidenceId)?.title ?? "";
  const overdue = a.status === "OVERDUE";
  return (
    <Modal open onClose={onClose} title={waiving ? "Waive training" : "Mark training complete"} size="lg">
      <div className="grid gap-4">
        <div className="rounded-md border border-bd bg-canvas px-3.5 py-3">
          <div className="text-sm font-medium">{a.full_name} · {a.title}</div>
          {a.due_at && <div className={cn("text-caption", overdue ? "text-bad" : "text-txt3")}>
            {overdue ? "Was due" : "Due"} {fmtDay(a.due_at)}</div>}
        </div>
        {waiving ? (
          <label className="grid gap-1 text-label font-medium">Why is this waived?
            <textarea className={inputCls} rows={3} value={waiveNote} onChange={(e) => setWaiveNote(e.target.value)}
              aria-label="Waive reason" placeholder="e.g. on long leave this cycle" /></label>
        ) : (
          <>
            <label className="grid gap-1 text-label font-medium">Completed on
              <input type="date" className={inputCls} value={completedOn} max={todayIso()}
                onChange={(e) => setCompletedOn(e.target.value)} aria-label="Completed on" /></label>
            <div className="grid gap-1">
              <span className="text-label font-medium">Evidence (optional)</span>
              <div className="flex flex-wrap gap-2">
                <input readOnly value={chosenName} placeholder="No file chosen" aria-label="Chosen evidence"
                  className={cn(inputCls, "min-w-[200px] flex-1 bg-canvas text-txt2")} />
                {canPick && (
                  <button type="button" className="btn" data-testid="choose-evidence"
                    onClick={() => { setPicking(true); setFile(null); }}>Choose from evidence</button>
                )}
                <input ref={fileRef} type="file" className="hidden" data-testid="complete-file-input"
                  onChange={(e) => { setFile(e.target.files?.[0] ?? null); setEvidenceId(""); setPicking(false); }} />
                <button type="button" className="btn" onClick={() => fileRef.current?.click()} data-testid="complete-upload">
                  <Upload size={14} /> Upload</button>
              </div>
              {picking && canPick && (
                <select className={inputCls} value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} aria-label="Evidence item">
                  <option value="">Choose an evidence item…</option>
                  {(evidence.data ?? []).map((e) => <option key={e.id} value={e.id}>{e.title}</option>)}
                </select>
              )}
            </div>
            <label className="grid gap-1 text-label font-medium">Note (optional)
              <textarea className={inputCls} rows={3} value={note} onChange={(e) => setNote(e.target.value)} aria-label="Note" /></label>
            {a.cadence_months && a.training_status === "ACTIVE" && (
              <p className="text-caption text-txt3" data-testid="recurrence-hint">
                This training repeats every {a.cadence_months === 1 ? "month" : `${a.cadence_months} months`}.
                {a.next_due_at && <> The next assignment will be due {fmtDay(a.next_due_at)}, counted from the due date, not from today.</>}
              </p>
            )}
          </>
        )}
        {err && <div role="alert" className="text-label text-bad">{err}</div>}
        <div className="flex justify-end gap-2 border-t border-bd pt-4">
          <button className="btn" onClick={onClose}>Cancel</button>
          {waiving ? (
            <>
              <button className="btn" onClick={() => setWaiving(false)}>Back</button>
              <button className="btn btn-primary" data-testid="waive-submit" disabled={waive.isPending || !waiveNote.trim()}
                onClick={() => waive.mutate()}>Waive assignment</button>
            </>
          ) : (
            <>
              {a.can_waive && <button className="btn" data-testid="waive-open" onClick={() => setWaiving(true)}>Waive…</button>}
              {a.can_complete && (
                <button className="btn btn-primary" data-testid="complete-submit" disabled={complete.isPending}
                  onClick={() => complete.mutate()}><Check size={15} /> Mark complete</button>
              )}
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}
