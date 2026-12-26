import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Plus } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { useDebounced } from "../../lib/useDebounced";
import { AttachmentLink } from "../../components/AttachmentLink";
import { ControlPicker, ControlOption } from "../../components/ControlPicker";
import { cn, Empty, inputCls, Loading, Modal, PageHead, Pill, Segment, Table, Td } from "../../lib/ui";
import { fmtDay, LibraryStatus, VALUE_LABEL, VALUE_OPTIONS } from "../../lib/answerLibrary";
import { AuditsTabs } from "./AuditsTabs";

// #28 — approved answers that can be reused across bank questionnaires.

type Entry = {
  id: string; title: string; question_text: string; response_value: string;
  answer_text: string | null; status: LibraryStatus; approved_at: string | null;
  approved_by_name: string | null; retired_at: string | null; updated_at: string;
  controls: { id: string; code: string }[]; evidence_count: number;
};
type Detail = Omit<Entry, "controls" | "evidence_count"> & {
  na_justification: string | null; source_note: string | null; created_at: string;
  created_by_name: string | null;
  controls: { id: string; code: string; statement: string }[];
  evidence: { id: string; title: string }[];
  source: { assessment_id: string; assessment_title: string; bank_name: string | null;
            question_number: string | null } | null;
};
type Ev = { id: string; title: string };

const FILTERS: { key: "" | LibraryStatus; label: string }[] = [
  { key: "", label: "All" }, { key: "APPROVED", label: "Approved" },
  { key: "DRAFT", label: "Draft" }, { key: "RETIRED", label: "Retired" },
];

function statusLine(e: Entry) {
  if (e.status === "APPROVED")
    return `Approved${e.approved_by_name ? ` by ${e.approved_by_name}` : ""} · ${fmtDay(e.approved_at)}`;
  if (e.status === "DRAFT") return "Needs approval";
  return `Retired ${fmtDay(e.retired_at)}`;
}

export default function AnswerLibrary() {
  const can = useCan();
  const canEdit = can("answer_library", "edit");
  const [status, setStatus] = useState<"" | LibraryStatus>("");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [editing, setEditing] = useState<string | "new" | null>(null);

  // Fetched without the status filter so the chips can show a count for every status.
  const { data, isLoading } = useQuery({
    queryKey: ["answer-library", dq.trim()],
    queryFn: () => get<Entry[]>(`/answer-library${dq.trim() ? `?q=${encodeURIComponent(dq.trim())}` : ""}`),
    placeholderData: keepPreviousData,
  });
  const all = data ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { "": all.length };
    for (const e of all) c[e.status] = (c[e.status] ?? 0) + 1;
    return c;
  }, [all]);
  const rows = status ? all.filter((e) => e.status === status) : all;

  return (
    <>
      <AuditsTabs />
      <PageHead eyebrow="Audits" title="Answer library"
        lead="Approved answers you can reuse across bank questionnaires. Control stock answers still pre-fill as before; the library adds wording that is not tied to a single control."
        action={canEdit ? (
          <button className="btn btn-primary" data-testid="library-new" onClick={() => setEditing("new")}>
            <Plus size={16} strokeWidth={2.4} /> New entry</button>
        ) : undefined} />

      {!canEdit && (
        <div data-testid="library-view-only"
          className="card mb-4 flex items-center gap-2.5 px-4 py-2.5 text-label text-txt2">
          <Lock size={15} className="shrink-0 text-txt3" />
          View only. You can read approved answers, but adding or changing them needs permission to edit the answer library.
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, question or answer…"
          aria-label="Search answer library" className={cn(inputCls, "mr-2 max-w-xs")} />
        {FILTERS.map((f) => (
          <button key={f.key || "all"} onClick={() => setStatus(f.key)} data-testid={`library-filter-${f.key || "ALL"}`}
            className={cn("rounded-full border px-3 py-1.5 text-label font-medium",
              status === f.key ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2")}>
            {f.label} <span className="ml-1 text-txt3 tnum">{counts[f.key] ?? 0}</span>
          </button>
        ))}
      </div>

      {isLoading ? <Loading /> : rows.length === 0 ? (
        <Empty>{q || status ? "No library entries match these filters." :
          canEdit ? "No library entries yet. Save an answer from an audit, or create one here."
                  : "No library entries yet."}</Empty>
      ) : (
        <Table head={["Entry", "Answer", "Status", "Controls", "Evidence"]}>
          {rows.map((r) => (
            <tr key={r.id} data-testid="library-row" data-status={r.status} onClick={() => setEditing(r.id)}
              className={cn("cursor-pointer hover:bg-canvas", r.status === "RETIRED" && "opacity-60")}>
              <Td className="max-w-[340px]">
                <div className="font-medium">{r.title}</div>
                <div className="line-clamp-2 text-caption text-txt3">{r.question_text}</div>
              </Td>
              <Td className="max-w-[280px]">
                <Pill tone={r.response_value}>{VALUE_LABEL[r.response_value]?.toUpperCase()}</Pill>
                {r.answer_text && <div className="mt-1 line-clamp-2 text-caption text-txt2">{r.answer_text}</div>}
              </Td>
              <Td>
                <Pill tone={r.status.toLowerCase()}>{r.status.toLowerCase()}</Pill>
                <div className="mt-1 text-caption text-txt3">{statusLine(r)}</div>
              </Td>
              <Td>
                <div className="flex flex-wrap gap-1">
                  {r.controls.map((c) => (
                    <span key={c.id} className="whitespace-nowrap rounded border border-bd px-1.5 py-0.5 font-mono text-caption">{c.code}</span>
                  ))}
                </div>
              </Td>
              <Td className="whitespace-nowrap text-caption">
                {r.evidence_count ? <span className="rounded bg-canvas px-1.5 py-0.5">{r.evidence_count} linked</span>
                  : <span className="text-txt3">none</span>}
              </Td>
            </tr>
          ))}
        </Table>
      )}

      {editing && (
        <EntryModal key={editing} entryId={editing === "new" ? null : editing}
          canEdit={canEdit} onClose={() => setEditing(null)} />
      )}
    </>
  );
}

function EntryModal({ entryId, canEdit, onClose }: {
  entryId: string | null; canEdit: boolean; onClose: () => void;
}) {
  const qc = useQueryClient();
  const detail = useQuery({
    queryKey: ["answer-library-entry", entryId],
    queryFn: () => get<Detail>(`/answer-library/${entryId}`),
    enabled: !!entryId,
  });
  const evOptions = useQuery({ queryKey: ["evidence", ""], queryFn: () => get<Ev[]>("/evidence"), enabled: canEdit });

  const [title, setTitle] = useState("");
  const [question, setQuestion] = useState("");
  const [value, setValue] = useState("yes");
  const [answer, setAnswer] = useState("");
  const [just, setJust] = useState("");
  const [note, setNote] = useState("");
  const [controls, setControls] = useState<{ id: string; code: string }[]>([]);
  const [evidence, setEvidence] = useState<Ev[]>([]);
  const [pickControl, setPickControl] = useState(false);
  const [pickEvId, setPickEvId] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    const d = detail.data;
    if (!d) return;
    setTitle(d.title); setQuestion(d.question_text); setValue(d.response_value);
    setAnswer(d.answer_text ?? ""); setJust(d.na_justification ?? ""); setNote(d.source_note ?? "");
    setControls(d.controls.map((c) => ({ id: c.id, code: c.code })));
    setEvidence(d.evidence.map((e) => ({ id: e.id, title: e.title })));
  }, [detail.data]);

  const d = detail.data;
  const status = d?.status;
  const readOnly = !canEdit || status === "RETIRED";
  const needsJust = value === "na";
  const invalid = !title.trim() || !question.trim() || (needsJust && !just.trim());

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["answer-library"] });
    if (entryId) qc.invalidateQueries({ queryKey: ["answer-library-entry", entryId] });
  };
  const body = () => ({
    title, question_text: question, response_value: value,
    answer_text: answer || null, na_justification: needsJust ? just : null, source_note: note || null,
    control_ids: controls.map((c) => c.id), evidence_ids: evidence.map((e) => e.id),
  });
  const done = () => { setErr(""); refresh(); onClose(); };
  const save = useMutation({
    mutationFn: () => entryId ? api.patch(`/answer-library/${entryId}`, body()) : api.post(`/answer-library`, body()),
    onSuccess: done,
    onError: (e) => setErr(errText(e, "Could not save this entry.")),
  });
  const approve = useMutation({
    mutationFn: () => api.post(`/answer-library/${entryId}/approve`),
    onSuccess: done,
    onError: (e) => setErr(errText(e, "Could not approve this entry.")),
  });
  const retire = useMutation({
    mutationFn: () => api.post(`/answer-library/${entryId}/retire`),
    onSuccess: done,
    onError: (e) => setErr(errText(e, "Could not retire this entry.")),
  });

  const available = (evOptions.data ?? []).filter((e) => !evidence.some((x) => x.id === e.id));
  const field = cn(inputCls, readOnly && "bg-canvas text-txt2");

  return (
    <Modal open onClose={onClose} size="lg" title={entryId ? "Library entry" : "New library entry"}>
      {entryId && !d ? <Loading /> : (
        <div className="flex flex-col gap-4" data-testid="library-modal">
          {status && (
            <div className="flex items-center gap-2" data-testid="library-modal-status">
              <Pill tone={status.toLowerCase()}>{status.toLowerCase()}</Pill>
              <span className="text-caption text-txt3">
                {status === "APPROVED" && (canEdit
                  ? "Approved answers can be applied to audits. Saving any change sends it back to draft."
                  : "Approved answers can be applied to audits.")}
                {status === "DRAFT" && "Draft: approve it before it can be applied."}
                {status === "RETIRED" && `Retired ${fmtDay(d?.retired_at)}. No longer suggested or applied.`}
              </span>
            </div>
          )}
          <label className="flex flex-col gap-1 text-label">Title
            <input value={title} onChange={(e) => setTitle(e.target.value)} readOnly={readOnly}
              aria-label="Title" className={field} /></label>
          <label className="flex flex-col gap-1 text-label">Question (as the bank words it)
            <textarea value={question} onChange={(e) => setQuestion(e.target.value)} readOnly={readOnly}
              aria-label="Question" className={cn(field, "min-h-[44px]")} /></label>
          <div className="flex flex-col gap-1.5">
            <span className="text-label">Answer</span>
            <div className={cn(readOnly && "pointer-events-none opacity-80")} aria-disabled={readOnly}>
              <Segment value={value} onChange={readOnly ? () => {} : setValue} options={VALUE_OPTIONS} />
            </div>
          </div>
          <label className="flex flex-col gap-1 text-label">Answer text
            <textarea value={answer} onChange={(e) => setAnswer(e.target.value)} readOnly={readOnly}
              aria-label="Answer text" className={cn(field, "min-h-[80px]")} /></label>
          {needsJust && (
            <label className="flex flex-col gap-1 text-label">N/A justification (required)
              <textarea value={just} onChange={(e) => setJust(e.target.value)} readOnly={readOnly}
                aria-label="N/A justification" className={cn(field, "min-h-[44px] border-l-[3px] border-l-warn")} /></label>
          )}

          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-label">Linked controls</span>
              {!readOnly && <button className="text-label font-medium text-accent" onClick={() => setPickControl((s) => !s)}>Add control</button>}
            </div>
            {controls.length === 0 && <p className="text-caption text-txt3">No controls linked.</p>}
            <ul className="flex flex-wrap gap-1.5">
              {controls.map((c) => (
                <li key={c.id} className="flex items-center gap-1.5 rounded-md border border-bd px-2 py-1 font-mono text-caption">
                  {c.code}
                  {!readOnly && <button aria-label={`Remove control ${c.code}`} className="text-txt3"
                    onClick={() => setControls(controls.filter((x) => x.id !== c.id))}>✕</button>}
                </li>
              ))}
            </ul>
            {pickControl && !readOnly && (
              <div className="mt-2">
                <ControlPicker onClose={() => setPickControl(false)}
                  onPick={(c: ControlOption) => {
                    if (!controls.some((x) => x.id === c.id)) setControls([...controls, { id: c.id, code: c.code }]);
                    setPickControl(false);
                  }} />
              </div>
            )}
          </div>

          <div>
            <div className="mb-1.5 text-label">Linked evidence</div>
            {evidence.length === 0 && <p className="text-caption text-txt3">No evidence linked.</p>}
            <ul className="flex flex-col gap-1.5">
              {evidence.map((e) => (
                <li key={e.id} className="flex items-center justify-between gap-2 rounded-md border border-bd px-2 py-1.5 text-label">
                  <AttachmentLink id={e.id} title={e.title} />
                  {!readOnly && <button aria-label={`Remove evidence ${e.title}`} className="text-txt3"
                    onClick={() => setEvidence(evidence.filter((x) => x.id !== e.id))}>✕</button>}
                </li>
              ))}
            </ul>
            {!readOnly && (
              <div className="mt-2 flex gap-2">
                <select value={pickEvId} onChange={(e) => setPickEvId(e.target.value)} aria-label="Evidence to link"
                  className={cn(inputCls, "w-auto flex-1")}>
                  <option value="">Choose evidence…</option>
                  {available.map((e) => <option key={e.id} value={e.id}>{e.title}</option>)}
                </select>
                <button className="btn" disabled={!pickEvId} onClick={() => {
                  const found = (evOptions.data ?? []).find((e) => e.id === pickEvId);
                  if (found) setEvidence([...evidence, found]);
                  setPickEvId("");
                }}>Add</button>
              </div>
            )}
          </div>

          {(!readOnly || note) && (
            <label className="flex flex-col gap-1 text-label">Source note{!readOnly && <span className="text-caption text-txt3"> (optional: which audit or policy this came from)</span>}
              <input value={note} onChange={(e) => setNote(e.target.value)} readOnly={readOnly}
                aria-label="Source note" className={field} /></label>
          )}
          {d?.source && (
            <div className="rounded-md bg-canvas px-3 py-2 text-caption text-txt2" data-testid="library-source">
              Source: saved from audit <span className="font-semibold text-ink">{d.source.assessment_title}</span>
              {d.source.question_number && <>, question {d.source.question_number}</>}
              {d.created_by_name && <>, by {d.created_by_name}</>} on {fmtDay(d.created_at)}.
            </div>
          )}

          {err && <div role="alert" className="rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}

          {!readOnly && (
            <div className="flex flex-wrap items-center gap-2 border-t border-bd pt-4">
              <button className="btn btn-primary disabled:opacity-50" disabled={invalid || save.isPending}
                onClick={() => save.mutate()}>{save.isPending ? "Saving…" : entryId ? "Save changes" : "Create draft"}</button>
              {entryId && status === "DRAFT" && (
                <button className="btn disabled:opacity-50" disabled={approve.isPending} onClick={() => approve.mutate()}>Approve</button>
              )}
              {entryId && (
                <button className="btn ml-auto text-bad" disabled={retire.isPending}
                  onClick={() => { if (confirm("Retire this answer? It will no longer be suggested or applied, and it cannot be edited again.")) retire.mutate(); }}>Retire</button>
              )}
            </div>
          )}
          {!canEdit && (
            <div className="flex items-center gap-2 border-t border-bd pt-3 text-caption text-txt3" data-testid="library-modal-readonly">
              <Lock size={14} /> View only. You do not have permission to edit the answer library.
            </div>
          )}
          {canEdit && status === "RETIRED" && (
            <p className="border-t border-bd pt-3 text-caption text-txt3">This answer is retired and read-only.</p>
          )}
        </div>
      )}
    </Modal>
  );
}
