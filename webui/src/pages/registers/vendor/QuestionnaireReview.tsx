import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, downloadFile, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, cn, Empty, inputCls, Loading, Modal, PageHead, Pill } from "../../../lib/ui";
import {
  Answer, fmtDate, LINK_LABEL, LinkResult, Outcome, OUTCOME_LABEL, OUTCOME_TONE, QDetail, STATUS_LABEL, STATUS_TONE,
  tierLabel, VA, VALUE_TONE, valueLabel, VFile,
} from "../../../lib/vendor";
import { LinkReveal } from "./StartQuestionnaireModal";

const REVIEW_LABEL: Record<string, string> = { PENDING: "Not reviewed", ACCEPTED: "Accepted", NEEDS_INFO: "Needs info", REJECTED: "Rejected" };
const REVIEW_TONE: Record<string, string> = { PENDING: "na", ACCEPTED: "ok", NEEDS_INFO: "warn", REJECTED: "bad" };
const SENSITIVITY = ["NONE", "LOW", "MEDIUM", "HIGH"];
const IMPACT = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

type Suggestion = { id: string; title: string; response_value: string | null; answer_text: string | null; match: string; score: number };

/** #35: one vendor questionnaire — answers, review, files, score and the decision. */
export default function QuestionnaireReview() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const can = useCan();
  const qc = useQueryClient();
  const edit = can("third_parties", "edit");
  const q = useQuery({ queryKey: ["vendor-questionnaire", id], queryFn: () => get<QDetail>(`${VA}/questionnaires/${id}`) });
  const [err, setErr] = useState("");
  const [link, setLink] = useState<LinkResult | null>(null);
  const [deciding, setDeciding] = useState(false);
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["vendor-questionnaire", id] });
    qc.invalidateQueries({ queryKey: ["vendor-questionnaires"] });
    qc.invalidateQueries({ queryKey: ["vendor-summary"] });
  };
  const action = useMutation({
    mutationFn: (what: string) => what === "delete" ? api.delete(`${VA}/questionnaires/${id}`).then((r) => r.data)
      : api.post(`${VA}/questionnaires/${id}/${what}`, what === "send" ? {} : undefined).then((r) => r.data),
    onSuccess: (d, what) => {
      setErr("");
      if (what === "delete") { refresh(); nav("/third-parties/assessments"); return; }
      if (d?.link) setLink(d as LinkResult);
      refresh();
    },
    onError: (e) => setErr(errText(e)),
  });
  if (q.isLoading) return <Loading />;
  if (!q.data) return <Empty>That questionnaire was not found.</Empty>;
  const d = q.data;
  const open = d.status === "DRAFT" || d.status === "SENT";
  const confirmThen = (msg: string, what: string) => { if (confirm(msg)) action.mutate(what); };
  const fileOf = (aid: string | null) => d.files.filter((f) => f.answer_id === aid);
  let lastSection: string | null = null;
  return (
    <>
      <div className="mb-2 text-label"><Link to="/third-parties/assessments" className="text-txt2 hover:text-accent">← Assessments</Link></div>
      <PageHead eyebrow={`Vendor questionnaire · ${tierLabel(d.profile.tier)}`} title={d.vendor.name}
        lead={`${d.template_name} · started ${fmtDate(d.created_at)}${d.respondent_email ? ` · respondent ${d.respondent_name ?? ""} <${d.respondent_email}>` : ""}`}
        action={<div className="flex flex-wrap items-center justify-end gap-2">
          <Pill tone={STATUS_TONE[d.status]}>{STATUS_LABEL[d.status]}</Pill>
          {d.status === "SENT" && <Pill tone={d.link_state === "live" ? "info" : "bad"}>{LINK_LABEL[d.link_state]}</Pill>}
        </div>} />
      {err && <p role="alert" className="mb-3 text-label text-bad">{err}</p>}
      <div className="mb-4 flex flex-wrap gap-2">
        {edit && open && <button type="button" className="btn-primary" onClick={() => action.mutate("send")}>
          {d.status === "DRAFT" ? "Create vendor link" : "Reissue link"}</button>}
        {edit && d.status === "SENT" && d.link_state === "live" &&
          <button type="button" className="btn" onClick={() => confirmThen("Withdraw the vendor's link? It stops working at once.", "revoke")}>Withdraw link</button>}
        {edit && open && <button type="button" className="btn" onClick={() => action.mutate("mark-submitted")}>Mark as submitted</button>}
        {edit && d.status === "SUBMITTED" && <button type="button" className="btn-primary" onClick={() => setDeciding(true)}>Record decision</button>}
        {edit && d.status === "SUBMITTED" && <button type="button" className="btn" onClick={() => confirmThen("Reopen for the vendor? They get a new link.", "reopen")}>Reopen for vendor</button>}
        {edit && (open || d.status === "SUBMITTED") && <button type="button" className="btn" onClick={() => confirmThen("Cancel this questionnaire?", "cancel")}>Cancel</button>}
        {edit && (d.status === "DRAFT" || d.status === "CANCELLED") && <button type="button" className="btn" onClick={() => confirmThen("Delete this questionnaire?", "delete")}>Delete</button>}
        <div className="flex-1" />
        <button type="button" className="btn" onClick={() => downloadFile(`${VA}/questionnaires/${id}/export.pdf`)}>PDF</button>
        <button type="button" className="btn" onClick={() => downloadFile(`${VA}/questionnaires/${id}/export.xlsx`)}>XLSX</button>
      </div>
      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <Card>
          <div className="eyebrow mb-2">Answers ({d.score.answered}/{d.score.total})</div>
          <div className="flex flex-col">
            {d.answers.map((a) => {
              const head = a.section && a.section !== lastSection ? a.section : null;
              lastSection = a.section;
              return (
                <div key={a.id}>
                  {head && <div className="eyebrow mt-3 border-t border-bd pt-3 first:mt-0 first:border-t-0 first:pt-0">{head}</div>}
                  <AnswerRow q={d} a={a} files={fileOf(a.id)} edit={edit} onSaved={refresh}
                    finding={d.findings.find((f) => f.answer_id === a.id)} task={d.tasks.find((t) => t.answer_id === a.id)} />
                </div>);
            })}
          </div>
        </Card>
        <div className="flex flex-col gap-4">
          <ScoreCard d={d} />
          <AssessmentCard d={d} />
          <FilesCard d={d} edit={edit} canPromote={can("evidence", "add")} files={d.files} onSaved={refresh} />
          {(d.findings.length > 0 || d.tasks.length > 0) && (
            <Card>
              <div className="eyebrow mb-2">Follow-up</div>
              {d.findings.map((f) => (
                <Link key={f.id} to={`/findings/view/${f.id}`} className="flex gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                  <span className="font-mono text-caption">{f.reference}</span><span className="min-w-0 flex-1 truncate">{f.title}</span>
                  <Pill tone={f.status === "closed" ? "ok" : "bad"}>{f.status}</Pill></Link>))}
              {d.tasks.map((t) => (
                <Link key={t.id} to="/tasks" className="flex gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
                  <span className="text-caption text-txt3">{t.kind === "REASSESSMENT" ? "Reassess" : "Task"}</span>
                  <span className="min-w-0 flex-1 truncate">{t.title}</span>
                  <span className="text-caption text-txt3">{fmtDate(t.next_due_at)}</span></Link>))}
            </Card>)}
        </div>
      </div>
      {link && <LinkReveal result={link} onClose={() => setLink(null)} />}
      {deciding && <DecideModal d={d} onClose={() => setDeciding(false)} onDone={refresh} />}
    </>
  );
}

function AnswerRow({ q, a, files, edit, onSaved, finding, task }: {
  q: QDetail; a: Answer; files: VFile[]; edit: boolean; onSaved: () => void;
  finding?: QDetail["findings"][number]; task?: QDetail["tasks"][number];
}) {
  const can = useCan();
  const staffEdit = edit && (q.status === "DRAFT" || q.status === "SENT");
  const reviewing = edit && q.status === "SUBMITTED";
  const [value, setValue] = useState(a.value ?? "");
  const [comment, setComment] = useState(a.comment ?? "");
  const [entry, setEntry] = useState<string | null>(a.answer_library_entry_id);
  const [note, setNote] = useState(a.reviewer_note ?? "");
  const [showSuggest, setShowSuggest] = useState(false);
  const [err, setErr] = useState("");
  const dirty = value !== (a.value ?? "") || comment !== (a.comment ?? "") || entry !== a.answer_library_entry_id;
  const suggest = useQuery({ queryKey: ["al-suggest", a.text], enabled: showSuggest,
    queryFn: () => get<Suggestion[]>(`/answer-library/suggest?question=${encodeURIComponent(a.text.slice(0, 2000))}`) });
  const save = useMutation({
    mutationFn: () => api.put(`${VA}/questionnaires/${q.id}/answers`, { answers: [{ answer_id: a.id, value: value || null,
      comment: comment.trim() || null, answer_library_entry_id: entry }] }),
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  const review = useMutation({
    mutationFn: (status: string) => api.patch(`${VA}/questionnaires/${q.id}/answers/${a.id}/review`,
      { review_status: status, reviewer_note: note.trim() || null }),
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  return (
    <div className={cn("border-t border-bd py-2.5 first:border-t-0", a.is_failed && "bg-bad-bg/30")}>
      <div className="flex items-start gap-3">
        <span className="w-12 shrink-0 font-mono text-caption text-txt3">{a.number}</span>
        <div className="min-w-0 flex-1">
          <div className="text-sm">{a.text}</div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-caption">
            {a.is_critical && <Pill tone="bad">critical</Pill>}
            {a.weight !== 1 && <span className="text-txt3">weight {a.weight}</span>}
            {a.answered_by && <span className="text-txt3">answered by {a.answered_by.toLowerCase()}</span>}
            {a.review_status !== "PENDING" && <Pill tone={REVIEW_TONE[a.review_status]}>{REVIEW_LABEL[a.review_status]}</Pill>}
            {finding && <Link to={`/findings/view/${finding.id}`} className="text-bad hover:underline">{finding.reference}</Link>}
            {task && <span className="text-warn">task: {task.title}</span>}
          </div>
          {!staffEdit && a.comment && <p className="mt-1 whitespace-pre-wrap text-label text-txt2">{a.comment}</p>}
          {a.reviewer_note && !reviewing && <p className="mt-1 text-label text-txt3">Reviewer: {a.reviewer_note}</p>}
          {files.length > 0 && <div className="mt-1 flex flex-wrap gap-2">{files.map((f) => (
            <button key={f.id} type="button" className="text-caption text-accent hover:underline"
              onClick={() => downloadFile(`${VA}/questionnaires/${q.id}/files/${f.id}`, f.name)}>📎 {f.name}</button>))}</div>}
        </div>
        {!staffEdit && <Pill tone={VALUE_TONE[a.value ?? ""] ?? "na"}>{valueLabel(a.value)}</Pill>}
      </div>
      {staffEdit && (
        <div className="mt-2 flex flex-col gap-2 pl-[60px]">
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label={`Answer ${a.number ?? ""}`} value={value} onChange={(e) => setValue(e.target.value)} className={cn(inputCls, "w-40")}>
              <option value="">—</option>
              {a.response_scale.map((v) => <option key={v} value={v}>{valueLabel(v)}</option>)}
            </select>
            {can("answer_library", "view") && <button type="button" className="btn" onClick={() => setShowSuggest((s) => !s)}>
              {showSuggest ? "Hide library" : "Answer library"}</button>}
            {dirty && <button type="button" className="btn-primary" onClick={() => save.mutate()} disabled={save.isPending}>Save</button>}
          </div>
          <textarea rows={2} aria-label="Comment" value={comment} onChange={(e) => setComment(e.target.value)} className={inputCls} maxLength={4000} />
          {showSuggest && (
            <div className="rounded-md border border-bd bg-canvas p-2 text-label">
              {suggest.isLoading ? "Looking…" : (suggest.data ?? []).length === 0 ? <span className="text-txt3">No approved library answer matches this question.</span>
                : (suggest.data ?? []).map((s) => (
                  <div key={s.id} className="flex items-start gap-2 border-t border-bd py-1.5 first:border-t-0">
                    <div className="min-w-0 flex-1"><b>{s.title}</b> <span className="text-caption text-txt3">({s.match})</span>
                      {s.answer_text && <p className="text-caption text-txt2">{s.answer_text}</p>}</div>
                    <button type="button" className="btn" onClick={() => {
                      if (s.response_value && a.response_scale.includes(s.response_value)) setValue(s.response_value);
                      if (s.answer_text) setComment(s.answer_text);
                      setEntry(s.id); setShowSuggest(false);
                    }}>Use</button>
                  </div>))}
            </div>)}
        </div>)}
      {reviewing && (
        <div className="mt-2 flex flex-wrap items-center gap-2 pl-[60px]">
          <input aria-label="Reviewer note" placeholder="Reviewer note" value={note} onChange={(e) => setNote(e.target.value)} className={cn(inputCls, "w-64")} maxLength={4000} />
          {(["ACCEPTED", "NEEDS_INFO", "REJECTED"] as const).map((s) => (
            <button key={s} type="button" className={cn("btn", a.review_status === s && "border-accent text-accent")}
              onClick={() => review.mutate(s)}>{REVIEW_LABEL[s]}</button>))}
        </div>)}
      {err && <p role="alert" className="mt-1 pl-[60px] text-label text-bad">{err}</p>}
    </div>
  );
}

function ScoreCard({ d }: { d: QDetail }) {
  const s = d.score;
  return (
    <Card>
      <div className="eyebrow mb-2">Score</div>
      <div className="flex items-baseline gap-2">
        <span className="text-title font-semibold">{s.score_pct == null ? "—" : `${s.score_pct}%`}</span>
        {s.suggested_outcome && <Pill tone={OUTCOME_TONE[s.suggested_outcome]}>{OUTCOME_LABEL[s.suggested_outcome]}</Pill>}
      </div>
      <p className="mt-1 text-caption text-txt2">{s.answered} of {s.total} answered · {s.failed_count} failed
        {s.failed_critical_count ? ` (${s.failed_critical_count} critical)` : ""}</p>
    </Card>
  );
}

function AssessmentCard({ d }: { d: QDetail }) {
  const a = d.assessment;
  return (
    <Card>
      <div className="eyebrow mb-2">Assessment</div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-label">
        <dt className="text-txt3">Outcome</dt><dd>{a.outcome ? <Pill tone={OUTCOME_TONE[a.outcome]}>{OUTCOME_LABEL[a.outcome]}</Pill> : "—"}</dd>
        <dt className="text-txt3">Assessed</dt><dd>{fmtDate(a.assessed_at)}</dd>
        <dt className="text-txt3">Expires</dt><dd>{fmtDate(a.expires_at)}</dd>
        <dt className="text-txt3">Security owner</dt><dd>{d.vendor.security_owner_name ?? "—"}</dd>
        <dt className="text-txt3">Submitted</dt><dd>{d.submitted_at ? `${fmtDate(d.submitted_at)} by ${d.submitter_name ?? "—"}` : "—"}</dd>
      </dl>
      <Link to={`/third-parties/view/${d.vendor.id}`} className="mt-2 inline-block text-label text-accent hover:underline">Open vendor →</Link>
    </Card>
  );
}

function FilesCard({ d, edit, canPromote, files, onSaved }: {
  d: QDetail; edit: boolean; canPromote: boolean; files: VFile[]; onSaved: () => void;
}) {
  const [err, setErr] = useState("");
  const upload = useMutation({
    mutationFn: (f: File) => { const fd = new FormData(); fd.append("file", f); return api.post(`${VA}/questionnaires/${d.id}/files`, fd); },
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  const promote = useMutation({
    mutationFn: (fid: string) => api.post(`${VA}/questionnaires/${d.id}/files/${fid}/promote`),
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  return (
    <Card>
      <div className="eyebrow mb-2">Files ({files.length})</div>
      {files.length === 0 && <p className="text-label text-txt3">No files attached.</p>}
      {files.map((f) => (
        <div key={f.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
          <button type="button" className="min-w-0 flex-1 truncate text-left hover:text-accent"
            onClick={() => downloadFile(`${VA}/questionnaires/${d.id}/files/${f.id}`, f.name)}>{f.name}</button>
          <span className="text-caption text-txt3">{f.uploaded_by.toLowerCase()}</span>
          {f.evidence_id ? <Link to={`/evidence/view/${f.evidence_id}`} className="text-caption text-accent">evidence</Link>
            : canPromote && <button type="button" className="text-caption text-accent hover:underline" onClick={() => promote.mutate(f.id)}>File as evidence</button>}
        </div>))}
      {edit && d.status !== "REVIEWED" && d.status !== "CANCELLED" && (
        <label className="btn mt-2 inline-block cursor-pointer">Attach a file
          <input type="file" className="hidden" accept=".pdf,.png,.jpg,.jpeg,.docx,.xlsx,.csv,.txt"
            onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ""; }} /></label>)}
      {err && <p role="alert" className="mt-1 text-label text-bad">{err}</p>}
    </Card>
  );
}

function DecideModal({ d, onClose, onDone }: { d: QDetail; onClose: () => void; onDone: () => void }) {
  const can = useCan();
  const [outcome, setOutcome] = useState<Outcome>(d.score.suggested_outcome ?? "PASS");
  const [expires, setExpires] = useState(d.default_expires_at);
  const [sens, setSens] = useState(d.assessment.data_sensitivity ?? "");
  const [impact, setImpact] = useState(d.assessment.business_impact ?? "");
  const [notes, setNotes] = useState(d.assessment.notes ?? "");
  const [pdf, setPdf] = useState(can("evidence", "add"));
  const [findings, setFindings] = useState(true);
  const [tasks, setTasks] = useState(true);
  const [err, setErr] = useState("");
  const [result, setResult] = useState<{ findings: unknown[]; tasks: unknown[]; warnings: string[] } | null>(null);
  const decide = useMutation({
    mutationFn: () => api.post(`${VA}/questionnaires/${d.id}/decide`, {
      outcome, expires_at: expires || null, data_sensitivity: sens || null, business_impact: impact || null,
      notes: notes.trim() || null, file_pdf_as_evidence: pdf, open_findings: findings, create_tasks: tasks,
    }).then((r) => r.data),
    onSuccess: (r) => { setResult(r); onDone(); },
    onError: (e) => setErr(errText(e)),
  });
  if (result) return (
    <Modal open onClose={onClose} title="Decision recorded">
      <p className="text-sm">{result.findings.length} finding(s) opened, {result.tasks.length} task(s) created.</p>
      {result.warnings.map((w) => <p key={w} className="mt-1 text-label text-warn">{w}</p>)}
      <div className="mt-4 flex justify-end"><button type="button" className="btn-primary" onClick={onClose}>Done</button></div>
    </Modal>
  );
  return (
    <Modal open onClose={onClose} title="Record the assessment decision" size="lg">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); decide.mutate(); }}>
        <p className="text-label text-txt2">Writes the outcome and expiry onto the vendor's assessment record.
          Score {d.score.score_pct ?? "—"}% · {d.score.failed_count} failed ({d.score.failed_critical_count} critical).</p>
        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1 text-sm font-medium">Outcome
            <select value={outcome} onChange={(e) => setOutcome(e.target.value as Outcome)} className={inputCls}>
              {(Object.keys(OUTCOME_LABEL) as Outcome[]).map((o) => <option key={o} value={o}>{OUTCOME_LABEL[o]}</option>)}
            </select></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Valid until
            <input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} className={inputCls} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Data sensitivity
            <select value={sens} onChange={(e) => setSens(e.target.value)} className={inputCls}>
              <option value="">—</option>{SENSITIVITY.map((l) => <option key={l} value={l}>{l.toLowerCase()}</option>)}</select></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Business impact
            <select value={impact} onChange={(e) => setImpact(e.target.value)} className={inputCls}>
              <option value="">—</option>{IMPACT.map((l) => <option key={l} value={l}>{l.toLowerCase()}</option>)}</select></label>
        </div>
        <label className="flex flex-col gap-1 text-sm font-medium">Notes
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} className={inputCls} maxLength={8000} /></label>
        <div className="flex flex-col gap-1.5 text-sm">
          <label className="flex items-center gap-2"><input type="checkbox" checked={findings} onChange={(e) => setFindings(e.target.checked)} />
            Open a finding for each failed critical question</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={tasks} onChange={(e) => setTasks(e.target.checked)} disabled={outcome !== "PASS_WITH_ACTIONS"} />
            Create a task for each other failed question (pass with actions)</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={pdf} onChange={(e) => setPdf(e.target.checked)} disabled={!can("evidence", "add")} />
            File the finished questionnaire as evidence (PDF)</label>
        </div>
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={decide.isPending}>{decide.isPending ? "Saving…" : "Record decision"}</button>
        </div>
      </form>
    </Modal>
  );
}
