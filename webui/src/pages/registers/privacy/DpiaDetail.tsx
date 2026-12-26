import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, Download, Lock } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, inputCls, Loading, Modal, Pill, Segment } from "../../../lib/ui";
import {
  DPIA_STATUS_LABEL, DPIA_STATUS_TONE, DpiaAnswer, DpiaDetail as Detail, REGIME_LABEL, REGIMES, RISK_LEVELS,
  SCREENING_LABEL, fmtDate,
} from "../../../lib/privacy";
import { OwnerSelect } from "../Registers";
import { ErrorNote, Facts, Field, RegimePill } from "./shared";

const CHOICES = [
  { v: "YES", label: "Yes", tone: "yes" }, { v: "NO", label: "No", tone: "na" },
  { v: "NA", label: "N/A", tone: "na" }, { v: "UNSURE", label: "Unsure", tone: "warn" },
];
type Named = { id: string; title: string; reference?: string | null };

function useInvalidate(id: string) {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["privacy"] });
    qc.invalidateQueries({ queryKey: ["dashboard"] });
    qc.invalidateQueries({ queryKey: ["findings"] });
    void id;
  };
}

function Questionnaire({ d, editable }: { d: Detail; editable: boolean }) {
  const refresh = useInvalidate(d.id);
  const [draft, setDraft] = useState<Record<string, Partial<DpiaAnswer>>>({});
  const [err, setErr] = useState("");
  useEffect(() => { setDraft({}); }, [d.id, d.updated_at]);
  const save = useMutation({
    mutationFn: () => api.put(`/privacy/dpias/${d.id}/answers`, {
      answers: Object.entries(draft).map(([question_key, a]) => {
        const cur = d.answers.find((x) => x.question_key === question_key)!;
        return { question_key, answer_choice: a.answer_choice ?? cur.answer_choice,
          answer_text: (a.answer_text ?? cur.answer_text) || null };
      }),
    }),
    onSuccess: () => { setDraft({}); setErr(""); refresh(); },
    onError: (e) => setErr(errText(e)),
  });
  const sections = useMemo(() => {
    const out: [string, DpiaAnswer[]][] = [];
    for (const a of d.answers) {
      const last = out[out.length - 1];
      if (last && last[0] === a.section) last[1].push(a); else out.push([a.section, [a]]);
    }
    return out;
  }, [d.answers]);
  const dirty = Object.keys(draft).length > 0;
  return (
    <Card>
      <div className="mb-2 flex items-center gap-2">
        <h2 className="text-body font-semibold">Questionnaire</h2>
        <span className="text-label text-txt2">Screening suggests: <b>{SCREENING_LABEL[d.screening_suggestion.result]}</b>
          {" "}({d.screening_suggestion.edpb_criteria_met} EDPB criteria, {d.screening_suggestion.dpdp_indicators_met} DPDP indicators)</span>
        {editable && <button className="btn btn-primary ml-auto" disabled={!dirty || save.isPending}
          onClick={() => save.mutate()}>{save.isPending ? "Saving…" : "Save answers"}</button>}
      </div>
      <ErrorNote msg={err} />
      {sections.map(([section, answers]) => (
        <div key={section} className="mt-4">
          <div className="eyebrow mb-1">{d.section_labels[section] ?? section}</div>
          {answers.map((a) => {
            const choice = draft[a.question_key]?.answer_choice ?? a.answer_choice ?? "";
            const text = draft[a.question_key]?.answer_text ?? a.answer_text ?? "";
            const put = (p: Partial<DpiaAnswer>) => setDraft((x) => ({ ...x, [a.question_key]: { ...x[a.question_key], ...p } }));
            return (
              <div key={a.question_key} className="border-t border-bd py-2.5 first:border-t-0">
                <div className="text-sm">{a.question_text}{a.group === "dpdp" && <span className="ml-1.5 text-caption text-txt3">(DPDP)</span>}</div>
                {editable ? (
                  <div className="mt-1.5 flex flex-wrap items-start gap-2">
                    <Segment value={choice} onChange={(v) => put({ answer_choice: v })} options={CHOICES} />
                    <input value={text} onChange={(e) => put({ answer_text: e.target.value })} placeholder="Notes"
                      aria-label={`Notes for ${a.question_key}`} className={inputCls + " min-w-[200px] flex-1"} />
                  </div>
                ) : (
                  <div className="mt-1 text-label text-txt2">
                    {choice ? <Pill tone={choice === "YES" ? "yes" : choice === "UNSURE" ? "warn" : "na"}>{choice.toLowerCase()}</Pill> : "unanswered"}
                    {text && <span className="ml-2">{text}</span>}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ))}
    </Card>
  );
}

function Assessment({ d, editable }: { d: Detail; editable: boolean }) {
  const refresh = useInvalidate(d.id);
  const init = () => ({
    title: d.title, regime: d.regime, project_description: d.project_description ?? "", screening_result: d.screening_result,
    risk_description: d.risk_description ?? "", inherent_risk: d.inherent_risk ?? "", measures: d.measures ?? "",
    residual_risk: d.residual_risk ?? "", dpo_consulted: d.dpo_consulted, dpo_advice: d.dpo_advice ?? "",
    prior_consultation_required: d.prior_consultation_required, owner_person_id: d.owner_person_id ?? "",
    reviewer_person_id: d.reviewer_person_id ?? "",
  });
  const [f, setF] = useState(init);
  const [err, setErr] = useState("");
  useEffect(() => { setF(init()); }, [d.id, d.updated_at]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (p: Partial<ReturnType<typeof init>>) => setF((x) => ({ ...x, ...p }));
  const save = useMutation({
    mutationFn: () => {
      const n = (v: string) => (v.trim() === "" ? null : v.trim());
      return api.patch(`/privacy/dpias/${d.id}`, {
        ...f, project_description: n(f.project_description), risk_description: n(f.risk_description),
        inherent_risk: n(f.inherent_risk), measures: n(f.measures), residual_risk: n(f.residual_risk),
        dpo_advice: n(f.dpo_advice), owner_person_id: n(f.owner_person_id), reviewer_person_id: n(f.reviewer_person_id),
      });
    },
    onSuccess: () => { setErr(""); refresh(); },
    onError: (e) => setErr(errText(e)),
  });
  if (!editable) {
    return (
      <Card>
        <h2 className="mb-3 text-body font-semibold">Assessment</h2>
        <Facts rows={[
          ["Subject", d.activity_reference ? `${d.activity_reference} ${d.activity_name}` : d.project_description],
          ["Screening", SCREENING_LABEL[d.screening_result]], ["Risk", d.risk_description],
          ["Inherent risk", d.inherent_risk?.toLowerCase()], ["Measures", d.measures], ["Residual risk", d.residual_risk?.toLowerCase()],
          ["DPO consulted", d.dpo_consulted ? "Yes" : "No"], ["DPO advice", d.dpo_advice],
          ["Prior consultation", d.prior_consultation_required ? "Required" : "Not required"],
          ["Owner", d.owner_name], ["Reviewer", d.reviewer_name],
        ]} />
      </Card>
    );
  }
  const level = (k: "inherent_risk" | "residual_risk", label: string) => (
    <Field label={label}>
      <select value={f[k]} onChange={(e) => set({ [k]: e.target.value })} className={inputCls + " mt-1"}>
        <option value="">—</option>{RISK_LEVELS.map((l) => <option key={l} value={l}>{l.toLowerCase()}</option>)}
      </select>
    </Field>
  );
  return (
    <Card>
      <h2 className="mb-3 text-body font-semibold">Assessment</h2>
      <form onSubmit={(e) => { e.preventDefault(); save.mutate(); }} className="grid grid-cols-2 gap-3">
        <Field label="Title" wide><input value={f.title} onChange={(e) => set({ title: e.target.value })} className={inputCls + " mt-1"} /></Field>
        <Field label="Regime">
          <select value={f.regime} onChange={(e) => set({ regime: e.target.value as Detail["regime"] })} className={inputCls + " mt-1"}>
            {REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
          </select>
        </Field>
        <Field label="Screening decision">
          <select value={f.screening_result} onChange={(e) => set({ screening_result: e.target.value })} className={inputCls + " mt-1"}>
            {Object.entries(SCREENING_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </Field>
        {!d.processing_activity_id && <Field label="Project description" wide><textarea rows={2} value={f.project_description}
          onChange={(e) => set({ project_description: e.target.value })} className={inputCls + " mt-1"} /></Field>}
        <Field label="Risk to individuals" wide><textarea rows={2} value={f.risk_description}
          onChange={(e) => set({ risk_description: e.target.value })} className={inputCls + " mt-1"} /></Field>
        {level("inherent_risk", "Inherent risk")}{level("residual_risk", "Residual risk")}
        <Field label="Measures" wide><textarea rows={2} value={f.measures} onChange={(e) => set({ measures: e.target.value })} className={inputCls + " mt-1"} /></Field>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.dpo_consulted}
          onChange={(e) => set({ dpo_consulted: e.target.checked })} /> DPO consulted</label>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={f.prior_consultation_required}
          onChange={(e) => set({ prior_consultation_required: e.target.checked })} /> Prior consultation with the regulator required</label>
        {f.dpo_consulted && <Field label="DPO advice" wide><textarea rows={2} value={f.dpo_advice}
          onChange={(e) => set({ dpo_advice: e.target.value })} className={inputCls + " mt-1"} /></Field>}
        <Field label="Owner"><OwnerSelect value={f.owner_person_id} onChange={(v) => set({ owner_person_id: v })} label="Owner" /></Field>
        <Field label="Reviewer (DPO)"><OwnerSelect value={f.reviewer_person_id} onChange={(v) => set({ reviewer_person_id: v })} label="Reviewer" /></Field>
        <div className="col-span-2"><ErrorNote msg={err} /></div>
        <div className="col-span-2 flex justify-end"><button type="submit" className="btn btn-primary" disabled={save.isPending}>
          {save.isPending ? "Saving…" : "Save assessment"}</button></div>
      </form>
    </Card>
  );
}

function Links({ d }: { d: Detail }) {
  const can = useCan();
  const refresh = useInvalidate(d.id);
  const editable = can("privacy", "edit") && d.status !== "SUPERSEDED";
  const detachable = can("privacy", "edit") && d.status === "DRAFT";
  const evidence = useQuery({ queryKey: ["evidence", ""], enabled: editable && can("evidence", "view"), queryFn: () => get<Named[]>("/evidence") });
  const risks = useQuery({ queryKey: ["risks", "all"], enabled: editable && can("risks", "view"), queryFn: () => get<Named[]>("/risks") });
  const [err, setErr] = useState("");
  const [finding, setFinding] = useState("");
  const call = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => { setErr(""); setFinding(""); refresh(); },
    onError: (e) => setErr(errText(e)),
  });
  const row = (key: string, label: React.ReactNode, onRemove?: () => void) => (
    <div key={key} className="flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0">
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {onRemove && <button className="text-caption text-bad" onClick={onRemove}>Remove</button>}
    </div>
  );
  return (
    <Card>
      <h2 className="mb-2 text-body font-semibold">Evidence, risks &amp; findings</h2>
      <ErrorNote msg={err} />
      <div className="eyebrow mb-1 mt-2">Evidence</div>
      {d.evidence.length === 0 && <div className="text-label text-txt3">None linked.</div>}
      {d.evidence.map((e) => row(e.id, e.title, detachable ? () => call.mutate(() => api.delete(`/privacy/dpias/${d.id}/evidence/${e.id}`)) : undefined))}
      {editable && evidence.data && (
        <select value="" aria-label="Link evidence" className={inputCls + " mt-1"}
          onChange={(e) => { const v = e.target.value; if (v) call.mutate(() => api.post(`/privacy/dpias/${d.id}/evidence`, { evidence_id: v })); }}>
          <option value="">Link evidence…</option>
          {evidence.data.filter((x) => !d.evidence.some((e) => e.id === x.id)).map((x) => <option key={x.id} value={x.id}>{x.title}</option>)}
        </select>
      )}
      <div className="eyebrow mb-1 mt-4">Risks</div>
      {d.risks.length === 0 && <div className="text-label text-txt3">None linked.</div>}
      {d.risks.map((r) => row(r.id, can("risks", "view") ? <Link className="hover:text-accent" to={`/risks/view/${r.id}`}>{r.reference} {r.title}</Link>
        : `${r.reference ?? ""} ${r.title}`, detachable ? () => call.mutate(() => api.delete(`/privacy/dpias/${d.id}/risks/${r.id}`)) : undefined))}
      {editable && risks.data && (
        <select value="" aria-label="Link a risk" className={inputCls + " mt-1"}
          onChange={(e) => { const v = e.target.value; if (v) call.mutate(() => api.post(`/privacy/dpias/${d.id}/risks`, { risk_id: v })); }}>
          <option value="">Link a risk…</option>
          {risks.data.filter((x) => !d.risks.some((r) => r.id === x.id)).map((x) => <option key={x.id} value={x.id}>{x.reference} {x.title}</option>)}
        </select>
      )}
      <div className="eyebrow mb-1 mt-4">Findings</div>
      {d.findings.length === 0 && <div className="text-label text-txt3">None raised.</div>}
      {d.findings.map((f) => row(f.id, <>
        {can("audits", "view") ? <Link className="hover:text-accent" to={`/findings/view/${f.id}`}>{f.reference}</Link> : f.reference}
        {" "}{f.title} <Pill tone={f.status}>{f.status}</Pill></>,
        detachable ? () => call.mutate(() => api.delete(`/privacy/dpias/${d.id}/findings/${f.id}`)) : undefined))}
      {editable && (
        <form className="mt-1 flex gap-2" onSubmit={(e) => {
          e.preventDefault();
          if (finding.trim()) call.mutate(() => api.post(`/privacy/dpias/${d.id}/findings`, { title: finding.trim() }));
        }}>
          <input value={finding} onChange={(e) => setFinding(e.target.value)} placeholder="Raise a finding, e.g. no DPA with the vendor"
            aria-label="New finding title" className={inputCls} />
          <button className="btn" type="submit" disabled={!finding.trim()}>Raise</button>
        </form>
      )}
    </Card>
  );
}

function DecideModal({ d, onClose }: { d: Detail; onClose: () => void }) {
  const refresh = useInvalidate(d.id);
  const [decision, setDecision] = useState("APPROVED");
  const [note, setNote] = useState("");
  const [signer, setSigner] = useState(d.reviewer_person_id ?? "");
  const [review, setReview] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`/privacy/dpias/${d.id}/decide`, { decision, note: note.trim() || null,
      signed_off_by_person_id: decision === "APPROVED" ? signer || null : null, next_review_at: review || null }),
    onSuccess: () => { refresh(); onClose(); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title={`Sign off ${d.reference} v${d.version}`}>
      <div className="flex flex-col gap-3">
        <Segment value={decision} onChange={setDecision} options={[
          { v: "APPROVED", label: "Approve", tone: "ok" }, { v: "REJECTED", label: "Reject", tone: "bad" }]} />
        {decision === "APPROVED" && (
          <>
            <Field label="Signed off by"><OwnerSelect value={signer} onChange={setSigner} label="Signed off by" /></Field>
            <Field label="Next review"><input type="date" value={review} onChange={(e) => setReview(e.target.value)} className={inputCls + " mt-1"} /></Field>
          </>
        )}
        <Field label={decision === "REJECTED" ? "Reason (required)" : "Note"}>
          <textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} className={inputCls + " mt-1"} /></Field>
        <p className="text-caption text-txt3">Once decided, this version is frozen and fingerprinted. Changes need an amendment (a new version).</p>
        <ErrorNote msg={err} />
        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="btn">Cancel</button>
          <button onClick={() => m.mutate()} disabled={m.isPending} className="btn btn-primary">{m.isPending ? "Saving…" : "Record decision"}</button>
        </div>
      </div>
    </Modal>
  );
}

function AmendModal({ d, onClose }: { d: Detail; onClose: () => void }) {
  const refresh = useInvalidate(d.id);
  const nav = useNavigate();
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: () => api.post<{ id: string }>(`/privacy/dpias/${d.id}/amend`, { reason: reason.trim() }).then((r) => r.data),
    onSuccess: (r) => { refresh(); onClose(); nav(`/data/dpias/${r.id}`); },
    onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title={`Amend ${d.reference}`}>
      <div className="flex flex-col gap-3">
        <p className="text-sm text-txt2">Starts version {d.version + 1} as a draft, copying the answers and links. Version {d.version} stays
          {d.status === "APPROVED" ? " approved until the new one is approved." : " as recorded."}</p>
        <Field label="Why is it changing?"><textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} className={inputCls + " mt-1"} /></Field>
        <ErrorNote msg={err} />
        <div className="flex justify-end gap-2">
          <button onClick={onClose} className="btn">Cancel</button>
          <button onClick={() => m.mutate()} disabled={!reason.trim() || m.isPending} className="btn btn-primary">Start amendment</button>
        </div>
      </div>
    </Modal>
  );
}

export default function DpiaDetail() {
  const { id = "" } = useParams();
  const can = useCan();
  const nav = useNavigate();
  const refresh = useInvalidate(id);
  const { data: d, isLoading, error } = useQuery({ queryKey: ["privacy", "dpia", id], queryFn: () => get<Detail>(`/privacy/dpias/${id}`) });
  const [modal, setModal] = useState<"" | "decide" | "amend">("");
  const [err, setErr] = useState("");
  const act = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => { setErr(""); refresh(); },
    onError: (e) => setErr(errText(e)),
  });
  const del = useMutation({
    mutationFn: () => api.delete(`/privacy/dpias/${id}`),
    onSuccess: () => { refresh(); nav("/data/dpias"); },
    onError: (e) => setErr(errText(e)),
  });
  async function exportPdf() {
    try { await downloadFile(`/privacy/dpias/${id}/export.pdf`, `${d?.reference ?? "dpia"}.pdf`); }
    catch (e) { setErr(await blobErrText(e, "Could not build the PDF.")); }
  }
  if (isLoading) return <Loading />;
  if (error || !d) return <ErrorNote msg={errText(error, "DPIA not found.")} />;
  const draft = d.status === "DRAFT";
  const head = d.versions[0]?.id === d.id;
  return (
    <>
      <Link to="/data/dpias" className="mb-3 inline-flex items-center gap-1 text-label text-txt2 hover:text-accent"><ArrowLeft size={14} /> All DPIAs</Link>
      <div className="mb-4 flex flex-wrap items-start gap-3">
        <div>
          <div className="font-mono text-label font-semibold text-accent">{d.reference} · v{d.version} · {d.kind}</div>
          <h2 className="text-title font-semibold">{d.title}</h2>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <Pill tone={DPIA_STATUS_TONE[d.status]}>{DPIA_STATUS_LABEL[d.status]}</Pill><RegimePill regime={d.regime} />
            {d.frozen && <span className="inline-flex items-center gap-1 text-caption text-txt3"><Lock size={12} /> frozen</span>}
            {!head && <span className="text-caption text-txt3">a newer version exists</span>}
          </div>
        </div>
        <div className="ml-auto flex flex-wrap gap-2">
          <button className="btn" onClick={exportPdf}><Download size={15} /> PDF</button>
          {draft && can("privacy", "edit") && <button className="btn btn-primary" onClick={() => act.mutate(() => api.post(`/privacy/dpias/${id}/submit`))}>Submit for sign-off</button>}
          {d.status === "IN_REVIEW" && can("privacy", "edit") && <button className="btn" onClick={() => act.mutate(() => api.post(`/privacy/dpias/${id}/withdraw`))}>Withdraw</button>}
          {d.status === "IN_REVIEW" && can("privacy", "approve") && <button className="btn btn-primary" onClick={() => setModal("decide")}>Sign off…</button>}
          {(d.status === "APPROVED" || d.status === "REJECTED") && head && can("privacy", "edit") &&
            <button className="btn" onClick={() => setModal("amend")}>Amend</button>}
          {draft && can("privacy", "delete") && <button className="btn text-bad" onClick={() => { if (confirm(`Delete draft ${d.reference} v${d.version}?`)) del.mutate(); }}>Delete</button>}
        </div>
      </div>
      <ErrorNote msg={err} />
      {d.amendment_reason && <p className="mb-3 text-label text-txt2">Amendment of v{d.version - 1}: {d.amendment_reason}</p>}
      <div className="grid gap-4 lg:grid-cols-[1fr_340px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Assessment d={d} editable={draft && can("privacy", "edit")} />
          <Questionnaire d={d} editable={draft && can("privacy", "edit")} />
        </div>
        <div className="flex flex-col gap-4">
          {(d.status === "APPROVED" || d.status === "REJECTED" || d.status === "SUPERSEDED") && d.decided_at && (
            <Card>
              <h2 className="mb-2 text-body font-semibold">Sign-off</h2>
              <Facts rows={[["Decided", fmtDate(d.decided_at)], ["Signed off by", d.signed_off_by_name], ["Recorded by", d.decided_by_name],
                ["Note", d.decision_note], ["Next review", fmtDate(d.next_review_at)],
                ["Fingerprint", <span className="font-mono text-caption">{d.content_sha256?.slice(0, 16)}…</span>]]} />
            </Card>
          )}
          {d.status === "IN_REVIEW" && <Card><Facts rows={[["Submitted", fmtDate(d.submitted_at)], ["Reviewer", d.reviewer_name]]} /></Card>}
          <Links d={d} />
          <Card>
            <h2 className="mb-2 text-body font-semibold">Versions</h2>
            {d.versions.map((v) => (
              <Link key={v.id} to={`/data/dpias/${v.id}`} className={"flex items-center gap-2 border-t border-bd py-1.5 text-sm first:border-t-0 hover:text-accent" + (v.id === d.id ? " font-semibold" : "")}>
                <span className="font-mono text-caption">v{v.version}</span>
                <Pill tone={DPIA_STATUS_TONE[v.status]}>{DPIA_STATUS_LABEL[v.status]}</Pill>
                <span className="ml-auto text-caption text-txt3">{fmtDate(v.decided_at)}</span>
              </Link>
            ))}
          </Card>
        </div>
      </div>
      {modal === "decide" && <DecideModal d={d} onClose={() => setModal("")} />}
      {modal === "amend" && <AmendModal d={d} onClose={() => setModal("")} />}
    </>
  );
}
