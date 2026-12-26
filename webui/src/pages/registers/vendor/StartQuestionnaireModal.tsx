import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { inputCls, Modal } from "../../../lib/ui";
import { fmtDate, LinkResult, Profile, TemplateRow, VA } from "../../../lib/vendor";

/**
 * The vendor link is shown ONCE, right after it is issued: only its hash is stored, so nobody —
 * this page included — can show it again. Reissuing makes a new link and kills the old one.
 */
export function LinkReveal({ result, questionnaireId, onClose }: {
  result: LinkResult; questionnaireId?: string; onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(result.link); setCopied(true); } catch { setCopied(false); }
  };
  return (
    <Modal open onClose={onClose} title="Questionnaire link">
      <div className="flex flex-col gap-3 text-sm">
        {result.delivery === "EMAIL"
          ? <p>The link was emailed to the respondent. You can also copy it below.</p>
          : <p className="rounded-md bg-warn-bg px-3 py-2 text-warn">
              Email is off on this server — send this link to the vendor yourself.</p>}
        <div className="flex items-center gap-2">
          <input readOnly value={result.link} aria-label="Vendor link" onFocus={(e) => e.currentTarget.select()}
            className={inputCls + " font-mono text-caption"} />
          <button type="button" onClick={copy} className="btn shrink-0">{copied ? "Copied" : "Copy"}</button>
        </div>
        <p className="text-label text-txt2">
          It works until <b>{fmtDate(result.expires_at)}</b>. This is the only time it is shown — if it is
          lost, reissue it from the questionnaire (the old link then stops working).</p>
        <div className="flex justify-end gap-2">
          {questionnaireId && <Link to={`/third-parties/questionnaires/${questionnaireId}`} className="btn" onClick={onClose}>
            Open questionnaire</Link>}
          <button type="button" onClick={onClose} className="btn-primary">Done</button>
        </div>
      </div>
    </Modal>
  );
}

export function StartQuestionnaireModal({ tpId, assessmentId, onClose }: {
  tpId: string; assessmentId?: string; onClose: () => void;
}) {
  const qc = useQueryClient();
  const templates = useQuery({ queryKey: ["vendor-templates"], queryFn: () => get<TemplateRow[]>(`${VA}/templates`) });
  const profile = useQuery({ queryKey: ["vendor-profile", tpId], queryFn: () => get<Profile>(`/third-parties/${tpId}/vendor-profile`) });
  const active = (templates.data ?? []).filter((t) => t.status === "ACTIVE");
  const [templateId, setTemplateId] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [days, setDays] = useState(30);
  const [send, setSend] = useState(true);
  const [err, setErr] = useState("");
  const [result, setResult] = useState<{ id: string; link?: LinkResult } | null>(null);
  const chosen = templateId || profile.data?.default_template_id || active[0]?.id || "";

  const starter = useMutation({
    mutationFn: () => api.post(`${VA}/templates/starter`).then((r) => r.data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["vendor-templates"] }),
    onError: (e) => setErr(errText(e)),
  });
  const start = useMutation({
    mutationFn: () => api.post(assessmentId ? `/third-parties/${tpId}/assessments/${assessmentId}/questionnaire`
      : `/third-parties/${tpId}/questionnaires`, {
      template_id: chosen || null, respondent_name: name.trim() || null,
      respondent_email: email.trim() || null, expires_in_days: days, send,
    }).then((r) => r.data),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ["vendor-questionnaires"] });
      qc.invalidateQueries({ queryKey: ["vendor-profile", tpId] });
      qc.invalidateQueries({ queryKey: ["vendor-profiles"] });
      qc.invalidateQueries({ queryKey: ["third-party", tpId] });
      setResult({ id: d.id, link: d.link ? { link: d.link, expires_at: d.expires_at, delivery: d.delivery,
        email_enabled: d.email_enabled } : undefined });
    },
    onError: (e) => setErr(errText(e)),
  });

  if (result?.link) return <LinkReveal result={result.link} questionnaireId={result.id} onClose={onClose} />;
  if (result) return (
    <Modal open onClose={onClose} title="Questionnaire created">
      <p className="text-sm">Saved as a draft. Answer it on the vendor's behalf, or send it when you are ready.</p>
      <div className="mt-4 flex justify-end gap-2">
        <Link to={`/third-parties/questionnaires/${result.id}`} className="btn-primary" onClick={onClose}>Open questionnaire</Link>
      </div>
    </Modal>
  );
  return (
    <Modal open onClose={onClose} title="Start a security questionnaire">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); setErr(""); start.mutate(); }}>
        {templates.isSuccess && active.length === 0 ? (
          <div className="rounded-md border border-dashed border-bd p-3 text-sm">
            No active questionnaire template yet.
            <button type="button" onClick={() => starter.mutate()} disabled={starter.isPending} className="btn ml-2">
              {starter.isPending ? "Adding…" : "Add the starter questionnaire"}</button>
          </div>
        ) : (
          <label className="flex flex-col gap-1 text-sm font-medium">Template
            <select value={chosen} onChange={(e) => setTemplateId(e.target.value)} className={inputCls}>
              {active.map((t) => <option key={t.id} value={t.id}>{t.name} · {t.version_label} ({t.item_count} questions)</option>)}
            </select>
          </label>)}
        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1 text-sm font-medium">Respondent name
            <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls} maxLength={200} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Respondent email
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputCls} maxLength={254} /></label>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} />
          Create the vendor link now</label>
        {send && <label className="flex flex-col gap-1 text-sm font-medium">Link valid for (days)
          <input type="number" min={1} max={90} value={days} onChange={(e) => setDays(Number(e.target.value) || 30)}
            className={inputCls + " w-28"} /></label>}
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="btn">Cancel</button>
          <button type="submit" disabled={start.isPending || !chosen} className="btn-primary">
            {start.isPending ? "Starting…" : send ? "Start & create link" : "Save as draft"}</button>
        </div>
      </form>
    </Modal>
  );
}
