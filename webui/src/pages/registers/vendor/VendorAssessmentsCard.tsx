import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, inputCls, Pill } from "../../../lib/ui";
import {
  fmtDate, LINK_LABEL, Profile, QRow, REASSESS_LABEL, REASSESS_TONE, STATUS_LABEL, STATUS_TONE, TemplateRow, tierLabel, VA,
} from "../../../lib/vendor";
import { StartQuestionnaireModal } from "./StartQuestionnaireModal";

/** #35: the vendor drawer's card — tier, reassessment cadence, questionnaires. */
export function VendorAssessmentsCard({ tpId }: { tpId: string }) {
  const can = useCan();
  const qc = useQueryClient();
  const profile = useQuery({ queryKey: ["vendor-profile", tpId],
    queryFn: () => get<Profile>(`/third-parties/${tpId}/vendor-profile`) });
  const list = useQuery({ queryKey: ["vendor-questionnaires", { third_party_id: tpId }],
    queryFn: () => get<QRow[]>(`${VA}/questionnaires?third_party_id=${tpId}`) });
  const templates = useQuery({ queryKey: ["vendor-templates"], queryFn: () => get<TemplateRow[]>(`${VA}/templates`),
    enabled: can("third_parties", "edit") });
  const [starting, setStarting] = useState(false);
  const [editing, setEditing] = useState(false);
  const p = profile.data;
  const [override, setOverride] = useState<string>("");
  const [reason, setReason] = useState("");
  const [months, setMonths] = useState("");
  const [tpl, setTpl] = useState("");
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: () => api.put(`/third-parties/${tpId}/vendor-profile`, {
      tier_override: override ? Number(override) : null, override_reason: reason.trim() || null,
      reassess_months_override: months ? Number(months) : null, default_template_id: tpl || null,
    }),
    onSuccess: () => {
      setEditing(false); setErr("");
      qc.invalidateQueries({ queryKey: ["vendor-profile", tpId] });
      qc.invalidateQueries({ queryKey: ["vendor-profiles"] });
    },
    onError: (e) => setErr(errText(e)),
  });
  const openEdit = () => {
    if (!p) return;
    setOverride(p.tier_override ? String(p.tier_override) : ""); setReason(p.override_reason ?? "");
    setMonths(p.reassess_months_override ? String(p.reassess_months_override) : "");
    setTpl(p.default_template_id ?? ""); setEditing(true);
  };
  if (!p) return null;
  const rows = list.data ?? [];
  return (
    <Card>
      <div className="mb-2 flex items-center gap-2">
        <div className="eyebrow flex-1">Vendor assessment</div>
        <Pill tone={p.tier === 1 ? "bad" : p.tier === 2 ? "warn" : "na"}>{tierLabel(p.tier)}</Pill>
        <Pill tone={REASSESS_TONE[p.reassessment] ?? "na"}>{REASSESS_LABEL[p.reassessment] ?? p.reassessment}</Pill>
      </div>
      <p className="text-label text-txt2">
        Reassessed every <b>{p.reassess_months} months</b>
        {p.tier_override ? <> · tier set by hand (computed {tierLabel(p.computed_tier)}): {p.override_reason}</> : null}
        {p.latest_assessment?.expires_at && <> · current assessment expires <b>{fmtDate(p.latest_assessment.expires_at)}</b></>}
      </p>
      <div className="mt-2 flex flex-col">
        {rows.map((q) => (
          <Link key={q.id} to={`/third-parties/questionnaires/${q.id}`}
            className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
            <span className="min-w-0 flex-1 truncate">{q.template_name}</span>
            <span className="text-caption text-txt3">{q.status === "SENT" ? LINK_LABEL[q.link_state] : fmtDate(q.submitted_at ?? q.created_at)}</span>
            <Pill tone={STATUS_TONE[q.status]}>{STATUS_LABEL[q.status]}</Pill>
          </Link>))}
      </div>
      {can("third_parties", "edit") && (
        <div className="mt-3 flex flex-wrap gap-2">
          {!p.open_questionnaire && <button type="button" onClick={() => setStarting(true)} className="btn">Start questionnaire</button>}
          {!editing && <button type="button" onClick={openEdit} className="btn">Tier & cadence</button>}
        </div>)}
      {editing && (
        <form className="mt-3 flex flex-col gap-2 border-t border-bd pt-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <div className="grid grid-cols-2 gap-2">
            <label className="flex flex-col gap-1 text-label font-medium">Tier
              <select value={override} onChange={(e) => setOverride(e.target.value)} className={inputCls}>
                <option value="">Computed ({tierLabel(p.computed_tier)})</option>
                {[1, 2, 3].map((n) => <option key={n} value={n}>{tierLabel(n)}</option>)}
              </select></label>
            <label className="flex flex-col gap-1 text-label font-medium">Reassess every (months)
              <input type="number" min={1} max={60} value={months} placeholder={`tier default`}
                onChange={(e) => setMonths(e.target.value)} className={inputCls} /></label>
          </div>
          {override && <label className="flex flex-col gap-1 text-label font-medium">Why override the tier?
            <input value={reason} onChange={(e) => setReason(e.target.value)} className={inputCls} maxLength={2000} /></label>}
          <label className="flex flex-col gap-1 text-label font-medium">Default questionnaire
            <select value={tpl} onChange={(e) => setTpl(e.target.value)} className={inputCls}>
              <option value="">None</option>
              {(templates.data ?? []).filter((t) => t.status === "ACTIVE").map((t) =>
                <option key={t.id} value={t.id}>{t.name} · {t.version_label}</option>)}
            </select></label>
          {err && <p role="alert" className="text-label text-bad">{err}</p>}
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setEditing(false)} className="btn">Cancel</button>
            <button type="submit" disabled={save.isPending} className="btn-primary">Save</button>
          </div>
        </form>)}
      {starting && <StartQuestionnaireModal tpId={tpId} onClose={() => setStarting(false)} />}
    </Card>
  );
}
