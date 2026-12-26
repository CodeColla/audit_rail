import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, Empty, inputCls, Loading, Modal, PageHead, Pill } from "../../../lib/ui";
import { TemplateItem, TemplateRow, VA, valueLabel } from "../../../lib/vendor";

type Threshold = { verdict: string; min_pct: number };
type TemplateDetail = TemplateRow & {
  items: TemplateItem[];
  scoring_config: Record<string, unknown> | null;
  effective_scoring: { verdict_thresholds: Threshold[]; response_weights: Record<string, number | null> };
};

const blankItem = { section: "", number: "", text: "", guidance: "", response_scale: "yes, partial, no, na",
  fail_values: "no", weight: 1, is_critical: false, evidence_requested: false };
type ItemForm = typeof blankItem;
const csv = (s: string) => s.split(",").map((x) => x.trim().toLowerCase().replace(/[^a-z0-9_]+/g, "_")).filter(Boolean);

/** #35: edit a vendor questionnaire template — its questions, scoring and lifecycle. */
export default function TemplateEditor() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const can = useCan();
  const qc = useQueryClient();
  const edit = can("third_parties", "edit");
  const q = useQuery({ queryKey: ["vendor-template", id], queryFn: () => get<TemplateDetail>(`${VA}/templates/${id}`) });
  const [err, setErr] = useState("");
  const [itemModal, setItemModal] = useState<{ item?: TemplateItem } | null>(null);
  const refresh = () => { qc.invalidateQueries({ queryKey: ["vendor-template", id] }); qc.invalidateQueries({ queryKey: ["vendor-templates"] }); };
  const act = useMutation({
    mutationFn: (what: "activate" | "archive" | "delete") => what === "delete"
      ? api.delete(`${VA}/templates/${id}`) : api.post(`${VA}/templates/${id}/${what}`),
    onSuccess: (_d, what) => { setErr(""); refresh(); if (what === "delete") nav("/third-parties/templates"); },
    onError: (e) => setErr(errText(e)),
  });
  const order = useMutation({
    mutationFn: (ids: string[]) => api.put(`${VA}/templates/${id}/items/order`, { item_ids: ids }),
    onSuccess: refresh, onError: (e) => setErr(errText(e)),
  });
  const rmItem = useMutation({
    mutationFn: (itemId: string) => api.delete(`${VA}/templates/${id}/items/${itemId}`),
    onSuccess: refresh, onError: (e) => setErr(errText(e)),
  });
  if (q.isLoading) return <Loading />;
  if (!q.data) return <Empty>That template was not found.</Empty>;
  const t = q.data;
  const move = (i: number, d: -1 | 1) => {
    const ids = t.items.map((x) => x.id);
    const j = i + d;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    order.mutate(ids);
  };
  return (
    <>
      <div className="mb-2 text-label"><Link to="/third-parties/templates" className="text-txt2 hover:text-accent">← Questionnaire templates</Link></div>
      <PageHead eyebrow={`Vendor questionnaire · ${t.version_label}`} title={t.name}
        lead={t.status === "DRAFT" ? "A draft: activate it to send it to vendors." : t.status === "ARCHIVED" ? "Archived: kept for the questionnaires already sent, not offered for new ones." : undefined}
        action={edit && (
          <div className="flex gap-2">
            {t.status !== "ACTIVE" && <button type="button" className="btn-primary" onClick={() => act.mutate("activate")}>Activate</button>}
            {t.status === "ACTIVE" && <button type="button" className="btn" onClick={() => act.mutate("archive")}>Archive</button>}
            {t.used_count === 0 && <button type="button" className="btn" onClick={() => { if (confirm("Delete this template?")) act.mutate("delete"); }}>Delete</button>}
          </div>)} />
      {err && <p role="alert" className="mb-3 text-label text-bad">{err}</p>}
      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <Card>
          <div className="mb-2 flex items-center gap-2">
            <div className="eyebrow flex-1">Questions ({t.items.length})</div>
            {edit && <button type="button" className="btn" onClick={() => setItemModal({})}>Add question</button>}
          </div>
          {t.items.length === 0 && <p className="text-sm text-txt3">No questions yet.</p>}
          <ol className="flex flex-col">
            {t.items.map((it, i) => (
              <li key={it.id} className="flex items-start gap-3 border-t border-bd py-2 first:border-t-0">
                <span className="w-12 shrink-0 font-mono text-caption text-txt3">{it.number ?? i + 1}</span>
                <div className="min-w-0 flex-1">
                  {it.section && (i === 0 || t.items[i - 1].section !== it.section) &&
                    <div className="eyebrow mb-0.5">{it.section}</div>}
                  <div className="text-sm">{it.text}</div>
                  <div className="mt-1 flex flex-wrap gap-1.5 text-caption text-txt3">
                    <span>{it.response_scale.map(valueLabel).join(" / ")}</span>
                    {it.fail_values.length > 0 && <span>· fails on {it.fail_values.map(valueLabel).join(", ")}</span>}
                    {it.weight !== 1 && <span>· weight {it.weight}</span>}
                    {it.is_critical && <Pill tone="bad">critical</Pill>}
                    {it.evidence_requested && <Pill tone="info">evidence</Pill>}
                  </div>
                </div>
                {edit && (
                  <div className="flex shrink-0 gap-1 text-caption">
                    <button type="button" aria-label="Move up" className="btn px-2" onClick={() => move(i, -1)} disabled={i === 0}>↑</button>
                    <button type="button" aria-label="Move down" className="btn px-2" onClick={() => move(i, 1)} disabled={i === t.items.length - 1}>↓</button>
                    <button type="button" className="btn px-2" onClick={() => setItemModal({ item: it })}>Edit</button>
                    <button type="button" aria-label="Remove" className="btn px-2" onClick={() => rmItem.mutate(it.id)}>✕</button>
                  </div>)}
              </li>))}
          </ol>
        </Card>
        <div className="flex flex-col gap-4">
          <DetailsCard t={t} edit={edit} onSaved={refresh} />
          <ScoringCard t={t} edit={edit} onSaved={refresh} />
        </div>
      </div>
      {itemModal && <ItemModal templateId={id} item={itemModal.item} onClose={() => setItemModal(null)} onSaved={refresh} />}
    </>
  );
}

function DetailsCard({ t, edit, onSaved }: { t: TemplateDetail; edit: boolean; onSaved: () => void }) {
  const [name, setName] = useState(t.name);
  const [version, setVersion] = useState(t.version_label);
  const [intro, setIntro] = useState(t.intro_text ?? "");
  const [err, setErr] = useState("");
  useEffect(() => { setName(t.name); setVersion(t.version_label); setIntro(t.intro_text ?? ""); }, [t]);
  const dirty = name !== t.name || version !== t.version_label || intro !== (t.intro_text ?? "");
  const save = useMutation({
    mutationFn: () => api.patch(`${VA}/templates/${t.id}`, { name: name.trim(), version_label: version.trim(), intro_text: intro.trim() || null }),
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  return (
    <Card>
      <div className="eyebrow mb-2">Details</div>
      <div className="flex flex-col gap-2">
        <label className="flex flex-col gap-1 text-label font-medium">Name
          <input disabled={!edit} value={name} onChange={(e) => setName(e.target.value)} className={inputCls} /></label>
        <label className="flex flex-col gap-1 text-label font-medium">Version
          <input disabled={!edit} value={version} onChange={(e) => setVersion(e.target.value)} className={inputCls} /></label>
        <label className="flex flex-col gap-1 text-label font-medium">Introduction for the vendor
          <textarea disabled={!edit} rows={4} value={intro} onChange={(e) => setIntro(e.target.value)} className={inputCls} /></label>
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        {edit && dirty && <button type="button" className="btn-primary self-end" onClick={() => save.mutate()}>Save</button>}
      </div>
    </Card>
  );
}

function ScoringCard({ t, edit, onSaved }: { t: TemplateDetail; edit: boolean; onSaved: () => void }) {
  const get = (v: string) => t.effective_scoring.verdict_thresholds.find((x) => x.verdict === v)?.min_pct ?? 0;
  const [pass, setPass] = useState(get("PASS"));
  const [actions, setActions] = useState(get("PASS_WITH_ACTIONS"));
  const [err, setErr] = useState("");
  const save = useMutation({
    mutationFn: () => api.patch(`${VA}/templates/${t.id}`, { scoring_config: { ...(t.scoring_config ?? {}),
      verdict_thresholds: [{ verdict: "PASS", min_pct: pass }, { verdict: "PASS_WITH_ACTIONS", min_pct: actions },
        { verdict: "FAIL", min_pct: 0 }] } }),
    onSuccess: () => { setErr(""); onSaved(); }, onError: (e) => setErr(errText(e)),
  });
  const dirty = pass !== get("PASS") || actions !== get("PASS_WITH_ACTIONS");
  return (
    <Card>
      <div className="eyebrow mb-2">Scoring</div>
      <p className="mb-2 text-caption text-txt2">Weighted score of the answers (yes 100%, partial 50%, no 0%, N/A left out).
        A failed critical question caps a pass at "pass with actions".</p>
      <div className="grid grid-cols-2 gap-2">
        <label className="flex flex-col gap-1 text-label font-medium">Pass from %
          <input disabled={!edit} type="number" min={1} max={100} value={pass} onChange={(e) => setPass(Number(e.target.value))} className={inputCls} /></label>
        <label className="flex flex-col gap-1 text-label font-medium">With actions from %
          <input disabled={!edit} type="number" min={1} max={100} value={actions} onChange={(e) => setActions(Number(e.target.value))} className={inputCls} /></label>
      </div>
      {err && <p role="alert" className="mt-2 text-label text-bad">{err}</p>}
      {edit && dirty && <button type="button" className="btn-primary mt-2" onClick={() => save.mutate()}>Save scoring</button>}
    </Card>
  );
}

function ItemModal({ templateId, item, onClose, onSaved }: {
  templateId: string; item?: TemplateItem; onClose: () => void; onSaved: () => void;
}) {
  const [f, setF] = useState<ItemForm>(item ? {
    section: item.section ?? "", number: item.number ?? "", text: item.text, guidance: item.guidance ?? "",
    response_scale: item.response_scale.join(", "), fail_values: item.fail_values.join(", "), weight: item.weight,
    is_critical: item.is_critical, evidence_requested: item.evidence_requested,
  } : blankItem);
  const [err, setErr] = useState("");
  const set = <K extends keyof ItemForm>(k: K, v: ItemForm[K]) => setF((x) => ({ ...x, [k]: v }));
  const save = useMutation({
    mutationFn: () => {
      const body = { section: f.section.trim() || null, number: f.number.trim() || null, text: f.text.trim(),
        guidance: f.guidance.trim() || null, response_scale: csv(f.response_scale), fail_values: csv(f.fail_values),
        weight: Number(f.weight) || 1, is_critical: f.is_critical, evidence_requested: f.evidence_requested };
      return item ? api.patch(`${VA}/templates/${templateId}/items/${item.id}`, body)
        : api.post(`${VA}/templates/${templateId}/items`, body);
    },
    onSuccess: () => { onSaved(); onClose(); }, onError: (e) => setErr(errText(e)),
  });
  return (
    <Modal open onClose={onClose} title={item ? "Edit question" : "Add question"} size="lg">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
        <div className="grid grid-cols-[120px_1fr] gap-3">
          <label className="flex flex-col gap-1 text-sm font-medium">Number
            <input value={f.number} onChange={(e) => set("number", e.target.value)} className={inputCls} maxLength={40} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Section
            <input value={f.section} onChange={(e) => set("section", e.target.value)} className={inputCls} maxLength={200} /></label>
        </div>
        <label className="flex flex-col gap-1 text-sm font-medium">Question
          <textarea autoFocus rows={3} value={f.text} onChange={(e) => set("text", e.target.value)} className={inputCls} maxLength={4000} required /></label>
        <label className="flex flex-col gap-1 text-sm font-medium">Guidance for the vendor
          <textarea rows={2} value={f.guidance} onChange={(e) => set("guidance", e.target.value)} className={inputCls} maxLength={4000} /></label>
        <div className="grid grid-cols-3 gap-3">
          <label className="flex flex-col gap-1 text-sm font-medium">Responses
            <input value={f.response_scale} onChange={(e) => set("response_scale", e.target.value)} className={inputCls} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Fails on
            <input value={f.fail_values} onChange={(e) => set("fail_values", e.target.value)} className={inputCls} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Weight
            <input type="number" min={0.1} max={100} step={0.1} value={f.weight} onChange={(e) => set("weight", Number(e.target.value))} className={inputCls} /></label>
        </div>
        <div className="flex gap-4 text-sm">
          <label className="flex items-center gap-2"><input type="checkbox" checked={f.is_critical} onChange={(e) => set("is_critical", e.target.checked)} />
            Critical (a failure opens a finding)</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={f.evidence_requested} onChange={(e) => set("evidence_requested", e.target.checked)} />
            Ask for evidence</label>
        </div>
        {err && <p role="alert" className="text-label text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={!f.text.trim() || save.isPending}>Save</button>
        </div>
      </form>
    </Modal>
  );
}
