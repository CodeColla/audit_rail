import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, Upload } from "lucide-react";
import { api, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, Empty, Loading, Modal, PageHead, Pill, TH, Td, cn, inputCls } from "../../lib/ui";
import {
  type Answers, type Catalog, type Condition, type Premise, type PresetSummary, type Profile, type ProposalRow,
  type RevisionDetail, type RevisionRow, type Rule, type ScopeFramework, STATUS_LABEL, profileBody,
} from "../../lib/scope";
import { PremisesEditor, SectionFields, premisesProblem } from "./ScopeForm";

/**
 * #86: the organisation's ISMS scope & SoA profile (Governance & Risk → Scope & SoA profile).
 *
 * Profile and Premises edit one draft and save it together (one revision per save). Rules shows
 * what the engine will propose and why; Proposals is where a proposal is made for a framework's
 * SoA and the control library; History is the append-only revision trail. Tabs are local
 * (`?tab=`), not section tabs: they are views of one page, not separate pages.
 */

const TABS = [
  { key: "profile", label: "Profile" }, { key: "premises", label: "Premises" }, { key: "rules", label: "Rules" },
  { key: "proposals", label: "Proposals" }, { key: "history", label: "History" },
] as const;
type Tab = typeof TABS[number]["key"];

type Draft = { answers: Answers; premises: Premise[]; scope_statement: string | null; exclusions_note: string | null };
const draftOf = (p: Profile): Draft => ({
  answers: p.answers, premises: p.premises, scope_statement: p.scope_statement, exclusions_note: p.exclusions_note,
});

const statusTone = (s: Profile["status"]) => (s === "CONFIRMED" ? "ok" : s === "DRAFT" ? "warn" : "na");

export function ProposeButton({ frameworks, label = "Propose SoA from scope", className }:
  { frameworks: ScopeFramework[]; label?: string; className?: string }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [fid, setFid] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!fid && frameworks.length) setFid((frameworks.find((f) => f.code === "ISO27001-2022") ?? frameworks[0]).id);
  }, [frameworks, fid]);
  const make = useMutation({
    mutationFn: () => api.post(`/scope/proposals?framework_id=${fid}`).then((r) => r.data),
    onSuccess: (p) => { qc.invalidateQueries({ queryKey: ["scope"] }); nav(`/scope/proposals/${p.id}`); },
    onError: (e: any) => setErr(errText(e, "Could not create the proposal.")),
  });
  return (
    <div className={cn("flex flex-col items-end gap-1", className)}>
      <div className="flex gap-2">
        <select aria-label="Framework" value={fid} onChange={(e) => setFid(e.target.value)} className={inputCls + " w-auto py-1.5"}>
          {frameworks.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>
        <button className="btn btn-primary" disabled={!fid || make.isPending} onClick={() => make.mutate()}>
          {make.isPending ? "Proposing…" : label}</button>
      </div>
      {err && <div role="alert" className="text-caption text-bad">{err}</div>}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────── presets

function Presets({ editable, onApplied }: { editable: boolean; onApplied: (p: Profile) => void }) {
  const qc = useQueryClient();
  const presets = useQuery({ queryKey: ["scope", "presets"], queryFn: () => get<PresetSummary[]>("/scope/presets") });
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [rules, setRules] = useState(true);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [confirming, setConfirming] = useState<PresetSummary | null>(null);
  const done = (text: string) => { setMsg({ ok: true, text }); qc.invalidateQueries({ queryKey: ["scope"] }); };
  const fail = (e: any, fb: string) => setMsg({ ok: false, text: errText(e, fb) });

  const apply = useMutation({
    mutationFn: (id: string) => api.post(`/scope/presets/${encodeURIComponent(id)}/apply`, {}).then((r) => r.data as Profile),
    onSuccess: (p) => { setConfirming(null); onApplied(p); done("Preset applied. Review the answers and premises, then save any changes."); },
    onError: (e) => fail(e, "Could not apply the preset."),
  });
  const save = useMutation({
    mutationFn: () => api.post("/scope/presets", { name, description: desc || null, include_rules: rules }),
    onSuccess: () => { setSaving(false); setName(""); setDesc(""); done("Saved as a preset."); },
    onError: (e) => fail(e, "Could not save the preset."),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/scope/presets/${encodeURIComponent(id)}`),
    onSuccess: () => done("Preset deleted."), onError: (e) => fail(e, "Could not delete the preset."),
  });
  const importFile = async (f: File | undefined) => {
    if (!f) return;
    try {
      const doc = JSON.parse(await f.text());
      await api.post("/scope/presets/import", doc);
      done(`Imported ${f.name}.`);
    } catch (e: any) {
      fail(e instanceof SyntaxError ? { message: "That file is not JSON." } : e, "Could not import the preset.");
    }
  };

  return (
    <Card>
      <div className="mb-2 flex items-center gap-2">
        <h2 className="text-body font-semibold">Sector presets</h2>
        {editable && (
          <div className="ml-auto flex gap-2">
            <label className="btn cursor-pointer"><Upload size={14} /> Import
              <input type="file" accept="application/json,.json" className="sr-only" aria-label="Import preset file"
                onChange={(e) => { importFile(e.target.files?.[0]); e.target.value = ""; }} /></label>
            <button className="btn" onClick={() => setSaving(true)}>Save current as preset</button>
          </div>
        )}
      </div>
      <p className="mb-3 text-label text-txt2">
        Start a customer from a familiar sector, then adjust. A preset fills the questionnaire and premises; it never
        touches the SoA by itself. Presets reach another organisation as an exported file.
      </p>
      {msg && <div role={msg.ok ? undefined : "alert"} className={cn("mb-2 rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}
      {presets.isLoading ? <Loading /> : (
        <div className="flex flex-col divide-y divide-bd">
          {(presets.data ?? []).map((p) => (
            <div key={p.id} className="flex items-start gap-3 py-2.5" data-testid="preset-row">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium">{p.name}
                  <span className="ml-2 align-middle"><Pill tone={p.source === "BUILTIN" ? "info" : "na"}>{p.source === "BUILTIN" ? "Built-in" : "Saved"}</Pill></span></div>
                {p.description && <div className="text-caption text-txt3">{p.description}</div>}
                <div className="text-caption text-txt3">{p.premises} site{p.premises === 1 ? "" : "s"}{p.rules_overridden ? " · carries rule changes" : ""}</div>
              </div>
              <div className="flex shrink-0 gap-1.5">
                {editable && <button className="btn" onClick={() => setConfirming(p)}>Apply</button>}
                <button className="btn px-2" aria-label={`Export ${p.name}`}
                  onClick={() => downloadFile(`/scope/presets/${encodeURIComponent(p.id)}/export.json`)}><Download size={14} /></button>
                {editable && p.source === "CUSTOM" && (
                  <button className="btn px-2 text-bad" onClick={() => remove.mutate(p.id)} aria-label={`Delete ${p.name}`}>✕</button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      <Modal open={!!confirming} onClose={() => setConfirming(null)} title="Apply preset">
        <p className="text-sm">Replace this profile's answers, premises and scope statement with
          <strong> {confirming?.name}</strong>? The current version stays in History.</p>
        <div className="mt-4 flex justify-end gap-2">
          <button className="btn" onClick={() => setConfirming(null)}>Cancel</button>
          <button className="btn btn-primary" disabled={apply.isPending} onClick={() => confirming && apply.mutate(confirming.id)}>
            {apply.isPending ? "Applying…" : "Apply preset"}</button>
        </div>
      </Modal>
      <Modal open={saving} onClose={() => setSaving(false)} title="Save as preset">
        <div className="flex flex-col gap-3">
          <label className="text-sm font-medium">Name *
            <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls + " mt-1"} placeholder="Manufacturing — 3 plants" /></label>
          <label className="text-sm font-medium">Description
            <textarea value={desc} onChange={(e) => setDesc(e.target.value)} className={cn(inputCls, "mt-1 min-h-[56px]")} /></label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={rules} onChange={(e) => setRules(e.target.checked)} />
            Include this organisation's rule changes (switched-off built-ins and custom rules)</label>
          <button className="btn btn-primary justify-center" disabled={!name.trim() || save.isPending} onClick={() => save.mutate()}>
            {save.isPending ? "Saving…" : "Save preset"}</button>
        </div>
      </Modal>
    </Card>
  );
}

// ─────────────────────────────────────────────────────────────── rules

function FactPicker({ label, facts, value, onChange }:
  { label: string; facts: { key: string; label: string }[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div>
      <div className="text-caption font-medium text-txt2">{label}</div>
      <div className="mt-1 flex flex-wrap gap-1">
        {value.map((f) => (
          <button key={f} type="button" onClick={() => onChange(value.filter((x) => x !== f))}
            className="rounded border border-bd bg-canvas px-1.5 py-0.5 font-mono text-caption" title="Remove">{f} ✕</button>
        ))}
        <select aria-label={`${label}: add fact`} value="" onChange={(e) => e.target.value && onChange([...value, e.target.value])}
          className={inputCls + " w-auto py-1 text-caption"}>
          <option value="">+ fact</option>
          {facts.filter((f) => !value.includes(f.key)).map((f) => <option key={f.key} value={f.key}>{f.key} — {f.label}</option>)}
        </select>
      </div>
    </div>
  );
}

function NewRule({ facts, onClose }: { facts: { key: string; label: string }[]; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ target_kind: "CLAUSE" as "CLAUSE" | "CONTROL", framework_code: "ISO27001-2022", target_ref: "", na_justification: "Out of scope: " });
  const [cond, setCond] = useState<Required<Condition>>({ any: [], all: [], none: [] });
  const [err, setErr] = useState("");
  const create = useMutation({
    mutationFn: () => api.post("/scope/rules", {
      ...f, framework_code: f.target_kind === "CLAUSE" ? f.framework_code : null,
      condition: Object.fromEntries(Object.entries(cond).filter(([, v]) => v.length)),
    }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["scope"] }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not add the rule.")),
  });
  return (
    <Modal open onClose={onClose} title="New applicability rule" size="lg">
      <div className="flex flex-col gap-3">
        <div className="grid grid-cols-3 gap-3">
          <label className="text-sm font-medium">Applies to
            <select value={f.target_kind} onChange={(e) => setF({ ...f, target_kind: e.target.value as "CLAUSE" | "CONTROL" })} className={inputCls + " mt-1"}>
              <option value="CLAUSE">SoA clause</option><option value="CONTROL">Control</option></select></label>
          {f.target_kind === "CLAUSE" && (
            <label className="text-sm font-medium">Framework code
              <input value={f.framework_code} onChange={(e) => setF({ ...f, framework_code: e.target.value })} className={inputCls + " mt-1 font-mono"} /></label>
          )}
          <label className="text-sm font-medium">{f.target_kind === "CLAUSE" ? "Clause ref" : "Control code"}
            <input value={f.target_ref} onChange={(e) => setF({ ...f, target_ref: e.target.value })}
              placeholder={f.target_kind === "CLAUSE" ? "A.8.25" : "AS 1.a"} className={inputCls + " mt-1 font-mono"} /></label>
        </div>
        <p className="text-caption text-txt3">It applies when at least one "any" fact holds, every "all" fact holds and no "none" fact holds.</p>
        <FactPicker label="Any of" facts={facts} value={cond.any} onChange={(v) => setCond({ ...cond, any: v })} />
        <FactPicker label="All of" facts={facts} value={cond.all} onChange={(v) => setCond({ ...cond, all: v })} />
        <FactPicker label="None of" facts={facts} value={cond.none} onChange={(v) => setCond({ ...cond, none: v })} />
        <label className="text-sm font-medium">Justification when it does not apply *
          <textarea value={f.na_justification} onChange={(e) => setF({ ...f, na_justification: e.target.value })} className={cn(inputCls, "mt-1 min-h-[56px]")} /></label>
        {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button className="btn btn-primary justify-center" disabled={create.isPending || !f.target_ref.trim()} onClick={() => create.mutate()}>
          {create.isPending ? "Adding…" : "Add rule"}</button>
      </div>
    </Modal>
  );
}

const VERDICT: Record<NonNullable<Rule["verdict"]>, { tone: string; label: string }> = {
  HOLDS: { tone: "ok", label: "Applies" }, FAILS: { tone: "na", label: "Out of scope" },
  NEEDS_ANSWER: { tone: "warn", label: "Needs an answer" },
};

function RulesTab({ editable }: { editable: boolean }) {
  const qc = useQueryClient();
  const data = useQuery({ queryKey: ["scope", "rules"], queryFn: () => get<{ facts: { key: string; label: string }[]; rules: Rule[] }>("/scope/rules") });
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) => api.patch(`/scope/rules/${id}`, body),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["scope"] }); },
    onError: (e: any) => setErr(errText(e, "Could not update the rule.")),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/scope/rules/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["scope"] }),
    onError: (e: any) => setErr(errText(e, "Could not delete the rule.")),
  });
  if (data.isLoading || !data.data) return <Loading />;
  return (
    <>
      <details className="mb-4 rounded-lg border border-bd bg-paper p-3 text-sm" open>
        <summary className="cursor-pointer font-semibold">How the scope engine decides</summary>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-label text-txt2">
          <li>Your answers and premises become <strong>facts</strong> (for example "develops software in house").</li>
          <li>Each rule names one SoA clause or one control and the facts it needs. If they hold it is proposed
            applicable; if not, it is proposed out of scope with the rule's justification.</li>
          <li>A rule that needs an unanswered question proposes nothing: no control is excluded by omission.</li>
          <li>Proposals are reviewed item by item. A proposal never changes a clause or control a person decided:
            where the rules disagree it is shown as a conflict, and only a person changes it, on the SoA or Controls page.</li>
          <li>SoA clauses (per framework) and controls (your library, "dormant" when out of scope) are separate: a
            proposal covers both, labelled.</li>
          <li>Built-in rules are general guidance from ISO/IEC 27001:2022, SOC 2 and RBI practice. Have your auditor
            review them; switch off any that do not fit, or add your own.</li>
        </ul>
      </details>
      <div className="mb-3 flex items-center gap-2">
        <span className="text-label text-txt3">{data.data.rules.length} rules · {data.data.rules.filter((r) => r.enabled).length} on</span>
        {editable && <button className="btn btn-primary ml-auto" onClick={() => setAdding(true)}>New rule</button>}
      </div>
      {err && <div role="alert" className="mb-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <div className="overflow-x-auto rounded-xl border border-bd bg-paper">
        <table className="w-full text-sm">
          <thead><tr>{["Target", "Condition", "Justification when out of scope", "Now", "On", ""].map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
          <tbody>
            {data.data.rules.map((r) => (
              <tr key={r.id} data-testid="rule-row" className={cn(!r.enabled && "opacity-60")}>
                <Td className="whitespace-nowrap align-top">
                  <div className="font-mono text-label font-semibold">{r.target_ref}</div>
                  <div className="text-caption text-txt3">{r.target_kind === "CLAUSE" ? `SoA clause · ${r.framework_code}` : "Control"}</div>
                  <div className="text-micro text-txt3">{r.source === "BUILTIN" ? "Built-in" : "Custom"}</div>
                </Td>
                <Td className="align-top text-label text-txt2">{r.description}</Td>
                <Td className="min-w-[16rem] align-top text-label">{r.na_justification}</Td>
                <Td className="align-top">{r.verdict ? <Pill tone={VERDICT[r.verdict].tone}>{VERDICT[r.verdict].label}</Pill> : <span className="text-txt3">—</span>}</Td>
                <Td className="align-top">
                  <input type="checkbox" checked={r.enabled} disabled={!editable || patch.isPending}
                    aria-label={`${r.target_ref} rule on`} onChange={(e) => patch.mutate({ id: r.id, body: { enabled: e.target.checked } })} />
                </Td>
                <Td className="align-top">
                  {editable && r.source === "CUSTOM" && (
                    <button className="btn px-2 text-bad" aria-label={`Delete rule ${r.target_ref}`} onClick={() => remove.mutate(r.id)}>✕</button>)}
                </Td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {adding && <NewRule facts={data.data.facts} onClose={() => setAdding(false)} />}
    </>
  );
}

// ─────────────────────────────────────────────────────────────── proposals & history

function ProposalsTab({ editable, saved }: { editable: boolean; saved: boolean }) {
  const fws = useQuery({ queryKey: ["scope", "frameworks"], queryFn: () => get<ScopeFramework[]>("/scope/frameworks") });
  const list = useQuery({ queryKey: ["scope", "proposals"], queryFn: () => get<ProposalRow[]>("/scope/proposals") });
  return (
    <div className="flex flex-col gap-4">
      <Card className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1 text-label text-txt2">
          A proposal compares what the rules say with each framework's SoA and with your controls. Nothing changes until
          you accept items and apply them.
        </div>
        {editable && saved && fws.data && <ProposeButton frameworks={fws.data} />}
        {!saved && <span className="text-label text-txt3">Save the profile first.</span>}
      </Card>
      {list.isLoading ? <Loading /> : (list.data ?? []).length === 0 ? <Empty>No proposals yet.</Empty> : (
        <div className="overflow-x-auto rounded-xl border border-bd bg-paper">
          <table className="w-full text-sm">
            <thead><tr>{["Created", "Framework", "Status", "Out of scope", "Applicable", "Decided by a person", ""].map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
            <tbody>
              {(list.data ?? []).map((p) => (
                <tr key={p.id}>
                  <Td className="tnum">{p.created_at.slice(0, 16).replace("T", " ")}</Td>
                  <Td>{p.framework_name}</Td>
                  <Td><Pill tone={p.status === "OPEN" ? "info" : p.status === "APPLIED" ? "ok" : "na"}>{p.status.toLowerCase()}</Pill></Td>
                  <Td className="tnum">{p.summary.not_applicable ?? 0}</Td>
                  <Td className="tnum">{p.summary.applicable ?? 0}</Td>
                  <Td className="tnum">{p.summary.conflict ?? 0}</Td>
                  <Td><Link to={`/scope/proposals/${p.id}`} className="text-accent hover:underline">{p.status === "OPEN" ? "Review" : "View"}</Link></Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const show = (v: unknown) => (v === undefined || v === null ? "—" : Array.isArray(v) ? (v.length ? v.join(", ") : "none") : typeof v === "boolean" ? (v ? "Yes" : "No") : String(v));

function Revision({ no }: { no: number }) {
  const r = useQuery({ queryKey: ["scope", "revision", no], queryFn: () => get<RevisionDetail>(`/scope/profile/revisions/${no}`) });
  if (!r.data) return <Loading />;
  const d = r.data.diff;
  return (
    <div className="flex flex-col gap-2 text-label">
      {d.answers.length > 0 && (
        <table className="w-full"><tbody>{d.answers.map((a) => (
          <tr key={a.key} className="border-b border-bd last:border-0">
            <td className="py-1 pr-3 text-txt2">{a.label}</td><td className="py-1 pr-3 text-txt3 line-through">{show(a.before)}</td><td className="py-1">{show(a.after)}</td>
          </tr>))}</tbody></table>
      )}
      {(d.premises_added.length > 0 || d.premises_removed.length > 0 || d.premises_changed.length > 0) && (
        <div>Sites: {[...d.premises_added.map((n) => `+ ${n}`), ...d.premises_removed.map((n) => `− ${n}`), ...d.premises_changed.map((n) => `~ ${n}`)].join(" · ")}</div>
      )}
      {d.statement_changed && <div>Scope statement or exclusions changed.</div>}
      {d.status_before !== d.status_after && <div>Status: {d.status_before ? STATUS_LABEL[d.status_before] : "—"} → {STATUS_LABEL[d.status_after]}</div>}
      {d.answers.length === 0 && !d.statement_changed && d.premises_added.length + d.premises_removed.length + d.premises_changed.length === 0
        && d.status_before === d.status_after && <div className="text-txt3">No content change.</div>}
    </div>
  );
}

function HistoryTab() {
  const revs = useQuery({ queryKey: ["scope", "revisions"], queryFn: () => get<RevisionRow[]>("/scope/profile/revisions") });
  const [open, setOpen] = useState<number | null>(null);
  if (revs.isLoading) return <Loading />;
  if (!(revs.data ?? []).length) return <Empty>No saved versions yet.</Empty>;
  return (
    <div className="flex flex-col gap-2">
      {(revs.data ?? []).map((r) => (
        <Card key={r.revision_no} className="p-3">
          <button className="flex w-full items-center gap-3 text-left" onClick={() => setOpen(open === r.revision_no ? null : r.revision_no)}
            aria-expanded={open === r.revision_no}>
            <span className="font-mono text-label font-semibold">r{r.revision_no}</span>
            <span className="text-sm">{r.change_note || "Saved"}</span>
            <span className="text-caption text-txt3">{r.created_at.slice(0, 16).replace("T", " ")}{r.changed_by ? ` · ${r.changed_by}` : ""}</span>
            <span className="ml-auto text-caption text-txt3">
              {r.answers_changed} answer{r.answers_changed === 1 ? "" : "s"} · {r.premises_changed} site{r.premises_changed === 1 ? "" : "s"}
              {r.facts_added.length > 0 && <span className="text-ok"> · +{r.facts_added.join(", +")}</span>}
              {r.facts_removed.length > 0 && <span className="text-bad"> · −{r.facts_removed.join(", −")}</span>}
            </span>
          </button>
          {open === r.revision_no && <div className="mt-3 border-t border-bd pt-3"><Revision no={r.revision_no} /></div>}
        </Card>
      ))}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────── page

export default function ScopeProfile() {
  const can = useCan();
  const editable = can("soa", "edit");
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.key === params.get("tab"))?.key ?? "profile") as Tab;
  const catalog = useQuery({ queryKey: ["scope", "catalog"], queryFn: () => get<Catalog>("/scope/catalog"), staleTime: Infinity });
  const profile = useQuery({ queryKey: ["scope", "profile"], queryFn: () => get<Profile>("/scope/profile") });
  const fws = useQuery({ queryKey: ["scope", "frameworks"], queryFn: () => get<ScopeFramework[]>("/scope/frameworks") });
  const [draft, setDraft] = useState<Draft | null>(null);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => { if (profile.data && draft === null) setDraft(draftOf(profile.data)); }, [profile.data, draft]);

  const dirty = useMemo(() => !!(draft && profile.data
    && JSON.stringify(profileBody(draft)) !== JSON.stringify(profileBody(draftOf(profile.data)))), [draft, profile.data]);

  const save = useMutation({
    mutationFn: () => api.put("/scope/profile", profileBody(draft!, note.trim() || undefined)).then((r) => r.data as Profile),
    onSuccess: (p) => {
      qc.setQueryData(["scope", "profile"], p); setDraft(draftOf(p)); setNote("");
      qc.invalidateQueries({ queryKey: ["scope"] });
      setMsg({ ok: true, text: p.changed ? `Saved as revision ${p.revision_no}.` : "Nothing changed." });
    },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not save the profile.") }),
  });
  const confirm = useMutation({
    mutationFn: () => api.post("/scope/profile/confirm").then((r) => r.data as Profile),
    onSuccess: (p) => { qc.setQueryData(["scope", "profile"], p); qc.invalidateQueries({ queryKey: ["scope"] }); setMsg({ ok: true, text: "Scope confirmed." }); },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not confirm.") }),
  });

  if (profile.isLoading || catalog.isLoading || !profile.data || !catalog.data || !draft) return <Loading />;
  const p = profile.data;
  const problem = premisesProblem(draft.premises);
  const setTab = (t: Tab) => setParams(t === "profile" ? {} : { tab: t }, { replace: true });

  const saveBar = editable && (tab === "profile" || tab === "premises") && (
    <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-bd pt-4">
      <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="What changed? (optional, kept in History)"
        aria-label="Change note" className={inputCls + " max-w-md"} />
      <button className="btn btn-primary" disabled={!dirty || !!problem || save.isPending} onClick={() => save.mutate()}>
        {save.isPending ? "Saving…" : "Save profile"}</button>
      {dirty && <button className="btn" onClick={() => setDraft(draftOf(p))}>Discard changes</button>}
      {problem && dirty && <span className="text-label text-bad">{problem}</span>}
    </div>
  );

  return (
    <>
      <PageHead eyebrow="Governance & Risk" title="Scope & SoA profile"
        lead="What your ISMS covers: the business, its sites and its systems. The scope engine turns it into a proposed Statement of Applicability and filters Controls to what is in scope."
        action={editable && p.revision_no && fws.data ? <ProposeButton frameworks={fws.data} /> : undefined} />

      <Card className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-3" >
        <div><div className="eyebrow">Status</div><div className="mt-1"><Pill tone={statusTone(p.status)}>{STATUS_LABEL[p.status]}</Pill></div></div>
        <div><div className="eyebrow">Revision</div><div className="mt-1 text-sm font-medium tnum">{p.revision_no ? `r${p.revision_no} · ${p.revised_at?.slice(0, 10)}` : "—"}</div></div>
        <div><div className="eyebrow">Premises in scope</div><div className="mt-1 text-sm font-medium tnum" data-testid="scope-premises-count">{p.premises_in_scope} of {p.premises_total}</div></div>
        <div className="min-w-[16rem] flex-1">
          <div className="eyebrow">Facts</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {p.facts.length === 0 ? <span className="text-label text-txt3">None yet: answer the questionnaire.</span>
              : p.facts.map((f) => <span key={f.key} title={f.label} className="rounded border border-bd bg-canvas px-1.5 py-0.5 font-mono text-caption">{f.key}</span>)}
          </div>
        </div>
        {p.status === "CONFIRMED" ? (
          <div className="flex items-center gap-1.5 text-label text-ok"><CheckCircle2 size={15} /> Confirmed {p.confirmed_at?.slice(0, 10)}{p.confirmed_by ? ` by ${p.confirmed_by}` : ""}</div>
        ) : editable && p.revision_no ? (
          <button className="btn" disabled={confirm.isPending || dirty} onClick={() => confirm.mutate()} title={dirty ? "Save first" : undefined}>Confirm scope</button>
        ) : null}
      </Card>

      {!editable && <p role="note" className="mb-4 rounded-md border border-bd bg-canvas px-3 py-2 text-label text-txt2">View only. Changing the scope needs the Statement of Applicability edit permission.</p>}
      {msg && <div role={msg.ok ? undefined : "alert"} className={cn("mb-4 rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>{msg.text}</div>}

      <div className="mb-5 flex gap-1 border-b border-bd" role="tablist" aria-label="Scope profile">
        {TABS.map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key)}
            className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium", tab === t.key ? "border-accent text-ink" : "border-transparent text-txt2")}>
            {t.label}{t.key === "premises" && ` (${draft.premises.length})`}
          </button>
        ))}
      </div>

      {tab === "profile" && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_24rem] xl:items-start">
          <div className="flex flex-col gap-4">
            {catalog.data.sections.filter((s) => s.key !== "premises").map((s) => (
              <Card key={s.key}>
                <h2 className="text-body font-semibold">{s.label}</h2>
                <p className="mb-4 text-label text-txt3">{s.help}</p>
                <SectionFields section={s} answers={draft.answers} disabled={!editable}
                  onChange={(a) => setDraft({ ...draft, answers: a })} />
              </Card>
            ))}
            <Card>
              <h2 className="mb-3 text-body font-semibold">Scope statement</h2>
              <label className="text-sm font-medium">What the ISMS covers (printed in the exported SoA)
                <textarea value={draft.scope_statement ?? ""} disabled={!editable} onChange={(e) => setDraft({ ...draft, scope_statement: e.target.value || null })}
                  className={cn(inputCls, "mt-1 min-h-[72px]")} /></label>
              <label className="mt-3 block text-sm font-medium">Exclusions
                <textarea value={draft.exclusions_note ?? ""} disabled={!editable} onChange={(e) => setDraft({ ...draft, exclusions_note: e.target.value || null })}
                  className={cn(inputCls, "mt-1 min-h-[56px]")} /></label>
            </Card>
            {saveBar}
          </div>
          <Presets editable={editable} onApplied={(np) => { qc.setQueryData(["scope", "profile"], np); setDraft(draftOf(np)); }} />
        </div>
      )}
      {tab === "premises" && (
        <>
          <PremisesEditor premises={draft.premises} kinds={catalog.data.premise_kinds} disabled={!editable}
            onChange={(pr) => setDraft({ ...draft, premises: pr })} />
          {saveBar}
        </>
      )}
      {tab === "rules" && <RulesTab editable={editable} />}
      {tab === "proposals" && <ProposalsTab editable={editable} saved={!!p.revision_no} />}
      {tab === "history" && <HistoryTab />}
    </>
  );
}
