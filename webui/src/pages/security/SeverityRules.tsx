/** #95: the "Severity rules" tab of Vulnerabilities (`?tab=rules`). An organisation's rules grade
 *  each finding in context (exposure, port, template, tags, asset criticality, correlated findings
 *  on the same host). Editing a rule changes no finding by itself: an approver previews and then
 *  runs "Re-grade open vulnerabilities". Built-in rules can be disabled or moved, not rewritten. */
import { FormEvent, KeyboardEvent, useState } from "react";
import { Copy, Eye, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, cn, Empty, inputCls, Loading, Modal, Pill, Table, Td } from "../../lib/ui";
import {
  CRITICALITIES, Criticality, EXPOSURE_LABEL, EXPOSURES, Exposure, RULE_ACTION_LABEL, RULE_ACTIONS,
  RegradePreview, RuleAction, RuleConditions, RulesAnswer, SEV_LABEL, SEV_TONE, SEVERITIES, Severity,
  SeverityRule,
} from "../../lib/vulnerabilities";

const KEY = ["vuln-severity-rules"];

const Err = ({ msg }: { msg: string }) =>
  msg ? <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{msg}</div> : null;

const Sev = ({ s }: { s: Severity }) => <Pill tone={SEV_TONE[s]}>{SEV_LABEL[s]}</Pill>;

function invalidateFindings(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: KEY });
  qc.invalidateQueries({ queryKey: ["vulnerabilities"] });
  qc.invalidateQueries({ queryKey: ["vulnerability"] });
  qc.invalidateQueries({ queryKey: ["vuln-scans"] });
}

/** One line per condition, in words an auditor reads aloud. */
export function conditionText(c: RuleConditions): string[] {
  const out: string[] = [];
  if (c.template_ids?.length) out.push(`finding is ${c.template_ids.join(" or ")}`);
  if (c.ports?.length) out.push(`port ${c.ports.join(", ")}`);
  if (c.tags_any?.length) out.push(`tagged ${c.tags_any.join(" or ")}`);
  if (c.exposure_in?.length) out.push(`host on ${c.exposure_in.map((e) => EXPOSURE_LABEL[e] ?? e).join(" or ")}`);
  if (c.asset_criticality_in?.length) out.push(`asset criticality ${c.asset_criticality_in.join(" or ")}`);
  if (c.scanner_severity_in?.length) out.push(`scanner said ${c.scanner_severity_in.join(" or ")}`);
  if (c.with_rule_ids_on_same_host?.length) out.push(`same host also has ${c.with_rule_ids_on_same_host.join(" and ")}`);
  return out;
}

// ─────────────────────────────────────────────────────────── chip input
function Chips({ label, values, onChange, placeholder, numeric, testId }: {
  label: string; values: (string | number)[]; onChange: (v: (string | number)[]) => void;
  placeholder?: string; numeric?: boolean; testId?: string;
}) {
  const [draft, setDraft] = useState("");
  const [bad, setBad] = useState("");
  function add(raw: string) {
    const parts = raw.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const next = [...values];
    for (const p of parts) {
      if (numeric) {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 0 || n > 65535) { setBad(`${p} is not a port (0–65535)`); continue; }
        if (!next.includes(n)) next.push(n);
      } else if (!next.includes(p.toLowerCase())) next.push(p.toLowerCase());
    }
    onChange(numeric ? (next as number[]).sort((a, b) => a - b) : next);
    setDraft("");
  }
  function key(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter" || e.key === ",") { e.preventDefault(); if (draft.trim()) add(draft); }
    if (e.key === "Backspace" && !draft && values.length) onChange(values.slice(0, -1));
  }
  return (
    <div className="text-sm font-medium">{label}
      <div className={cn(inputCls, "mt-1 flex min-h-[2.4rem] flex-wrap items-center gap-1.5 py-1.5")}>
        {values.map((v) => (
          <span key={String(v)} className="inline-flex items-center gap-1 rounded bg-canvas px-1.5 py-0.5 font-mono text-caption">
            {v}<button type="button" aria-label={`Remove ${v}`} className="text-txt3 hover:text-bad"
              onClick={() => onChange(values.filter((x) => x !== v))}>×</button></span>))}
        <input value={draft} onChange={(e) => { setDraft(e.target.value); setBad(""); }} onKeyDown={key}
          onBlur={() => draft.trim() && add(draft)} placeholder={values.length ? "" : placeholder}
          aria-label={label} data-testid={testId}
          className="min-w-[8rem] flex-1 border-0 bg-transparent p-0 font-normal outline-none" />
      </div>
      {bad && <span className="text-caption font-normal text-bad">{bad}</span>}
    </div>
  );
}

function Checks<T extends string>({ label, all, values, onChange, render }: {
  label: string; all: T[]; values: T[]; onChange: (v: T[]) => void; render?: (v: T) => string;
}) {
  return (
    <fieldset className="text-sm font-medium">
      <legend>{label}</legend>
      <div className="mt-1 flex flex-wrap gap-3 font-normal">
        {all.map((v) => (
          <label key={v} className="flex items-center gap-1.5 text-label">
            <input type="checkbox" checked={values.includes(v)}
              onChange={(e) => onChange(e.target.checked ? [...values, v] : values.filter((x) => x !== v))} />
            {render ? render(v) : v}</label>))}
      </div>
    </fieldset>
  );
}

// ─────────────────────────────────────────────────────────── preview summary
function PreviewBox({ p }: { p: RegradePreview }) {
  const transitions = Object.entries(p.transitions);
  return (
    <div className="flex flex-col gap-2 rounded-md border border-bd bg-canvas p-3 text-label" data-testid="severity-preview">
      <div>
        <b className="tnum">{p.changed}</b> of {p.open} open vulnerabilit{p.open === 1 ? "y" : "ies"} would change grade
        {p.manual_kept > 0 && <> · {p.manual_kept} graded by hand stay as they are</>}
        {p.draft && p.changed_without_draft != null && p.changed_without_draft !== p.changed &&
          <span className="text-txt3"> ({p.changed_without_draft} without this draft)</span>}
      </div>
      {transitions.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {transitions.map(([k, n]) => (
            <span key={k} className="rounded border border-bd bg-paper px-2 py-0.5 font-mono text-caption">{k} · {n}</span>))}
        </div>)}
      {p.items.length > 0 && (
        <div className="max-h-48 overflow-y-auto">
          {p.items.slice(0, 25).map((it) => (
            <div key={it.id} className="flex items-center gap-2 border-t border-bd py-1 first:border-t-0">
              <span className="min-w-0 flex-1 truncate">{it.title}
                <span className="font-mono text-caption text-txt3"> · {it.ip_address ?? it.host ?? "—"}{it.port != null ? `:${it.port}` : ""}</span></span>
              <Sev s={it.from} /><span className="text-txt3">→</span><Sev s={it.to} />
            </div>))}
        </div>)}
    </div>
  );
}

// ─────────────────────────────────────────────────────────── editor
type Draft = {
  name: string; description: string; enabled: boolean; priority: number; action: RuleAction;
  target_severity: Severity; conditions: Required<RuleConditions>;
};
const EMPTY_CONDITIONS: Required<RuleConditions> = {
  ports: [], template_ids: [], tags_any: [], exposure_in: [], asset_criticality_in: [],
  scanner_severity_in: [], with_rule_ids_on_same_host: [],
};
function toDraft(r: SeverityRule | null, copy = false): Draft {
  if (!r) return { name: "", description: "", enabled: true, priority: 100, action: "RAISE_TO_AT_LEAST",
    target_severity: "MEDIUM", conditions: { ...EMPTY_CONDITIONS } };
  return { name: copy ? `${r.name} (copy)` : r.name, description: r.description ?? "", enabled: r.enabled,
    priority: copy ? r.priority + 1 : r.priority, action: r.action, target_severity: r.target_severity,
    conditions: { ...EMPTY_CONDITIONS, ...r.conditions } };
}

function RuleEditor({ rule, copyOf, defaults, onClose }: {
  rule: SeverityRule | null; copyOf?: SeverityRule; defaults: RulesAnswer["defaults"]; onClose: () => void;
}) {
  const qc = useQueryClient();
  const [d, setD] = useState<Draft>(() => toDraft(copyOf ?? rule, !!copyOf));
  const [err, setErr] = useState("");
  const [preview, setPreview] = useState<RegradePreview | null>(null);
  const builtin = !!rule?.is_builtin;
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => { setD((c) => ({ ...c, [k]: v })); setPreview(null); };
  const cond = <K extends keyof RuleConditions>(k: K, v: Required<RuleConditions>[K]) =>
    set("conditions", { ...d.conditions, [k]: v });
  const body = () => ({ name: d.name.trim(), description: d.description.trim() || null, enabled: d.enabled,
    priority: d.priority, action: d.action, target_severity: d.target_severity, conditions: d.conditions });
  const save = useMutation({
    mutationFn: () => rule
      ? api.patch(`/vulnerabilities/severity-rules/${rule.id}`, builtin ? { enabled: d.enabled, priority: d.priority } : body())
      : api.post("/vulnerabilities/severity-rules", body()),
    onSuccess: () => { qc.invalidateQueries({ queryKey: KEY }); onClose(); },
    onError: (e: any) => setErr(errText(e, "Could not save the rule.")),
  });
  const prev = useMutation({
    mutationFn: () => api.post<RegradePreview>("/vulnerabilities/severity-rules/preview",
      { rule: body(), rule_id: rule?.id ?? null }).then((r) => r.data),
    onSuccess: (p) => { setErr(""); setPreview(p); },
    onError: (e: any) => setErr(errText(e, "Could not preview the rule.")),
  });
  const portSet = (m: Record<string, string>) => Object.keys(m).map(Number);
  const hasCondition = Object.values(d.conditions).some((v) => v.length > 0);
  return (
    <Modal open onClose={onClose} size="lg"
      title={rule ? (builtin ? `Built-in rule · ${rule.name}` : "Edit severity rule") : copyOf ? "Duplicate rule" : "New severity rule"}>
      <form onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }} className="flex flex-col gap-3">
        {builtin && <p className="rounded-md bg-info-bg px-3 py-2 text-label text-info">
          A built-in rule can be switched off or moved in the order. To grade differently, duplicate it, change the copy
          and switch this one off.</p>}
        <div className="grid grid-cols-4 gap-3">
          <label className="col-span-3 text-sm font-medium">Name *
            <input required disabled={builtin} value={d.name} onChange={(e) => set("name", e.target.value)}
              className={inputCls + " mt-1"} maxLength={200} /></label>
          <label className="text-sm font-medium">Order
            <input type="number" min={0} max={10000} value={d.priority} aria-label="Priority"
              onChange={(e) => set("priority", Number(e.target.value))} className={inputCls + " mt-1"} /></label>
        </div>
        <label className="text-sm font-medium">Description
          <input disabled={builtin} value={d.description} onChange={(e) => set("description", e.target.value)}
            className={inputCls + " mt-1"} maxLength={2000} /></label>

        <fieldset disabled={builtin} className="flex flex-col gap-3 rounded-md border border-bd p-3">
          <legend className="px-1 text-caption font-semibold uppercase tracking-wide text-txt3">When (every condition given must hold)</legend>
          <div>
            <Chips label="Ports" numeric values={d.conditions.ports} placeholder="22, 3389 … Enter to add"
              onChange={(v) => cond("ports", v as number[])} testId="rule-ports" />
            {!builtin && <div className="mt-1 flex flex-wrap gap-2 text-caption">
              <button type="button" className="text-accent hover:underline"
                onClick={() => cond("ports", Array.from(new Set([...d.conditions.ports, ...portSet(defaults.sensitive_ports)])).sort((a, b) => a - b))}>
                + sensitive ports</button>
              <button type="button" className="text-accent hover:underline"
                onClick={() => cond("ports", Array.from(new Set([...d.conditions.ports, ...portSet(defaults.high_risk_ports)])).sort((a, b) => a - b))}>
                + database / RDP / Telnet / SMB ports</button>
            </div>}
          </div>
          <Chips label="Finding (template / rule id)" values={d.conditions.template_ids} placeholder="open-port, ssh-password-auth …"
            onChange={(v) => cond("template_ids", v as string[])} />
          <Chips label="Nuclei tags (any)" values={d.conditions.tags_any} placeholder="default-login, panel …"
            onChange={(v) => cond("tags_any", v as string[])} />
          <Checks<Exposure> label="Host exposure" all={EXPOSURES} values={d.conditions.exposure_in}
            onChange={(v) => cond("exposure_in", v)} render={(e) => EXPOSURE_LABEL[e]} />
          <Checks<Criticality> label="Asset criticality" all={CRITICALITIES} values={d.conditions.asset_criticality_in}
            onChange={(v) => cond("asset_criticality_in", v)} />
          <Checks<Severity> label="Scanner severity" all={SEVERITIES} values={d.conditions.scanner_severity_in}
            onChange={(v) => cond("scanner_severity_in", v)} render={(s) => SEV_LABEL[s]} />
          <Chips label="Same host also has (all of)" values={d.conditions.with_rule_ids_on_same_host}
            placeholder="ssh-password-auth, ssh-sha1-hmac-algo, port:22 …"
            onChange={(v) => cond("with_rule_ids_on_same_host", v as string[])} />
        </fieldset>

        <fieldset disabled={builtin} className="grid grid-cols-2 gap-3">
          <label className="text-sm font-medium">Then
            <select value={d.action} onChange={(e) => set("action", e.target.value as RuleAction)} className={inputCls + " mt-1"}>
              {RULE_ACTIONS.map((a) => <option key={a} value={a}>{RULE_ACTION_LABEL[a]}</option>)}
            </select></label>
          <label className="text-sm font-medium">Severity
            <select value={d.target_severity} onChange={(e) => set("target_severity", e.target.value as Severity)}
              className={inputCls + " mt-1"}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}
            </select></label>
        </fieldset>
        <label className="flex items-center gap-2 text-label">
          <input type="checkbox" checked={d.enabled} onChange={(e) => set("enabled", e.target.checked)} /> Enabled</label>

        {preview && <PreviewBox p={preview} />}
        <Err msg={err} />
        <p className="text-caption text-txt3">Saving changes no vulnerability. Use <b>Re-grade open vulnerabilities</b> on the
          rules tab to apply the rules, after a preview.</p>
        <div className="flex gap-2">
          <button type="button" className="btn" disabled={!hasCondition || !d.name.trim() || prev.isPending}
            onClick={() => prev.mutate()}><Eye size={14} /> {prev.isPending ? "Previewing…" : "Preview"}</button>
          <button className="btn btn-primary flex-1 justify-center disabled:opacity-50"
            disabled={!hasCondition || !d.name.trim() || save.isPending}>{save.isPending ? "Saving…" : "Save rule"}</button>
        </div>
      </form>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────── re-grade
function RegradeModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const can = useCan();
  const [err, setErr] = useState("");
  const [done, setDone] = useState<RegradePreview | null>(null);
  const preview = useQuery({ queryKey: [...KEY, "preview"], gcTime: 0,
    queryFn: () => api.post<RegradePreview>("/vulnerabilities/severity-rules/preview", {}).then((r) => r.data) });
  const run = useMutation({
    mutationFn: () => api.post<RegradePreview>("/vulnerabilities/regrade").then((r) => r.data),
    onSuccess: (r) => { setDone(r); invalidateFindings(qc); qc.invalidateQueries({ queryKey: ["vulnerabilities", "summary"] }); },
    onError: (e: any) => setErr(errText(e, "Could not re-grade.")),
  });
  const approve = can("vulnerabilities", "approve");
  return (
    <Modal open onClose={onClose} size="lg" title="Re-grade open vulnerabilities">
      <div className="flex flex-col gap-3">
        <p className="text-label text-txt2">Applies the enabled rules to every open vulnerability now. Grades set by hand are
          kept. SLA due dates follow the new grade unless set by hand. This is recorded in the activity log.</p>
        {done ? (
          <div className="rounded-md bg-ok-bg px-3 py-2 text-label text-ok" data-testid="regrade-done">
            Re-graded: {done.changed} vulnerabilit{done.changed === 1 ? "y" : "ies"} changed grade.</div>
        ) : preview.isLoading ? <Loading /> : preview.data ? <PreviewBox p={preview.data} /> : null}
        <Err msg={err || (preview.isError ? errText(preview.error, "Could not preview.") : "")} />
        {!done && approve && (
          <button className="btn btn-primary justify-center disabled:opacity-50" data-testid="regrade-confirm"
            disabled={!preview.data || run.isPending || (preview.data.changed === 0 && preview.data.reasons_changed === 0)}
            onClick={() => run.mutate()}>
            <RefreshCw size={14} /> {run.isPending ? "Re-grading…" : `Re-grade ${preview.data?.changed ?? 0} vulnerabilit${preview.data?.changed === 1 ? "y" : "ies"}`}</button>)}
        {done && <button className="btn justify-center" onClick={onClose}>Close</button>}
      </div>
    </Modal>
  );
}

// ─────────────────────────────────────────────────────────── the tab
export default function SeverityRulesTab() {
  const can = useCan();
  const qc = useQueryClient();
  const approve = can("vulnerabilities", "approve");
  const q = useQuery({ queryKey: KEY, queryFn: () => get<RulesAnswer>("/vulnerabilities/severity-rules") });
  const [editing, setEditing] = useState<{ rule: SeverityRule | null; copyOf?: SeverityRule } | null>(null);
  const [regrade, setRegrade] = useState(false);
  const [err, setErr] = useState("");
  const act = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled?: boolean }) =>
      enabled === undefined ? api.delete(`/vulnerabilities/severity-rules/${id}`)
        : api.patch(`/vulnerabilities/severity-rules/${id}`, { enabled }),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: KEY }); },
    onError: (e: any) => setErr(errText(e, "Could not update the rule.")),
  });
  if (q.isLoading || !q.data) return q.isError ? <Err msg={errText(q.error, "Could not load the rules.")} /> : <Loading />;
  const rules = q.data.rules;
  return (
    <div className="flex flex-col gap-3">
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <p className="max-w-3xl text-label text-txt2">
            A scanner grades each finding on its own: every open port is <i>Info</i>, wherever the host sits. These rules
            grade it in context, in order: the first <b>Set to</b> wins, then every <b>Raise</b> and <b>Lower</b> applies.
            The scanner's grade is always kept and shown beside the result. Exposure comes from the scan target
            (<b>Targets</b> tab) or, if not set, from the IP: private, CGNAT, loopback and link-local addresses are internal,
            any other is internet. Saving a rule changes nothing until you re-grade.</p>
          <div className="flex gap-2">
            <button className="btn" onClick={() => setRegrade(true)} data-testid="regrade-open">
              <RefreshCw size={14} /> {approve ? "Re-grade open vulnerabilities" : "Preview re-grade"}</button>
            {approve && <button className="btn btn-primary" onClick={() => setEditing({ rule: null })}>
              <Plus size={14} /> New rule</button>}
          </div>
        </div>
      </Card>
      <Err msg={err} />
      {rules.length === 0 ? <Empty>No rules.</Empty> : (
        <Table head={["Order", "Rule", "When", "Then", "Open graded", "Enabled", ""]}>
          {rules.map((r) => (
            <tr key={r.id} className={cn(!r.enabled && "opacity-60")} data-testid="severity-rule-row">
              <Td className="tnum text-txt3">{r.priority}</Td>
              <Td>
                <div className="flex items-center gap-2 font-medium">{r.name}{r.is_builtin && <Pill tone="na">Built-in</Pill>}</div>
                {r.description && <div className="text-caption text-txt3">{r.description}</div>}
              </Td>
              <Td className="text-caption text-txt2">{conditionText(r.conditions).map((c) => <div key={c}>{c}</div>)}</Td>
              <Td className="whitespace-nowrap text-label">{RULE_ACTION_LABEL[r.action]} <Sev s={r.target_severity} /></Td>
              <Td className="tnum text-txt2">{r.applied_to_open}</Td>
              <Td>{approve ? <input type="checkbox" checked={r.enabled} aria-label={`Enable ${r.name}`}
                onChange={(e) => act.mutate({ id: r.id, enabled: e.target.checked })} /> : r.enabled ? "Yes" : "No"}</Td>
              <Td className="whitespace-nowrap text-right">{approve && (
                <div className="flex justify-end gap-2">
                  <button aria-label={`Edit ${r.name}`} className="text-txt3 hover:text-accent" onClick={() => setEditing({ rule: r })}>
                    <Pencil size={14} /></button>
                  <button aria-label={`Duplicate ${r.name}`} className="text-txt3 hover:text-accent"
                    onClick={() => setEditing({ rule: null, copyOf: r })}><Copy size={14} /></button>
                  {!r.is_builtin && <button aria-label={`Delete ${r.name}`} className="text-txt3 hover:text-bad"
                    onClick={() => { if (confirm(`Delete the rule "${r.name}"? Findings it graded keep their grade until you re-grade.`)) act.mutate({ id: r.id }); }}>
                    <Trash2 size={14} /></button>}
                </div>)}</Td>
            </tr>))}
        </Table>)}
      {editing && <RuleEditor rule={editing.rule} copyOf={editing.copyOf} defaults={q.data.defaults} onClose={() => setEditing(null)} />}
      {regrade && <RegradeModal onClose={() => setRegrade(false)} />}
    </div>
  );
}
