import { useEffect, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { AlertTriangle, ShieldOff, X } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { cn, inputCls, Pill } from "../../lib/ui";
import {
  CUSTOM_LARGE, NUCLEI_SEVERITIES, NucleiSeverity, ScopeResolution, TemplateFacets, TemplatePage,
  VaptScope, scopeEmpty,
} from "../../lib/vulnerabilities";

/** #93 — the template picker behind the CUSTOM scan profile. Browsing (search and the three
 *  filters) only narrows the list; what gets scanned is the selection below it: individual
 *  templates, whole tag or category groups, and optional severities that limit those groups.
 *  The catalogue comes from the scanner's own template index, which never lists code,
 *  headless or intrusive / DoS / fuzzing / brute-force templates, so they cannot be picked. */

const PAGE = 25;
const SHOWN_IDS = 40;
const SEV_TONE: Record<NucleiSeverity, string> = { critical: "bad", high: "bad", medium: "warn", low: "info", info: "na" };

function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value);
  useEffect(() => { const h = setTimeout(() => setV(value), ms); return () => clearTimeout(h); }, [value, ms]);
  return v;
}

const toggle = <T,>(list: T[], x: T): T[] => (list.includes(x) ? list.filter((y) => y !== x) : [...list, x]);

/** How many templates a selection runs, from the scanner itself (debounced). */
export function useScopeResolution(scope: VaptScope) {
  const key = useDebounced(JSON.stringify(scope), 400);
  return useQuery({
    queryKey: ["vapt-resolve", key], enabled: !scopeEmpty(JSON.parse(key)), retry: false,
    queryFn: () => api.post<ScopeResolution>("/vulnerabilities/vapt/templates/resolve", JSON.parse(key)).then((r) => r.data),
  });
}

function Chip({ label, onRemove, testid }: { label: string; onRemove: () => void; testid?: string }) {
  return (
    <span data-testid={testid} className="inline-flex items-center gap-1 rounded-full border border-bd bg-canvas px-2 py-0.5 text-caption">
      <span className="max-w-[16rem] truncate font-mono">{label}</span>
      <button type="button" aria-label={`Remove ${label}`} onClick={onRemove} className="text-txt3 hover:text-bad"><X size={12} /></button>
    </span>
  );
}

export default function TemplatePicker({ value, onChange }: { value: VaptScope; onChange: (s: VaptScope) => void }) {
  const [q, setQ] = useState("");
  const [tag, setTag] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const dq = useDebounced(q.trim());
  const dtag = useDebounced(tag.trim().toLowerCase());
  useEffect(() => setOffset(0), [dq, dtag, category, severity]);

  const facets = useQuery({ queryKey: ["vapt-template-facets"], staleTime: 600_000,
    queryFn: () => get<TemplateFacets>("/vulnerabilities/vapt/templates/facets") });
  const params = new URLSearchParams({ offset: String(offset), limit: String(PAGE) });
  if (dq) params.set("q", dq);
  if (dtag) params.set("tags", dtag);
  if (category) params.set("category", category);
  if (severity) params.set("severity", severity);
  const page = useQuery({ queryKey: ["vapt-templates", params.toString()], placeholderData: keepPreviousData,
    staleTime: 600_000, queryFn: () => get<TemplatePage>(`/vulnerabilities/vapt/templates?${params}`) });
  const resolved = useScopeResolution(value);

  const set = (patch: Partial<VaptScope>) => onChange({ ...value, ...patch });
  const knownTag = !!dtag && (facets.data?.tags ?? []).some((t) => t.tag === dtag);
  const items = page.data?.items ?? [];
  const total = page.data?.total ?? 0;
  const count = resolved.data?.resolved;

  if (facets.isError) return <p className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{errText(facets.error, "Could not load the template catalogue.")}</p>;
  return (
    <div className="flex flex-col gap-3" data-testid="template-picker">
      <p className="flex items-start gap-2 rounded-md border border-bd bg-canvas px-3 py-2 text-caption text-txt2" data-testid="picker-exclusions">
        <ShieldOff size={14} className="mt-0.5 shrink-0 text-txt3" />
        <span>Code, headless, workflow, DAST and file templates, and every template tagged {(facets.data?.unsafe_tags ?? ["intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force"]).join(", ")}, are excluded by design and cannot be selected. Scans keep the scanner's fixed rate limits.
          {facets.data && <> Catalogue: {facets.data.total.toLocaleString()} selectable templates, index {facets.data.index_version}.</>}</span>
      </p>

      <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search id, name, tag…" aria-label="Search templates"
          data-testid="picker-search" className={inputCls + " md:col-span-1"} />
        <select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category" data-testid="picker-category" className={inputCls}>
          <option value="">All categories</option>
          {(facets.data?.categories ?? []).map((c) => <option key={c.category} value={c.category}>{c.category} ({c.count})</option>)}
        </select>
        <input value={tag} onChange={(e) => setTag(e.target.value)} list="vapt-tag-list" placeholder="Tag (e.g. cve2021, nginx)"
          aria-label="Tag" data-testid="picker-tag" className={inputCls} />
        <datalist id="vapt-tag-list">
          {(facets.data?.tags ?? []).slice(0, 400).map((t) => <option key={t.tag} value={t.tag}>{`${t.count} templates`}</option>)}
        </datalist>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity" data-testid="picker-severity" className={inputCls}>
          <option value="">All severities</option>
          {NUCLEI_SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-label">
        <span className="tnum text-txt3" data-testid="picker-total">{page.isLoading ? "Loading…" : `${total.toLocaleString()} matching`}</span>
        {knownTag && !value.tags.includes(dtag) && (
          <button type="button" className="btn" data-testid="picker-add-tag" onClick={() => set({ tags: [...value.tags, dtag] })}>
            Add whole tag group “{dtag}”</button>)}
        {category && !value.categories.includes(category) && (
          <button type="button" className="btn" data-testid="picker-add-category" onClick={() => set({ categories: [...value.categories, category] })}>
            Add whole category “{category}”</button>)}
        {items.length > 0 && (
          <button type="button" className="btn" data-testid="picker-select-page"
            onClick={() => set({ template_ids: Array.from(new Set([...value.template_ids, ...items.map((t) => t.id)])) })}>
            Select this page</button>)}
      </div>

      <div className="max-h-72 overflow-y-auto rounded-md border border-bd" data-testid="picker-list">
        {page.isError ? <p className="p-3 text-label text-bad">{errText(page.error, "Could not load templates.")}</p>
          : items.length === 0 && !page.isLoading ? <p className="p-3 text-label text-txt3">No selectable template matches.</p>
          : items.map((t) => (
            <label key={t.id} className="flex cursor-pointer items-start gap-2 border-b border-bd px-2.5 py-1.5 last:border-b-0 hover:bg-canvas"
              data-testid="picker-row">
              <input type="checkbox" className="mt-1" checked={value.template_ids.includes(t.id)} aria-label={`Select ${t.id}`}
                onChange={() => set({ template_ids: toggle(value.template_ids, t.id) })} />
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-caption font-medium">{t.id}</span>
                  <Pill tone={SEV_TONE[t.severity]}>{t.severity}</Pill>
                  <span className="text-caption text-txt3">{t.category}</span>
                </span>
                <span className="block truncate text-caption text-txt2">{t.name}{t.tags.length ? ` · ${t.tags.join(", ")}` : ""}</span>
              </span>
            </label>))}
      </div>
      {total > PAGE && (
        <div className="flex items-center gap-2 text-caption text-txt3">
          <button type="button" className="btn" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
          <span className="tnum">{offset + 1}–{Math.min(offset + PAGE, total)} of {total.toLocaleString()}</span>
          <button type="button" className="btn" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>)}

      <fieldset className="text-label">
        <legend className="font-medium">Limit tag and category groups to severities</legend>
        <div className="mt-1 flex flex-wrap gap-3">
          {NUCLEI_SEVERITIES.map((s) => (
            <label key={s} className="flex items-center gap-1.5">
              <input type="checkbox" checked={value.severities.includes(s)} data-testid={`scope-severity-${s}`}
                onChange={() => set({ severities: NUCLEI_SEVERITIES.filter((x) => (x === s) !== value.severities.includes(x)) })} />
              {s}</label>))}
        </div>
        <p className="mt-1 text-caption text-txt3">Templates you tick one by one always run. With no tag or category chosen, the severities you tick select every template of those severities.</p>
      </fieldset>

      <div className="rounded-md border border-bd p-2.5" data-testid="picker-selected">
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <span className="text-label font-medium">Selected{" "}
            <span className="tnum" data-testid="picker-count">
              {scopeEmpty(value) ? "· nothing yet" : resolved.isFetching && count == null ? "· counting…"
                : count != null ? `· ${count.toLocaleString()} template${count === 1 ? "" : "s"}` : ""}</span></span>
          {!scopeEmpty(value) && <button type="button" className="text-caption text-txt3 hover:text-bad"
            onClick={() => onChange({ tags: [], severities: [], categories: [], template_ids: [] })}>Clear all</button>}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {value.tags.map((t) => <Chip key={`t:${t}`} label={`tag: ${t}`} testid="chip-tag" onRemove={() => set({ tags: toggle(value.tags, t) })} />)}
          {value.categories.map((c) => <Chip key={`c:${c}`} label={`category: ${c}`} testid="chip-category" onRemove={() => set({ categories: toggle(value.categories, c) })} />)}
          {value.severities.map((s) => <Chip key={`s:${s}`} label={`severity: ${s}`} testid="chip-severity" onRemove={() => set({ severities: toggle(value.severities, s) })} />)}
          {value.template_ids.slice(0, SHOWN_IDS).map((i) => <Chip key={`i:${i}`} label={i} testid="chip-template" onRemove={() => set({ template_ids: toggle(value.template_ids, i) })} />)}
          {value.template_ids.length > SHOWN_IDS && <span className="text-caption text-txt3">and {value.template_ids.length - SHOWN_IDS} more templates</span>}
        </div>
        {resolved.isError && <p className="mt-2 text-label text-bad" data-testid="picker-error">{errText(resolved.error, "The scanner refused this selection.")}</p>}
        {count != null && count > CUSTOM_LARGE && (
          <p className={cn("mt-2 flex items-center gap-1.5 text-label text-warn")} data-testid="picker-large">
            <AlertTriangle size={14} /> {count.toLocaleString()} templates is close to a FULL scan; consider the Full profile instead.</p>)}
      </div>
    </div>
  );
}
