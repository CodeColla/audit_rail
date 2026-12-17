import { ReactNode, useMemo, useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { Plus } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, inputCls, Loading, Modal, PageHead } from "../../lib/ui";
import { useDebounced } from "../../lib/useDebounced";

/**
 * Documents → Templates (#29, mockups 01–02).
 *
 * A template is a document of type TEMPLATE. "Use template" copies its text into a new POLICY
 * draft that then goes through the normal approval and publish flow; editing the template later
 * never changes documents already made from it. The fifteen built-in templates are our own
 * wording, copied into the organisation at signup or with "Load starter templates".
 */

type Clause = { id: string; ref: string; framework_id: string; framework_code: string; framework_label: string };
type Fw = { id: string; code: string; label: string };
type Usage = { status: "in_use" | "draft" | "missing"; document_id: string | null; document_title: string | null };
type Template = {
  id: string; title: string; description: string | null; source: "BUILT_IN" | "ORGANISATION";
  frameworks: Fw[]; clauses: Clause[]; usage: Usage;
};
type ListResponse = {
  templates: Template[];
  counts: { all: number; organisation: number; frameworks: (Fw & { count: number })[] };
  builtins_total: number; builtins_missing: number;
};
type Detail = Template & {
  version_label: string | null; content_html: string;
  documents: { id: string; title: string; status: string; published_version: string | null }[];
};
type Doc = { id: string; title: string; document_type: string; published_version: string | null };
type Person = { id: string; full_name: string };

const chip = (active: boolean) => cn(
  "rounded-full border px-3 py-1.5 text-label font-medium",
  active ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2 hover:bg-canvas");

/** Square-bracket placeholders ("[Role: Security owner]") highlighted for the author. The HTML
 *  is already sanitised by the API; the match excludes `<` and `>`, so no markup is created
 *  from template text. */
const highlightPlaceholders = (html: string) =>
  html.replace(/\[([^\]<>]{2,80})\]/g,
    '<mark data-placeholder style="background:rgba(249,115,22,0.14);color:inherit;padding:0 3px;border-radius:3px">[$1]</mark>');

function SourceBadge({ t }: { t: Template }) {
  return t.source === "BUILT_IN"
    ? <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-info-bg px-2 py-[3px] text-caption font-semibold text-info">
        <span className="h-1.5 w-1.5 rounded-full bg-current" />Built-in</span>
    : <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-ok-bg px-2 py-[3px] text-caption font-semibold text-ok">
        <span className="h-1.5 w-1.5 rounded-full bg-current" />Ours</span>;
}

function Tags({ t, max = 4 }: { t: Template; max?: number }) {
  const extra = t.clauses.length - max;
  return (
    <>
      {t.frameworks.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {t.frameworks.map((f) => (
            <span key={f.id} className="rounded border border-bd bg-canvas px-1.5 py-0.5 text-caption text-txt2">{f.label}</span>
          ))}
        </div>
      )}
      {t.clauses.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {t.clauses.slice(0, max).map((c) => (
            <span key={c.id} title={c.framework_label}
              className="rounded border border-bd px-1.5 py-0.5 font-mono text-caption text-txt2">{c.ref}</span>
          ))}
          {extra > 0 && <span className="px-1 py-0.5 text-caption text-txt3">+{extra} more</span>}
        </div>
      )}
    </>
  );
}

function UsageLine({ u }: { u: Usage }) {
  if (u.status === "missing") return <span className="text-caption text-txt3">Not used yet</span>;
  return (
    <span className={cn("text-caption", u.status === "in_use" ? "text-ok" : "text-warn")}>
      {u.status === "in_use" ? "In use: " : "Draft started: "}
      <Link to={`/documents/${u.document_id}`} className="hover:underline">{u.document_title}</Link>
    </span>
  );
}

/** Starts the draft and opens it. Asks for an owner only when the caller has no People row. */
function useUseTemplate(onNeedOwner: (t: { id: string; title: string }) => void) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const m = useMutation({
    mutationFn: (v: { id: string; title: string; owner_person_id?: string }) =>
      api.post(`/policy-templates/${v.id}/use`, v.owner_person_id ? { owner_person_id: v.owner_person_id } : {}),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["policy-templates"] });
      qc.invalidateQueries({ queryKey: ["documents"] });
      nav(`/documents/${r.data.id}`);
    },
    onError: (e: any, v) => {
      const msg = errText(e, "Could not start a draft from this template.");
      if (/owner/i.test(msg) && !v.owner_person_id) onNeedOwner(v); else setErr(msg);
    },
  });
  return { use: m.mutate, busy: m.isPending, busyId: m.variables?.id, err, clearErr: () => setErr("") };
}

function OwnerModal({ tpl, onPick, onClose }:
  { tpl: { id: string; title: string }; onPick: (id: string) => void; onClose: () => void }) {
  const people = useQuery({ queryKey: ["people"], queryFn: () => get<Person[]>("/people") });
  const [owner, setOwner] = useState("");
  return (
    <Modal open onClose={onClose} title="Who owns the new document?">
      <p className="text-sm text-txt2">The draft made from <b>{tpl.title}</b> needs an owner.</p>
      <select value={owner} onChange={(e) => setOwner(e.target.value)} className={inputCls + " mt-3"}
        aria-label="Owner">
        <option value="">— pick a person —</option>
        {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name}</option>)}
      </select>
      <button disabled={!owner} onClick={() => onPick(owner)} className="btn btn-primary mt-4 w-full justify-center disabled:opacity-50">
        Create draft
      </button>
    </Modal>
  );
}

function PreviewModal({ id, onClose, onUse, busy }:
  { id: string; onClose: () => void; onUse: (t: Template) => void; busy: boolean }) {
  const can = useCan();
  const { data, isLoading } = useQuery({
    queryKey: ["policy-template", id], queryFn: () => get<Detail>(`/policy-templates/${id}`) });
  const html = useMemo(() => highlightPlaceholders(data?.content_html ?? ""), [data]);
  const inUse = data?.documents.find((d) => d.published_version) ?? data?.documents[0];
  return (
    <Modal open onClose={onClose} size="xl" title={
      <span>Preview template<span className="block text-caption font-normal text-txt3">{data?.title ?? ""}</span></span>}>
      {isLoading || !data ? <div className="text-sm text-txt3">Loading…</div> : (
        <div className="flex flex-col gap-5 md:flex-row">
          <article className="min-w-0 flex-1 rounded-lg border border-bd bg-canvas/40 p-5">
            <div className="text-center text-caption uppercase tracking-wide text-txt3">[Organisation name]</div>
            <h2 className="mt-1 text-center text-subtitle font-semibold">{data.title}</h2>
            <div className="mb-4 text-center text-caption text-txt3">Version {data.version_label ?? "1.0"} · Draft</div>
            <div data-testid="template-body" className="doc-md text-sm" dangerouslySetInnerHTML={{ __html: html }} />
          </article>
          <aside className="w-full shrink-0 md:w-64">
            <div className="text-label font-semibold">Frameworks</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {data.frameworks.length ? data.frameworks.map((f) => (
                <span key={f.id} className="rounded border border-bd bg-canvas px-1.5 py-0.5 text-caption text-txt2">{f.label}</span>
              )) : <span className="text-caption text-txt3">None</span>}
            </div>
            <div className="mt-4 text-label font-semibold">Clauses</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {data.clauses.length ? data.clauses.map((c) => (
                <span key={c.id} title={c.framework_label}
                  className="rounded border border-bd px-1.5 py-0.5 font-mono text-caption text-txt2">{c.ref}</span>
              )) : <span className="text-caption text-txt3">None</span>}
            </div>
            <div className="mt-4 text-label font-semibold">Source</div>
            <div className="mt-1 text-sm">{data.source === "BUILT_IN" ? "Built-in starter template" : "Saved by your organisation"}</div>
            <p className="mt-4 rounded-md border border-bd bg-canvas px-3 py-2.5 text-caption text-txt2">
              Highlighted placeholders are filled in by you in the draft ([Organisation name] is
              filled for you). The new document starts as <b>POLICY</b>, owned by you, with a link
              back to this template.
            </p>
            {inUse && (
              <p className="mt-3 rounded-md border border-warn/40 bg-warn-bg px-3 py-2.5 text-caption text-txt2">
                Already in use: <Link to={`/documents/${inUse.id}`} className="font-semibold hover:underline">{inUse.title}</Link>
                {inUse.published_version ? ` (published v${inUse.published_version})` : " (draft)"}. You can still create another draft.
              </p>
            )}
          </aside>
        </div>
      )}
      <div className="mt-5 flex justify-end gap-2 border-t border-bd pt-4">
        <button onClick={onClose} className="btn">Close</button>
        {data && can("documents", "edit") && (
          <Link to={`/documents/${data.id}`} className="btn">Edit template</Link>
        )}
        {data && can("documents", "add") && (
          <button disabled={busy} onClick={() => onUse(data)} className="btn btn-primary disabled:opacity-50">
            <Plus size={15} strokeWidth={2.4} /> {busy ? "Creating…" : "Use template"}
          </button>
        )}
      </div>
    </Modal>
  );
}

function SaveAsTemplateModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const docs = useQuery({ queryKey: ["documents", "for-template"], queryFn: () => get<Doc[]>("/documents") });
  const published = (docs.data ?? []).filter((d) => d.published_version);
  const [docId, setDocId] = useState("");
  const [title, setTitle] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () => api.post(`/documents/${docId}/save-as-template`, title.trim() ? { title: title.trim() } : {}),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["policy-templates"] });
      setDone(`Saved as a template${r.data.clauses ? `, tagged to ${r.data.clauses} clause${r.data.clauses === 1 ? "" : "s"} from the controls it is linked to` : ""}.`);
    },
    onError: (e: any) => setErr(errText(e, "Could not save that document as a template.")),
  });
  return (
    <Modal open onClose={onClose} title="Save a policy as template">
      {done ? (
        <>
          <p role="status" className="rounded-md bg-ok-bg px-3 py-2 text-sm text-ok">{done}</p>
          <button onClick={onClose} className="btn mt-4 w-full justify-center">Close</button>
        </>
      ) : (
        <div className="flex flex-col gap-3">
          <p className="text-sm text-txt2">
            The template copies the document's <b>published</b> text. Later changes to either one
            never reach the other.
          </p>
          <label className="text-sm font-medium">Published document
            <select value={docId} onChange={(e) => {
                setDocId(e.target.value);
                const d = published.find((x) => x.id === e.target.value);
                setTitle(d ? `${d.title} (template)` : "");
              }} className={inputCls + " mt-1"}>
              <option value="">— pick a published document —</option>
              {published.map((d) => <option key={d.id} value={d.id}>{d.title} · v{d.published_version}</option>)}
            </select>
          </label>
          {docs.isSuccess && published.length === 0 && (
            <p className="text-caption text-txt3">No document has a published version yet.</p>
          )}
          <label className="text-sm font-medium">Template title
            <input value={title} onChange={(e) => setTitle(e.target.value)} className={inputCls + " mt-1"} />
          </label>
          {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
          <button disabled={!docId || save.isPending} onClick={() => { setErr(""); save.mutate(); }}
            className="btn btn-primary justify-center disabled:opacity-50">
            {save.isPending ? "Saving…" : "Save as template"}
          </button>
        </div>
      )}
    </Modal>
  );
}

export default function PolicyTemplates({ tabs }: { tabs: ReactNode }) {
  const can = useCan();
  const qc = useQueryClient();
  const [framework, setFramework] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [previewing, setPreviewing] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [needOwner, setNeedOwner] = useState<{ id: string; title: string } | null>(null);
  const { use, busy, busyId, err, clearErr } = useUseTemplate(setNeedOwner);
  const canAdd = can("documents", "add");

  const { data, isLoading } = useQuery({
    queryKey: ["policy-templates", framework, dq],
    queryFn: () => {
      const qs = new URLSearchParams();
      if (framework) qs.set("framework", framework);
      if (dq.trim()) qs.set("q", dq.trim());
      const s = qs.toString();
      return get<ListResponse>(`/policy-templates${s ? `?${s}` : ""}`);
    },
    placeholderData: keepPreviousData,
  });
  const [loadMsg, setLoadMsg] = useState("");
  const load = useMutation({
    mutationFn: () => api.post("/policy-templates/load-builtins"),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["policy-templates"] });
      setLoadMsg(r.data.created ? `Loaded ${r.data.created} starter template${r.data.created === 1 ? "" : "s"}.` : "Every starter template is already in your library.");
    },
    onError: (e: any) => setLoadMsg(errText(e, "Could not load the starter templates.")),
  });

  const head = (
    <PageHead eyebrow="Documents · Templates" title="Policy templates"
      lead="Starter policies tagged to your frameworks. Using a template opens a normal draft that you edit, approve and publish. Editing a template later never changes documents already made from it."
      action={canAdd ? <button onClick={() => setSaving(true)} className="btn">Save a policy as template</button> : undefined} />
  );
  if (isLoading || !data) return <>{head}{tabs}<Loading /></>;
  const counts = data.counts;

  return (
    <>
      {head}
      {tabs}
      {!canAdd && (
        <p role="note" className="mb-4 rounded-md border border-bd bg-canvas px-3 py-2 text-label text-txt2">
          View only. You can browse and preview templates; using one or saving a policy as a
          template needs permission to add documents.
        </p>
      )}
      {err && <div role="alert" className="mb-4 flex items-center justify-between rounded-md bg-bad-bg px-3 py-2 text-label text-bad">
        {err}<button onClick={clearErr} className="text-caption underline">Dismiss</button></div>}
      {loadMsg && <div role="status" className="mb-4 rounded-md bg-ok-bg px-3 py-2 text-label text-ok">{loadMsg}</div>}

      {counts.all > 0 && canAdd && data.builtins_missing > 0 && (
        <div className="mb-4 flex items-center justify-between gap-3 rounded-md border border-bd bg-paper px-3 py-2 text-label text-txt2">
          <span>{data.builtins_missing} of the {data.builtins_total} starter templates are not in your library.</span>
          <button onClick={() => load.mutate()} disabled={load.isPending} className="btn">
            {load.isPending ? "Loading…" : "Load starter templates"}</button>
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search templates…"
          aria-label="Search templates" className={inputCls + " mr-1 w-72"} />
        <button onClick={() => setFramework(null)} className={chip(framework === null)}>
          All <span className="ml-1 text-txt3">{counts.all}</span></button>
        {counts.frameworks.map((f) => (
          <button key={f.id} onClick={() => setFramework(f.id)} className={chip(framework === f.id)}>
            {f.label} <span className="ml-1 text-txt3">{f.count}</span></button>
        ))}
        {counts.organisation > 0 && (
          <button onClick={() => setFramework("organisation")} className={chip(framework === "organisation")}>
            Our templates <span className="ml-1 text-txt3">{counts.organisation}</span></button>
        )}
      </div>

      {counts.all === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center">
          <h3 className="text-body font-semibold">No policy templates yet</h3>
          <p className="mx-auto mt-2 max-w-[56ch] text-sm text-txt2">
            Load the {data.builtins_total} starter templates (information security, access control,
            backup, incident response and more), each tagged to ISO 27001, SOC 2 or RBI-IT clauses.
          </p>
          {canAdd && (
            <button onClick={() => load.mutate()} disabled={load.isPending} className="btn btn-primary mt-4">
              {load.isPending ? "Loading…" : "Load starter templates"}</button>
          )}
        </div>
      ) : data.templates.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-8 text-center text-sm text-txt3">
          No templates match.</div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {data.templates.map((t) => (
            <div key={t.id} data-testid="template-card" className="card flex flex-col p-4">
              <div className="flex items-start justify-between gap-2">
                <h3 className="text-body font-semibold">{t.title}</h3>
                <SourceBadge t={t} />
              </div>
              {t.description && <p className="mt-1 text-sm text-txt2">{t.description}</p>}
              <Tags t={t} />
              <div className="mt-auto flex items-center justify-between gap-2 pt-4">
                <UsageLine u={t.usage} />
                <div className="flex shrink-0 gap-2">
                  <button onClick={() => setPreviewing(t.id)} className="btn">Preview</button>
                  {canAdd && (
                    <button disabled={busy} onClick={() => use({ id: t.id, title: t.title })}
                      className="btn btn-primary disabled:opacity-50">
                      {busy && busyId === t.id ? "Creating…" : "Use template"}</button>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {previewing && <PreviewModal id={previewing} busy={busy} onClose={() => setPreviewing(null)}
        onUse={(t) => use({ id: t.id, title: t.title })} />}
      {saving && <SaveAsTemplateModal onClose={() => setSaving(false)} />}
      {needOwner && <OwnerModal tpl={needOwner} onClose={() => setNeedOwner(null)}
        onPick={(owner) => { const t = needOwner; setNeedOwner(null); use({ ...t, owner_person_id: owner }); }} />}
    </>
  );
}
