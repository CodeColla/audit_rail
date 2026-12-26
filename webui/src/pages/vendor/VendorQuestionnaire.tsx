import { useCallback, useEffect, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { Wordmark } from "../../components/Brand";
import { cn, inputCls } from "../../lib/ui";

/**
 * #35: the PUBLIC vendor questionnaire reached from a one-time link (`/vendor/:ref`, where
 * ref = `{tenant_id}.{token}`). Standalone like /sign/: no Shell, no auth, plain `fetch` (never
 * the token-carrying axios instance). Answers autosave; submission needs every question
 * answered and the attestation ticked, after which the link is spent.
 */

type VFile = { id: string; name: string; size: number; uploaded_by?: string };
type QAnswer = {
  id: string; number: string | null; text: string; guidance: string | null; response_scale: string[];
  evidence_requested: boolean; value: string | null; comment: string | null; files: VFile[];
};
type Page = {
  org_name: string; vendor_name: string; template_name: string; intro: string | null; attestation_text: string;
  expires_at: string; status: string; respondent_name: string | null; last_saved_at: string | null;
  sections: { title: string | null; answers: QAnswer[] }[]; files: VFile[];
  limits: { max_file_mb: number; max_files: number; extensions: string[] };
};
type View = "loading" | "ready" | "gone" | "done";
type Draft = Record<string, { value: string | null; comment: string }>;

const LABEL: Record<string, string> = { yes: "Yes", partial: "Partially", no: "No", na: "Not applicable" };
const label = (v: string) => LABEL[v] ?? v.replace(/_/g, " ");
const SAVE_DELAY_MS = 1200;

function Frame({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-canvas">
      <header className="border-b border-bd bg-paper px-4 py-3">
        <div className="mx-auto flex max-w-3xl items-center gap-2">
          <Wordmark size="sm" />
          <span className="text-body text-txt2">· Vendor security questionnaire</span>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-4 py-6">{children}</main>
    </div>
  );
}

async function detail(r: Response, fallback: string): Promise<string> {
  const d = await r.json().catch(() => ({}));
  return typeof d.detail === "string" ? d.detail : fallback;
}

export default function VendorQuestionnaire() {
  const { ref = "" } = useParams();
  const base = `/api/vendor-questionnaire/${encodeURIComponent(ref)}`;
  const [view, setView] = useState<View>("loading");
  const [page, setPage] = useState<Page | null>(null);
  const [msg, setMsg] = useState("");
  const [draft, setDraft] = useState<Draft>({});
  const dirty = useRef<Set<string>>(new Set());
  const [saveState, setSaveState] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [attest, setAttest] = useState(false);
  const [busy, setBusy] = useState(false);
  const timer = useRef<number | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await fetch(base);
      if (!r.ok) { setMsg(await detail(r, "This link is not valid.")); setView("gone"); return; }
      const d: Page = await r.json();
      setPage(d);
      setDraft(Object.fromEntries(d.sections.flatMap((s) => s.answers).map((a) => [a.id, { value: a.value, comment: a.comment ?? "" }])));
      setName((n) => n || d.respondent_name || "");
      setSavedAt(d.last_saved_at);
      setView("ready");
    } catch {
      setMsg("Could not reach the server — check your connection and reload."); setView("gone");
    }
  }, [base]);
  useEffect(() => { load(); }, [load]);

  const flush = useCallback(async () => {
    if (timer.current) { window.clearTimeout(timer.current); timer.current = null; }
    const ids = [...dirty.current];
    if (ids.length === 0) return true;
    dirty.current = new Set();
    setSaveState("saving");
    try {
      const r = await fetch(`${base}/answers`, {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ answers: ids.map((id) => ({ answer_id: id, value: draft[id]?.value ?? null,
          comment: draft[id]?.comment || null })) }),
      });
      if (r.status === 410) { setMsg(await detail(r, "This link is no longer valid.")); setView("gone"); return false; }
      if (!r.ok) { ids.forEach((id) => dirty.current.add(id)); setErr(await detail(r, "Could not save.")); setSaveState("error"); return false; }
      const d = await r.json();
      setSavedAt(d.last_saved_at); setSaveState("saved"); setErr("");
      return true;
    } catch {
      ids.forEach((id) => dirty.current.add(id)); setSaveState("error"); setErr("Could not save — check your connection.");
      return false;
    }
  }, [base, draft]);

  useEffect(() => {
    if (dirty.current.size === 0) return;
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => { flush(); }, SAVE_DELAY_MS);
    return () => { if (timer.current) window.clearTimeout(timer.current); };
  }, [draft, flush]);

  const change = (id: string, patch: Partial<Draft[string]>) => {
    dirty.current.add(id);
    setDraft((d) => ({ ...d, [id]: { ...d[id], ...patch } }));
  };

  const upload = async (file: File, answerId: string | null) => {
    setErr("");
    const fd = new FormData();
    fd.append("file", file);
    if (answerId) fd.append("answer_id", answerId);
    const r = await fetch(`${base}/files`, { method: "POST", body: fd }).catch(() => null);
    if (!r) { setErr("Upload failed — check your connection."); return; }
    if (r.status === 410) { setMsg(await detail(r, "This link is no longer valid.")); setView("gone"); return; }
    if (!r.ok) { setErr(await detail(r, "Upload failed.")); return; }
    await flush();
    await load();
  };
  const removeFile = async (fid: string) => {
    const r = await fetch(`${base}/files/${fid}`, { method: "DELETE" }).catch(() => null);
    if (r && r.ok) { await flush(); await load(); } else if (r) setErr(await detail(r, "Could not remove the file."));
  };

  const submit = async () => {
    setBusy(true); setErr("");
    try {
      if (!(await flush())) return;
      const r = await fetch(`${base}/submit`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ submitter_name: name.trim(), submitter_email: email.trim() || null, attest }) });
      if (r.ok) { setView("done"); return; }
      if (r.status === 410) { setMsg(await detail(r, "This link is no longer valid.")); setView("gone"); return; }
      setErr(await detail(r, "Could not submit."));
    } catch {
      setErr("Could not reach the server.");
    } finally { setBusy(false); }
  };

  if (view === "loading") return <Frame><p className="text-sm text-txt2">Loading…</p></Frame>;
  if (view === "gone") return (
    <Frame><div className="card p-6"><h1 className="text-title font-semibold">This link can't be used</h1>
      <p className="mt-2 text-sm text-txt2">{msg}</p></div></Frame>);
  if (view === "done" || !page) return (
    <Frame><div className="card p-6"><h1 className="text-title font-semibold">Thank you — submitted</h1>
      <p className="mt-2 text-sm text-txt2">Your answers were sent to {page?.org_name ?? "the requester"}. You can close this page.</p></div></Frame>);

  const all = page.sections.flatMap((s) => s.answers);
  const answered = all.filter((a) => draft[a.id]?.value).length;
  const fileCount = page.files.length + all.reduce((n, a) => n + a.files.length, 0);
  const accept = page.limits.extensions.map((e) => `.${e}`).join(",");
  const FileList = ({ files }: { files: VFile[] }) => files.length === 0 ? null : (
    <ul className="mt-1 flex flex-col gap-1">{files.map((f) => (
      <li key={f.id} className="flex items-center gap-2 text-label">
        <span className="min-w-0 flex-1 truncate">📎 {f.name}</span>
        {f.uploaded_by !== "STAFF" && <button type="button" onClick={() => removeFile(f.id)} className="text-caption text-txt3 hover:text-bad">Remove</button>}
      </li>))}</ul>);
  const Upload = ({ answerId, text }: { answerId: string | null; text: string }) => fileCount >= page.limits.max_files ? null : (
    <label className="inline-block cursor-pointer text-label text-accent hover:underline">{text}
      <input type="file" className="hidden" accept={accept}
        onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(f, answerId); e.target.value = ""; }} /></label>);

  return (
    <Frame>
      <div className="card mb-4 p-5">
        <div className="eyebrow">{page.org_name} asks {page.vendor_name}</div>
        <h1 className="mt-1 text-title font-semibold">{page.template_name}</h1>
        {page.intro && <p className="mt-2 whitespace-pre-wrap text-sm text-txt2">{page.intro}</p>}
        <p className="mt-2 text-label text-txt3">This link works until {page.expires_at.slice(0, 10)}. Answers save automatically;
          you can come back to this page with the same link until you submit.</p>
      </div>
      <div className="sticky top-0 z-10 mb-4 flex items-center gap-3 rounded-md border border-bd bg-paper px-4 py-2 text-label">
        <span><b>{answered}</b> of {all.length} answered</span>
        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-bd">
          <div className="h-full bg-accent" style={{ width: `${all.length ? (answered / all.length) * 100 : 0}%` }} /></div>
        <span className="text-caption text-txt3" aria-live="polite">
          {saveState === "saving" ? "Saving…" : saveState === "error" ? "Not saved" : savedAt ? `Saved ${savedAt.slice(11, 16)}` : ""}</span>
      </div>
      {page.sections.map((s, si) => (
        <section key={si} className="card mb-4 p-5">
          {s.title && <h2 className="mb-3 text-body font-semibold">{s.title}</h2>}
          <ol className="flex flex-col gap-5">
            {s.answers.map((a) => (
              <li key={a.id} className="border-t border-bd pt-4 first:border-t-0 first:pt-0">
                <div className="flex gap-2 text-sm"><span className="font-mono text-txt3">{a.number}</span><span className="font-medium">{a.text}</span></div>
                {a.guidance && <p className="mt-1 text-label text-txt2">{a.guidance}</p>}
                <div role="radiogroup" aria-label={`Answer to ${a.number ?? a.text}`} className="mt-2 flex flex-wrap gap-1.5">
                  {a.response_scale.map((v) => (
                    <button key={v} type="button" role="radio" aria-checked={draft[a.id]?.value === v}
                      onClick={() => change(a.id, { value: v })}
                      className={cn("rounded-md border px-3 py-1.5 text-label font-semibold",
                        draft[a.id]?.value === v ? "border-accent bg-accent text-white" : "border-bd bg-paper text-txt2 hover:bg-canvas")}>
                      {label(v)}</button>))}
                </div>
                <textarea rows={2} placeholder="Comment (optional)" aria-label="Comment" maxLength={4000}
                  value={draft[a.id]?.comment ?? ""} onChange={(e) => change(a.id, { comment: e.target.value })}
                  className={cn(inputCls, "mt-2")} />
                <div className="mt-1">
                  <FileList files={a.files} />
                  <Upload answerId={a.id} text={a.evidence_requested ? "Attach evidence (requested)" : "Attach a file"} />
                </div>
              </li>))}
          </ol>
        </section>))}
      <section className="card mb-4 p-5">
        <h2 className="text-body font-semibold">Other documents</h2>
        <p className="mt-1 text-label text-txt2">Certificates, reports or policies that support your answers. PDF, image, Word, Excel,
          CSV or text; up to {page.limits.max_file_mb} MB each, {page.limits.max_files} in total.</p>
        <FileList files={page.files} />
        <div className="mt-2"><Upload answerId={null} text="Attach a document" /></div>
      </section>
      <section className="card p-5">
        <h2 className="text-body font-semibold">Submit</h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-sm font-medium">Your name
            <input value={name} onChange={(e) => setName(e.target.value)} className={inputCls} maxLength={200} /></label>
          <label className="flex flex-col gap-1 text-sm font-medium">Your email
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputCls} maxLength={254} /></label>
        </div>
        <label className="mt-3 flex items-start gap-2 text-sm">
          <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} className="mt-1" />
          <span>{page.attestation_text}</span></label>
        {answered < all.length && <p className="mt-2 text-label text-warn">{all.length - answered} question(s) still unanswered.</p>}
        {err && <p role="alert" className="mt-2 text-label text-bad">{err}</p>}
        <button type="button" onClick={submit} disabled={busy || !attest || !name.trim() || answered < all.length}
          className="btn-primary mt-3">{busy ? "Submitting…" : "Submit answers"}</button>
      </section>
    </Frame>
  );
}
