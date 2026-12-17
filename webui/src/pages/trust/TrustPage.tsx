import { FormEvent, ReactNode, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import ReactMarkdown from "react-markdown";
import { Download, FileText, Lock, Send, ShieldCheck } from "lucide-react";
import { initialsOf } from "../../components/Avatar";
import { PRODUCT_NAME, VENDOR } from "../../components/Brand";
import { inputCls, Modal, Pill } from "../../lib/ui";

/**
 * The public trust page, `/trust/:slug` (#33). Standalone like `/sign/:token`: no Shell, no
 * login, and plain `fetch` — never the axios instance, whose 401 handler would bounce a visitor
 * to the login screen and whose bearer header must never leave with an anonymous request.
 *
 * The intro is rendered with react-markdown WITHOUT a raw-HTML plugin, so any HTML typed into it
 * shows as text and `javascript:` links are dropped. Nothing here comes from the database as
 * markup.
 */

type Doc = { ref: string; title: string; document_type: string; version_label?: string; published_on?: string };
type Page = {
  organisation: string; slug: string; headline: string | null; intro_markdown: string | null;
  nda_required: boolean; certifications: { name: string; status: string }[];
  public_documents: Doc[]; private_documents: Doc[];
};

export function PublicFrame({ org, children }: { org?: string; children: ReactNode }) {
  return (
    <div className="min-h-screen bg-canvas">
      <header className="border-b border-bd bg-paper">
        <div className="mx-auto flex max-w-5xl items-center gap-3 px-6 py-4">
          {org && (
            <span aria-hidden="true"
              className="grid h-9 w-9 shrink-0 place-items-center rounded-md bg-ink text-label font-semibold text-white">
              {initialsOf(org)}
            </span>
          )}
          <span className="text-subtitle font-semibold" data-testid="trust-org">{org ?? ""}</span>
          <span className="ml-auto text-caption text-txt3">Trust page</span>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-8">{children}</main>
      <footer className="pb-8 text-center text-caption text-txt3">
        Powered by <b className="font-semibold text-txt2">{PRODUCT_NAME}</b> · {VENDOR}
      </footer>
    </div>
  );
}

export function Gone({ title, msg }: { title: string; msg: string }) {
  return (
    <div className="card mx-auto max-w-lg p-8 text-center" role="alert">
      <div className="mx-auto mb-3 grid h-10 w-10 place-items-center rounded-full bg-na-bg text-na">!</div>
      <h1 className="text-subtitle font-semibold">{title}</h1>
      <p className="mx-auto mt-2 max-w-[44ch] text-sm text-txt2">{msg}</p>
    </div>
  );
}

/** Save a fetched file without the app's axios client (this page has no session). */
async function saveResponse(r: Response, fallback: string) {
  const blob = await r.blob();
  const cd = r.headers.get("content-disposition") ?? "";
  const star = cd.match(/filename\*=UTF-8''([^;]+)/i);
  let name = fallback;
  if (star) { try { name = decodeURIComponent(star[1]); } catch { /* keep fallback */ } }
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  URL.revokeObjectURL(href);
}

export async function downloadPublic(url: string, fallback: string): Promise<string | null> {
  const r = await fetch(url);
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    return typeof d.detail === "string" ? d.detail : "Could not download this document.";
  }
  await saveResponse(r, fallback);
  return null;
}

function RequestDialog({ slug, doc, ndaRequired, onClose }:
  { slug: string; doc: Doc; ndaRequired: boolean; onClose: () => void }) {
  const [name, setName] = useState("");
  const [company, setCompany] = useState("");
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState<null | { nda_required: boolean; mail_enabled: boolean }>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const r = await fetch(`/api/trust/${slug}/requests`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ document_ref: doc.ref, name, company: company || null, email }),
      });
      const d = await r.json().catch(() => ({}));
      if (r.ok) setDone(d);
      else setErr(typeof d.detail === "string" ? d.detail
        : r.status === 422 ? "Please check the fields — one of them is too long or missing."
        : "Could not send your request.");
    } catch {
      setErr("Could not reach the server.");
    } finally { setBusy(false); }
  };

  return (
    <Modal open onClose={onClose} title="Request access">
      {done ? (
        <div data-testid="request-done" className="text-sm">
          <div className="mb-2 font-semibold text-ink">Request received</div>
          <p className="text-txt2">
            {done.nda_required
              ? done.mail_enabled
                ? "This organisation asks you to sign its NDA first. We have emailed you a signing link. After you sign, the team reviews your request."
                : "This organisation asks you to sign its NDA first. The team will send a signing link to the email address you gave. After you sign, they review your request."
              : done.mail_enabled
                ? "The team will review your request. If it is approved, we will email you a private download link."
                : "The team will review your request. If it is approved, they will send a private download link to the email address you gave."}
          </p>
          <div className="mt-4 flex justify-end">
            <button onClick={onClose} className="btn">Close</button>
          </div>
        </div>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <div className="text-sm text-txt2">{doc.title}</div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="text-label font-medium">Your name
              <input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)}
                className={inputCls + " mt-1"} autoComplete="name" />
            </label>
            <label className="text-label font-medium">Company
              <input maxLength={160} value={company} onChange={(e) => setCompany(e.target.value)}
                className={inputCls + " mt-1"} autoComplete="organization" />
            </label>
          </div>
          <label className="text-label font-medium">Work email
            <input required type="email" maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)}
              className={inputCls + " mt-1"} autoComplete="email" />
          </label>
          <div className="rounded-md border border-bd bg-canvas px-3 py-2.5 text-caption text-txt2">
            {ndaRequired
              ? "This organisation asks you to sign its NDA first. A signing link is sent to this email address. After you sign, the team reviews your request."
              : "The team reviews every request. If it is approved, a private download link is sent to this email address."}
          </div>
          {err && <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
          <div className="flex justify-end gap-2 border-t border-bd pt-3">
            <button type="button" onClick={onClose} className="btn">Cancel</button>
            <button disabled={busy || !name.trim() || !email.trim()} className="btn btn-primary disabled:opacity-50">
              <Send size={14} /> {busy ? "Sending…" : ndaRequired ? "Continue to NDA" : "Send request"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export default function TrustPage() {
  const { slug = "" } = useParams();
  const [page, setPage] = useState<Page | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "missing" | "error">("loading");
  const [asking, setAsking] = useState<Doc | null>(null);
  const [dlErr, setDlErr] = useState("");

  useEffect(() => {
    let live = true;
    fetch(`/api/trust/${encodeURIComponent(slug)}`)
      .then(async (r) => {
        if (!live) return;
        if (r.ok) { setPage(await r.json()); setState("ready"); }
        else setState(r.status === 404 ? "missing" : "error");
      })
      .catch(() => live && setState("error"));
    return () => { live = false; };
  }, [slug]);

  useEffect(() => {
    if (page) document.title = `${page.organisation} · Trust page`;
  }, [page]);

  if (state === "loading")
    return <PublicFrame><div className="p-8 text-center text-sm text-txt3">Loading…</div></PublicFrame>;
  if (state !== "ready" || !page)
    return (
      <PublicFrame>
        <Gone title={state === "missing" ? "This trust page does not exist" : "Something went wrong"}
          msg={state === "missing" ? "Check the address you were given, or ask the organisation for its trust page link."
            : "Please try again in a minute."} />
      </PublicFrame>
    );

  const download = async (d: Doc) => {
    setDlErr("");
    const err = await downloadPublic(`/api/trust/${slug}/documents/${d.ref}/download`, `${d.title}.pdf`);
    if (err) setDlErr(err);
  };

  return (
    <PublicFrame org={page.organisation}>
      <div className="eyebrow">Security &amp; compliance</div>
      <h1 className="mt-1 text-display font-semibold tracking-[-0.02em]" data-testid="trust-headline">
        {page.headline || page.organisation}
      </h1>
      {page.intro_markdown && (
        <div className="prose-sm mt-2 max-w-[75ch] text-sm leading-relaxed text-txt2" data-testid="trust-intro">
          <ReactMarkdown>{page.intro_markdown}</ReactMarkdown>
        </div>
      )}

      {page.certifications.length > 0 && (
        <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3" data-testid="trust-certs">
          {page.certifications.map((c) => (
            <div key={c.name} className="card p-4">
              <div className="flex items-center gap-2 font-semibold">
                <ShieldCheck size={16} className="text-accent" /> {c.name}
              </div>
              <div className="mt-2"><Pill tone={c.status === "Ready" ? "ok" : "info"}>{c.status}</Pill></div>
            </div>
          ))}
        </div>
      )}

      {dlErr && <div role="alert" className="mt-4 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{dlErr}</div>}

      <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section aria-label="Public documents">
          <h2 className="mb-2 text-subtitle font-semibold">Public documents</h2>
          <div className="divide-y divide-bd overflow-hidden rounded-xl border border-bd bg-paper">
            {page.public_documents.length === 0 && (
              <div className="px-4 py-4 text-sm text-txt3">No public documents yet.</div>)}
            {page.public_documents.map((d) => (
              <div key={d.ref} className="flex items-center gap-3 px-4 py-3" data-testid="public-doc">
                <FileText size={18} className="shrink-0 text-txt3" />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{d.title}</div>
                  <div className="text-caption text-txt3">PDF · v{d.version_label}{d.published_on && ` · ${d.published_on}`}</div>
                </div>
                <button onClick={() => download(d)} className="btn shrink-0 py-1.5 text-label">
                  <Download size={14} /> Download
                </button>
              </div>
            ))}
          </div>
        </section>

        <section aria-label="Private documents">
          <h2 className="mb-2 text-subtitle font-semibold">Private documents</h2>
          <div className="divide-y divide-bd overflow-hidden rounded-xl border border-bd bg-paper">
            {page.private_documents.length === 0 && (
              <div className="px-4 py-4 text-sm text-txt3">No private documents.</div>)}
            {page.private_documents.map((d) => (
              <div key={d.ref} className="flex items-center gap-3 px-4 py-3" data-testid="private-doc">
                <Lock size={18} className="shrink-0 text-txt3" />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{d.title}</div>
                  <div className="text-caption text-txt3">
                    PDF · available on request{page.nda_required ? " after NDA" : ""}
                  </div>
                </div>
                <button onClick={() => setAsking(d)} className="btn shrink-0 py-1.5 text-label">Request access</button>
              </div>
            ))}
          </div>
        </section>
      </div>

      {asking && <RequestDialog slug={slug} doc={asking} ndaRequired={page.nda_required}
        onClose={() => setAsking(null)} />}
    </PublicFrame>
  );
}
