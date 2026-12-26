import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Eye } from "lucide-react";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, cn, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { SettingsTabs } from "./SettingsTabs";

/**
 * Admin → Trust page (#33): the public page's settings, which documents it shows, and the
 * access-request queue. Mockup 09.
 *
 * Three permission levels, all enforced again by the API: `trust_center.view` reads,
 * `.edit` changes and publishes the page (Admin), `.approve` works the queue (Admin, Editor).
 * Document visibility uses the documents permissions: PRIVATE needs documents.edit, PUBLIC also
 * documents.publish.
 *
 * Links (the NDA signing link and the private access link) are shown ONCE in a copy dialog —
 * the server keeps only their hashes. With mail off, copying and sending them is the staff's job.
 */

type Settings = {
  slug: string; headline: string | null; intro_markdown: string | null; nda_document_id: string | null;
  is_published: boolean; show_certifications: boolean; exists: boolean; organisation: string;
  documents: { id: string; title: string; document_type: string; trust_visibility: string; version_label: string }[];
  nda_candidates: { id: string; title: string; version_label: string }[];
  nda_problem: string | null; waiting: number; mail_enabled: boolean;
  // Set when the server has no usable TRUST_LINK_SECRET: the page can be saved, not published.
  publish_blocked: string | null;
};
type Req = {
  id: string; requester_name: string | null; requester_company: string | null; requester_email: string;
  document_title: string; status: string; nda_state: "signed" | "not_signed" | "not_required";
  nda_signed_at: string | null; nda_link_live: boolean; expires_at: string | null; expired: boolean;
  download_count: number; rejected_reason: string | null; created_at: string; granted_at: string | null;
};
type Queue = { requests: Req[]; counts: Record<string, number>; nda_configured: boolean; mail_enabled: boolean };

const VIS_LABEL: Record<string, string> = { PUBLIC: "Public", PRIVATE: "Private (on request)", NONE: "Not shown" };
const FILTERS: [string, string][] = [["REQUESTED", "Waiting"], ["GRANTED", "Granted"],
  ["REJECTED", "Rejected"], ["REVOKED", "Revoked"], ["", "All"]];

function LinkModal({ link, onClose }: {
  link: { title: string; path: string; mailed: boolean; email: string; expires?: string | null; kind: "nda" | "access" };
  onClose: () => void;
}) {
  const url = `${window.location.origin}${link.path}`;
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(url); setCopied(true); } catch { setCopied(false); }
  };
  return (
    <Modal open onClose={onClose} title={link.title}>
      <p className="text-sm text-txt2">
        {link.mailed
          ? <>We have emailed this link to <b>{link.email}</b>. You can also copy it below.</>
          : <>Email is off, so nothing was sent. Copy this link and send it to <b>{link.email}</b> yourself.</>}
        {" "}It is shown only now; {link.kind === "nda" ? "issuing a new NDA link" : "\u201cCopy new link\u201d"} replaces it.
      </p>
      <div className="mt-3 flex gap-2">
        <input readOnly value={url} data-testid="copy-link" onFocus={(e) => e.target.select()}
          className={inputCls + " font-mono text-label"} />
        <button onClick={copy} className="btn shrink-0"><Copy size={14} /> {copied ? "Copied" : "Copy"}</button>
      </div>
      {link.expires && <p className="mt-2 text-caption text-txt3">Works until {link.expires.slice(0, 10)}.</p>}
      <div className="mt-4 flex justify-end"><button onClick={onClose} className="btn">Done</button></div>
    </Modal>
  );
}

function SettingsCard({ s, canEdit }: { s: Settings; canEdit: boolean }) {
  const qc = useQueryClient();
  const [f, setF] = useState({
    slug: s.slug, headline: s.headline ?? "", intro_markdown: s.intro_markdown ?? "",
    nda_document_id: s.nda_document_id ?? "", is_published: s.is_published,
    show_certifications: s.show_certifications,
  });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => {
    setF({ slug: s.slug, headline: s.headline ?? "", intro_markdown: s.intro_markdown ?? "",
      nda_document_id: s.nda_document_id ?? "", is_published: s.is_published,
      show_certifications: s.show_certifications });
  }, [s]);
  const save = useMutation({
    mutationFn: () => api.put("/org/trust", { ...f, nda_document_id: f.nda_document_id || null }),
    onSuccess: () => { setMsg({ ok: true, text: "Saved." }); qc.invalidateQueries({ queryKey: ["trust"] }); },
    onError: (e: any) => setMsg({ ok: false, text: errText(e, "Could not save the trust page.") }),
  });
  const set = (k: keyof typeof f) => (v: any) => { setMsg(null); setF((x) => ({ ...x, [k]: v })); };

  return (
    <>
      <SettingsTabs />
      <PageHead eyebrow="Settings · Organisation" title="Trust page"
        lead="A public page where prospects and customers can read the security documents you choose to share."
        action={
          <div className="flex shrink-0 gap-2">
            {s.exists && s.is_published && (
              <a href={`/trust/${s.slug}`} target="_blank" rel="noopener noreferrer" className="btn">
                <Eye size={15} /> Preview page
              </a>
            )}
            {canEdit && (
              <button onClick={() => save.mutate()} disabled={save.isPending}
                className="btn btn-primary disabled:opacity-50">{save.isPending ? "Saving…" : "Save"}</button>
            )}
          </div>
        } />
      {!canEdit && (
        <div className="mb-4 rounded-md bg-canvas px-3 py-2 text-label text-txt2" data-testid="trust-readonly">
          You can see these settings but not change them — that needs permission to edit the trust page.
        </div>
      )}
      {s.publish_blocked && (
        <div role="alert" data-testid="trust-secret-missing"
          className="mb-3 rounded-md border border-bad/30 bg-bad-bg px-3 py-2 text-label text-bad">
          <b>Publishing is unavailable.</b> {s.publish_blocked}
        </div>
      )}
      {msg && (
        <div role={msg.ok ? "status" : "alert"}
          className={cn("mb-3 rounded-md px-3 py-2 text-label", msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>
          {msg.text}
        </div>
      )}
      <Card className="mb-6">
        <fieldset disabled={!canEdit} className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <label className="text-label font-semibold">Public address
            <div className="mt-1 flex items-center gap-2">
              <span className="text-sm text-txt3">/trust/</span>
              <input aria-label="Public address" value={f.slug} onChange={(e) => set("slug")(e.target.value.toLowerCase())}
                className={inputCls} maxLength={60} />
            </div>
          </label>
          <div className="text-label font-semibold">Published
            <div className="mt-2 flex items-center gap-2.5 font-normal">
              <button type="button" role="switch" aria-label="Published" aria-checked={f.is_published}
                disabled={!!s.publish_blocked && !f.is_published}
                title={s.publish_blocked && !f.is_published ? "TRUST_LINK_SECRET is not set on the server" : undefined}
                onClick={() => set("is_published")(!f.is_published)}
                className={cn("relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-50",
                  f.is_published ? "bg-accent" : "bg-bd")}>
                <span className={cn("absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-all",
                  f.is_published ? "left-[18px]" : "left-0.5")} />
              </button>
              <span className="text-sm">{f.is_published ? "Visible to anyone with the link" : "Not published — the address shows nothing"}</span>
            </div>
          </div>
          <label className="text-label font-semibold">Headline
            <input value={f.headline} onChange={(e) => set("headline")(e.target.value)} maxLength={200}
              className={inputCls + " mt-1 font-normal"} />
          </label>
          <label className="text-label font-semibold">NDA document
            <select aria-label="NDA document" value={f.nda_document_id}
              onChange={(e) => set("nda_document_id")(e.target.value)} className={inputCls + " mt-1 font-normal"}>
              <option value="">No NDA — grant without a signature</option>
              {s.nda_candidates.map((d) => (
                <option key={d.id} value={d.id}>{d.title} · published v{d.version_label}</option>))}
            </select>
            <span className="mt-1 block text-caption font-normal text-txt3">
              {f.nda_document_id ? "Visitors must sign this before a private document can be granted."
                : "Without an NDA, staff can grant a request straight away."}
            </span>
            {s.nda_problem && <span className="mt-1 block text-caption font-normal text-bad">{s.nda_problem}</span>}
          </label>
          <label className="text-label font-semibold md:col-span-2">Introduction
            <textarea value={f.intro_markdown} onChange={(e) => set("intro_markdown")(e.target.value)}
              rows={3} maxLength={5000} className={inputCls + " mt-1 font-normal"} />
            <span className="mt-1 block text-caption font-normal text-txt3">Plain text or Markdown. HTML is shown as text.</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2.5 text-sm md:col-span-2">
            <input type="checkbox" checked={f.show_certifications}
              onChange={(e) => set("show_certifications")(e.target.checked)} className="h-4 w-4 accent-accent" />
            Show a certifications summary (framework names and an overall status only)
          </label>
        </fieldset>
      </Card>
    </>
  );
}

function DocumentsCard({ s }: { s: Settings }) {
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const canEdit = can("documents", "edit");
  const canPublic = can("documents", "publish");
  const setVis = useMutation({
    mutationFn: (v: { id: string; vis: string }) => api.patch(`/documents/${v.id}`, { trust_visibility: v.vis }),
    onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["trust"] }); },
    onError: (e: any) => setErr(errText(e, "Could not change the visibility.")),
  });
  return (
    <section>
      <h2 className="mb-2 text-subtitle font-semibold">Documents on the trust page</h2>
      {err && <div role="alert" className="mb-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {s.documents.length === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-6 text-center text-sm text-txt3">
          No published documents yet. Only a document's published version is ever shown.
        </div>
      ) : (
        <Table head={["Document", "Status", "Trust page visibility"]}>
          {s.documents.map((d) => (
            <tr key={d.id} data-testid="trust-doc-row">
              <Td className="font-medium">{d.title}</Td>
              <Td><Pill tone="ok">Published</Pill></Td>
              <Td>
                {canEdit ? (
                  <select aria-label={`Visibility of ${d.title}`} value={d.trust_visibility}
                    onChange={(e) => setVis.mutate({ id: d.id, vis: e.target.value })}
                    className="rounded-md border border-bd bg-paper px-2 py-1 text-label">
                    <option value="NONE">Not shown</option>
                    <option value="PRIVATE">Private (on request)</option>
                    <option value="PUBLIC" disabled={!canPublic && d.trust_visibility !== "PUBLIC"}>Public</option>
                  </select>
                ) : <span className="text-label">{VIS_LABEL[d.trust_visibility]}</span>}
              </Td>
            </tr>
          ))}
        </Table>
      )}
    </section>
  );
}

const shortDate = (iso: string | null) =>
  iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : "";

function statusPill(r: Req) {
  if (r.status === "GRANTED" && r.expired) return <Pill tone="expired">Expired</Pill>;
  const tone = { REQUESTED: "warn", GRANTED: "ok", REJECTED: "na", REVOKED: "bad" }[r.status] ?? "na";
  return <Pill tone={tone}>{r.status.charAt(0) + r.status.slice(1).toLowerCase()}</Pill>;
}

function RequestsCard() {
  const can = useCan();
  const qc = useQueryClient();
  const canApprove = can("trust_center", "approve");
  const [filter, setFilter] = useState("REQUESTED");
  const [err, setErr] = useState("");
  const [granting, setGranting] = useState<Req | null>(null);
  const [expires, setExpires] = useState("");
  const [rejecting, setRejecting] = useState<Req | null>(null);
  const [reason, setReason] = useState("");
  const [link, setLink] = useState<null | Parameters<typeof LinkModal>[0]["link"]>(null);
  const q = useQuery({
    queryKey: ["trust", "requests", filter],
    queryFn: () => get<Queue>(`/org/trust/requests${filter ? `?status=${filter}` : ""}`),
  });
  const done = () => { setErr(""); qc.invalidateQueries({ queryKey: ["trust"] }); };
  const fail = (fallback: string) => (e: any) => setErr(errText(e, fallback));

  const grant = useMutation({
    mutationFn: (r: Req) => api.post(`/org/trust/requests/${r.id}/grant`, { expires_on: expires || null })
      .then((res) => ({ r, d: res.data })),
    onSuccess: ({ r, d }) => {
      done(); setGranting(null); setExpires("");
      setLink({ title: "Access granted", path: d.access_path, mailed: d.mailed, email: r.requester_email,
        expires: d.expires_at, kind: "access" });
    },
    onError: fail("Could not grant access."),
  });
  const reject = useMutation({
    mutationFn: (r: Req) => api.post(`/org/trust/requests/${r.id}/reject`, { reason }),
    onSuccess: () => { done(); setRejecting(null); setReason(""); },
    onError: fail("Could not reject the request."),
  });
  const revoke = useMutation({
    mutationFn: (r: Req) => api.post(`/org/trust/requests/${r.id}/revoke`),
    onSuccess: done, onError: fail("Could not revoke access."),
  });
  const ndaLink = useMutation({
    mutationFn: (r: Req) => api.post(`/org/trust/requests/${r.id}/nda-link`).then((res) => ({ r, d: res.data })),
    onSuccess: ({ r, d }) => {
      done();
      setLink({ title: "NDA signing link", path: d.sign_path, mailed: d.mailed, email: r.requester_email,
        expires: d.expires_at, kind: "nda" });
    },
    onError: fail("Could not create an NDA link."),
  });
  const rotate = useMutation({
    mutationFn: (r: Req) => api.post(`/org/trust/requests/${r.id}/access-link`).then((res) => ({ r, d: res.data })),
    onSuccess: ({ r, d }) => {
      done();
      setLink({ title: "New access link", path: d.access_path, mailed: d.mailed, email: r.requester_email,
        expires: d.expires_at, kind: "access" });
    },
    onError: fail("Could not create a new link."),
  });

  const counts = q.data?.counts ?? {};
  const waiting = counts.REQUESTED ?? 0;
  const today = new Date().toISOString().slice(0, 10);

  return (
    <section>
      <div className="mb-2 flex items-center gap-2">
        <h2 className="text-subtitle font-semibold">Access requests</h2>
        {waiting > 0 && <Pill tone="warn">{waiting} waiting</Pill>}
      </div>
      <div className="mb-2 flex flex-wrap gap-1.5">
        {FILTERS.map(([k, label]) => (
          <button key={k || "all"} onClick={() => setFilter(k)}
            className={cn("rounded-full border px-3 py-1 text-label font-medium",
              filter === k ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2 hover:bg-canvas")}>
            {label}{k && counts[k] ? ` ${counts[k]}` : ""}
          </button>
        ))}
      </div>
      {err && <div role="alert" className="mb-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {q.isLoading ? <Loading /> : (q.data?.requests.length ?? 0) === 0 ? (
        <div className="rounded-xl border border-dashed border-bd bg-paper p-6 text-center text-sm text-txt3">
          No requests here.
        </div>
      ) : (
        <Table head={["Requester", "Document", "NDA", "Status", ""]}>
          {q.data!.requests.map((r) => (
            <tr key={r.id} data-testid="trust-request-row">
              <Td>
                <div className="font-medium">{r.requester_name || r.requester_email}</div>
                <div className="text-caption text-txt3">{r.requester_company}</div>
                <div className="max-w-[26ch] truncate text-caption text-txt3" title={r.requester_email}>{r.requester_email}</div>
              </Td>
              <Td>{r.document_title}</Td>
              <Td className="text-label">
                {r.nda_state === "signed" ? <span className="text-ok">NDA signed<br />{shortDate(r.nda_signed_at)}</span>
                  : r.nda_state === "not_signed" ? <span className="text-txt3">Not signed{r.nda_link_live ? " · link sent" : ""}</span>
                  : <span className="text-txt3">Not required</span>}
              </Td>
              <Td>
                {statusPill(r)}
                {r.status === "GRANTED" && (
                  <div className="mt-1 text-caption text-txt3">
                    {r.expires_at ? `until ${r.expires_at.slice(0, 10)}` : "no expiry"} · {r.download_count} download{r.download_count === 1 ? "" : "s"}
                  </div>)}
                {r.status === "REJECTED" && r.rejected_reason && (
                  <div className="mt-1 max-w-[24ch] text-caption text-txt3">{r.rejected_reason}</div>)}
              </Td>
              <Td>
                {canApprove ? (
                  <div className="flex justify-end gap-1.5 whitespace-nowrap">
                    {r.status === "REQUESTED" && r.nda_state === "not_signed" && (
                      <button onClick={() => ndaLink.mutate(r)} className="btn py-1 text-label">Copy NDA link</button>)}
                    {r.status === "REQUESTED" && (
                      <>
                        <button onClick={() => { setGranting(r); setExpires(""); }}
                          disabled={r.nda_state === "not_signed"}
                          title={r.nda_state === "not_signed" ? "The requester must sign the NDA first" : undefined}
                          className="btn btn-primary py-1 text-label disabled:opacity-50">Grant</button>
                        <button onClick={() => { setRejecting(r); setReason(""); }} className="btn py-1 text-label">Reject</button>
                      </>)}
                    {r.status === "GRANTED" && !r.expired && (
                      <button onClick={() => rotate.mutate(r)} className="btn py-1 text-label">Copy new link</button>)}
                    {r.status === "GRANTED" && (
                      <button onClick={() => { if (confirm(`Revoke ${r.requester_email}'s access to ${r.document_title}?`)) revoke.mutate(r); }}
                        className="btn py-1 text-label">Revoke</button>)}
                  </div>
                ) : <span className="text-txt3">—</span>}
              </Td>
            </tr>
          ))}
        </Table>
      )}

      {granting && (
        <Modal open onClose={() => setGranting(null)} title="Grant access">
          <p className="text-sm text-txt2">
            <b>{granting.requester_name || granting.requester_email}</b> gets a private link to download
            {" "}<b>{granting.document_title}</b>.
          </p>
          <label className="mt-3 block text-label font-semibold">Expires on (optional)
            <input type="date" min={today} value={expires} onChange={(e) => setExpires(e.target.value)}
              aria-label="Expires on" className={inputCls + " mt-1 font-normal"} />
          </label>
          <p className="mt-1 text-caption text-txt3">Leave empty to keep access until you revoke it.</p>
          <div className="mt-4 flex justify-end gap-2">
            <button onClick={() => setGranting(null)} className="btn">Cancel</button>
            <button onClick={() => grant.mutate(granting)} disabled={grant.isPending}
              className="btn btn-primary disabled:opacity-50">{grant.isPending ? "Granting…" : "Grant access"}</button>
          </div>
        </Modal>
      )}
      {rejecting && (
        <Modal open onClose={() => setRejecting(null)} title="Reject request">
          <label className="block text-label font-semibold">Reason
            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} maxLength={500}
              aria-label="Reason" className={inputCls + " mt-1 font-normal"} />
          </label>
          <p className="mt-1 text-caption text-txt3">Kept with the request for your records. It is not sent to the requester.</p>
          <div className="mt-4 flex justify-end gap-2">
            <button onClick={() => setRejecting(null)} className="btn">Cancel</button>
            <button onClick={() => reject.mutate(rejecting)} disabled={!reason.trim() || reject.isPending}
              className="btn btn-primary disabled:opacity-50">Reject</button>
          </div>
        </Modal>
      )}
      {link && <LinkModal link={link} onClose={() => setLink(null)} />}
    </section>
  );
}

export default function TrustSettings() {
  const can = useCan();
  const { data, isLoading, error } = useQuery({
    queryKey: ["trust", "settings"], queryFn: () => get<Settings>("/org/trust"),
  });
  if (isLoading) return <Loading />;
  if (error || !data) return <div role="alert" className="text-sm text-bad">{errText(error, "Could not load the trust page.")}</div>;
  return (
    <>
      <SettingsCard s={data} canEdit={can("trust_center", "edit")} />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <DocumentsCard s={data} />
        <RequestsCard />
      </div>
    </>
  );
}
