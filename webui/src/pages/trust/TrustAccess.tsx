import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Download, FileText } from "lucide-react";
import { downloadPublic, Gone, PublicFrame } from "./TrustPage";

/**
 * A granted visitor's private link, `/trust/:slug/access/:token` (#33). The token is the only
 * credential, so this page is public and uses plain `fetch`, like the trust page itself.
 */

type Info = {
  organisation: string; slug: string; document_title: string; version_label: string;
  expires_at: string | null; requester_name: string | null;
};

export default function TrustAccess() {
  const { slug = "", token = "" } = useParams();
  const [info, setInfo] = useState<Info | null>(null);
  const [msg, setMsg] = useState("");
  const [state, setState] = useState<"loading" | "ready" | "gone">("loading");
  const [busy, setBusy] = useState(false);
  const [dlErr, setDlErr] = useState("");

  useEffect(() => {
    let live = true;
    fetch(`/api/trust/access/${encodeURIComponent(token)}`)
      .then(async (r) => {
        const d = await r.json().catch(() => ({}));
        if (!live) return;
        if (r.ok) { setInfo(d); setState("ready"); }
        else { setMsg(typeof d.detail === "string" ? d.detail : "This access link is not valid."); setState("gone"); }
      })
      .catch(() => { if (live) { setMsg("Could not reach the server."); setState("gone"); } });
    return () => { live = false; };
  }, [token]);

  if (state === "loading")
    return <PublicFrame><div className="p-8 text-center text-sm text-txt3">Loading…</div></PublicFrame>;
  if (state === "gone" || !info)
    return (
      <PublicFrame>
        <Gone title="This link can’t be used" msg={msg} />
        <p className="mt-4 text-center text-label">
          <Link to={`/trust/${slug}`} className="font-medium text-accent">Back to the trust page</Link>
        </p>
      </PublicFrame>
    );

  const download = async () => {
    setBusy(true); setDlErr("");
    const err = await downloadPublic(`/api/trust/access/${encodeURIComponent(token)}/download`,
      `${info.document_title}.pdf`);
    setBusy(false);
    if (err) setDlErr(err);
  };

  return (
    <PublicFrame org={info.organisation}>
      <div className="card mx-auto max-w-xl p-6">
        <div className="eyebrow">Access granted</div>
        <div className="mt-2 flex items-start gap-3">
          <FileText size={22} className="mt-0.5 shrink-0 text-txt3" />
          <div className="min-w-0">
            <h1 className="text-title font-semibold" data-testid="access-title">{info.document_title}</h1>
            <div className="text-label text-txt2">
              PDF · v{info.version_label} · shared by {info.organisation}
            </div>
            <div className="mt-1 text-caption text-txt3" data-testid="access-expiry">
              {info.expires_at ? `Available until ${info.expires_at.slice(0, 10)}` : "Available until the organisation withdraws it"}
            </div>
          </div>
        </div>
        {dlErr && <div role="alert" className="mt-4 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{dlErr}</div>}
        <button onClick={download} disabled={busy} className="btn btn-primary mt-5 w-full justify-center disabled:opacity-50">
          <Download size={15} /> {busy ? "Downloading…" : "Download"}
        </button>
        <p className="mt-3 text-center text-caption text-txt3">
          This link is personal to {info.requester_name || "you"}. Please do not forward it.
        </p>
      </div>
    </PublicFrame>
  );
}
