import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errText } from "../../../../lib/api";
import { useCan } from "../../../../lib/auth";
import { Card, inputCls } from "../../../../lib/ui";
import type { PanelProps } from "../types";

const when = (iso: unknown) =>
  typeof iso === "string" && iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" }) : "—";

/**
 * Fleet is managed entirely from AuditRail: servers live under Security → Servers, and the
 * bundled agent's only operator action — new LAN names for the gateway certificate — is here.
 */
export default function FleetPanel({ connector }: PanelProps) {
  const can = useCan();
  const qc = useQueryClient();
  const bundled = connector.mode === "BUNDLED";
  const cfg = connector.config as Record<string, unknown>;
  const [editing, setEditing] = useState(false);
  const [hosts, setHosts] = useState(String(cfg.lan_host ?? ""));
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const reissue = useMutation({
    mutationFn: () => api.post<{ lan_host: string; not_after: string | null }>(
      "/servers/bundled/server-cert", { lan_host: hosts.trim() }).then((r) => r.data),
    onSuccess: (d) => {
      setEditing(false);
      setMsg({ ok: true, text: `New gateway certificate for ${d.lan_host}, valid until ${when(d.not_after)}. Installed agents keep working.` });
      qc.invalidateQueries({ queryKey: ["connectors"] });
    },
    onError: (e) => setMsg({ ok: false, text: errText(e, "Could not re-issue the certificate.") }),
  });

  return (
    <Card>
      <div className="mb-2 flex items-center justify-between gap-3">
        <div className="eyebrow">{bundled ? "AuditRail agent (bundled Fleet)" : "Fleet"}</div>
        <Link to="/servers" className="btn py-1.5">Open Servers</Link>
      </div>
      {bundled ? (
        <div className="space-y-1 text-label text-txt2">
          <div>Agents enrol to <span className="font-mono text-ink">{String(cfg.server_url ?? "—")}</span></div>
          <div>Gateway certificate names: <span className="font-mono text-ink">{String(cfg.lan_host ?? "—")}</span>
            {" "}· valid until {when(cfg.gateway_cert_not_after)}</div>
        </div>
      ) : (
        <p className="text-label text-txt2">Hosts, checks and CVEs from your Fleet appear under Security → Servers after each sync.</p>
      )}
      {bundled && can("connectors", "edit") && (
        editing ? (
          <div className="mt-3 space-y-2">
            <input value={hosts} onChange={(e) => setHosts(e.target.value)} className={inputCls} maxLength={500}
              aria-label="LAN host names" placeholder="auditrail.corp.local, 10.0.0.12" />
            <p className="text-caption text-txt3">
              Agents trust AuditRail's own CA, so nothing is reinstalled. Packages already built keep
              enrolling to their original address.
            </p>
            <div className="flex gap-2">
              <button onClick={() => reissue.mutate()} disabled={!hosts.trim() || reissue.isPending}
                className="btn btn-primary py-1.5 disabled:opacity-50">{reissue.isPending ? "Issuing…" : "Issue certificate"}</button>
              <button onClick={() => setEditing(false)} className="btn py-1.5">Cancel</button>
            </div>
          </div>
        ) : (
          <button onClick={() => { setEditing(true); setMsg(null); }} className="btn mt-3 py-1.5">Re-issue gateway certificate</button>
        ))}
      {msg && <div className={`mt-2 rounded-md px-3 py-2 text-label ${msg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad"}`}>{msg.text}</div>}
    </Card>
  );
}
