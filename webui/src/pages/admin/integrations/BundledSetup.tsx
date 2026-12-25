import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errText } from "../../../lib/api";
import { inputCls, Modal, Pill } from "../../../lib/ui";
import type { Connector, ConnectorTypeDef } from "./types";

type EnableOut = { connector_id: string; already_enabled: boolean; server_url: string | null };

/**
 * A bundled tool is paired by its own endpoint (`bundled_setup_path`), not the Connect form:
 * AuditRail creates every credential itself, so there is nothing for the admin to paste — and
 * nothing of the tool's own console to visit.
 */
export function EnableBundledModal({ type, onClose }: { type: ConnectorTypeDef; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [host, setHost] = useState(window.location.hostname);
  const [err, setErr] = useState("");
  const enable = useMutation({
    mutationFn: () => api.post<EnableOut>(type.bundled_setup_path!.replace(/^\/api/, ""), { lan_host: host.trim() })
      .then((r) => r.data),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
      nav(`/admin/integrations/${d.connector_id}`);
    },
    onError: (e) => setErr(errText(e, "Could not enable the bundled agent.")),
  });
  return (
    <Modal open onClose={onClose} title="Enable the AuditRail agent">
      <div className="space-y-3 text-sm">
        <p className="text-txt2">
          Pairs the agent service running beside this AuditRail with your organisation and installs
          AuditRail's hardening checks. Everything stays on your network; no account or console to manage.
        </p>
        <label className="block">
          <div className="mb-1 text-label font-semibold">How your servers reach this AuditRail</div>
          <input value={host} onChange={(e) => setHost(e.target.value)} className={inputCls} maxLength={500}
            placeholder="auditrail.corp.local, 10.0.0.12" autoFocus />
          <div className="mt-1 text-caption text-txt3">
            Host names or IP addresses, separated by commas. The agent's certificate is issued for these.
          </div>
        </label>
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <div className="flex justify-end gap-2 pt-1">
          <button onClick={onClose} className="btn">Cancel</button>
          <button onClick={() => enable.mutate()} disabled={!host.trim() || enable.isPending}
            className="btn btn-primary disabled:opacity-50">{enable.isPending ? "Enabling… (up to a minute)" : "Enable"}</button>
        </div>
      </div>
    </Modal>
  );
}

/** The foot of a type card whose BUNDLED mode has its own pairing step. */
export function BundledCardActions({ type, connected, canAdd, onEnable, onConnectExternal }: {
  type: ConnectorTypeDef; connected: Connector[]; canAdd: boolean;
  onEnable: () => void; onConnectExternal: () => void;
}) {
  const bundled = connected.find((c) => c.connector_type === type.key && c.mode === "BUNDLED"
    && c.status !== "DISCONNECTED" && c.credentials_set);
  return (
    <div className="flex flex-wrap items-center gap-2">
      {bundled ? (
        <>
          <Pill tone="ok">Bundled agent enabled</Pill>
          <Link to="/servers" className="btn py-1.5">Open Servers</Link>
        </>
      ) : type.bundled_available && canAdd ? (
        <button onClick={onEnable} className="btn btn-primary py-1.5">Enable bundled Fleet</button>
      ) : (
        <span className="text-caption text-txt3">Bundled agent: requires the agent profile</span>
      )}
      {canAdd && type.modes.includes("EXTERNAL") && (
        <button onClick={onConnectExternal} className="text-label text-txt2 hover:text-accent">
          Connect your own Fleet</button>)}
    </div>
  );
}
