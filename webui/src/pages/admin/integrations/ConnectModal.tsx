import { useMemo, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, errText } from "../../../lib/api";
import { cn, inputCls, Modal } from "../../../lib/ui";
import { INTERVALS, type Connector, type ConnectorTypeDef, type FieldDef } from "./types";

type Values = Record<string, string | boolean>;

function initialConfig(type: ConnectorTypeDef, existing?: Connector): Values {
  const out: Values = {};
  for (const f of type.config_fields) {
    const v = existing ? existing.config[f.name] : f.default;
    out[f.name] = f.type === "checkbox" ? Boolean(v) : v == null ? "" : String(v);
  }
  return out;
}

function visible(f: FieldDef, all: Values): boolean {
  if (!f.show_when) return true;
  return f.show_when.values.includes(String(all[f.show_when.field] ?? ""));
}

/**
 * The one Connect / Edit form for every connector type, rendered from the type's declared
 * `config_fields` and `credential_fields`. Secrets are password inputs that start empty: the
 * server never sends a stored secret back, and on Edit a blank field keeps the stored one.
 */
export function ConnectModal({ type, existing, onClose, onSaved }: {
  type: ConnectorTypeDef; existing?: Connector; onClose: () => void;
  onSaved: (connector: Connector, test: { ok: boolean; message: string } | null) => void;
}) {
  const qc = useQueryClient();
  const editing = !!existing;
  const [name, setName] = useState(existing?.name ?? type.display_name);
  const [mode, setMode] = useState<string>(existing?.mode ?? type.modes[0]);
  const [baseUrl, setBaseUrl] = useState(
    existing && existing.base_url !== type.default_base_url ? existing.base_url ?? "" : "");
  const [config, setConfig] = useState<Values>(() => initialConfig(type, existing));
  const [creds, setCreds] = useState<Record<string, string>>({});
  const [syncEvery, setSyncEvery] = useState(existing?.sync_interval_minutes ?? type.default_interval_minutes);
  const [autoSync, setAutoSync] = useState(existing?.auto_sync ?? true);
  const [skipVerify, setSkipVerify] = useState(existing ? !existing.verify_tls : false);
  const [caPem, setCaPem] = useState(existing?.ca_pem ?? "");
  const [showTls, setShowTls] = useState(!!(existing?.ca_pem || (existing && !existing.verify_tls)));
  const [err, setErr] = useState("");
  const [testMsg, setTestMsg] = useState<{ ok: boolean; message: string } | null>(null);

  const all = { ...config, ...creds };
  const intervals = INTERVALS.filter((i) => i.minutes >= Math.max(15, type.min_interval_minutes));
  if (!intervals.some((i) => i.minutes === syncEvery)) intervals.push({ minutes: syncEvery, label: `${syncEvery} minutes` });

  const payload = useMemo(() => {
    const cfg: Record<string, unknown> = {};
    for (const f of type.config_fields) {
      const v = config[f.name];
      cfg[f.name] = f.type === "checkbox" ? Boolean(v) : f.type === "number" ? (v === "" ? null : Number(v)) : v;
    }
    const credentials: Record<string, string> = {};
    for (const f of type.credential_fields) {
      if (creds[f.name]?.trim()) credentials[f.name] = creds[f.name];
    }
    return {
      name: name.trim(), base_url: baseUrl.trim() || null, config: cfg, credentials,
      sync_interval_minutes: syncEvery, auto_sync: autoSync,
      verify_tls: !skipVerify, ca_pem: caPem.trim() || null,
    };
  }, [type, config, creds, name, baseUrl, syncEvery, autoSync, skipVerify, caPem]);

  const save = useMutation({
    mutationFn: async (andTest: boolean) => {
      const r = editing
        ? await api.patch<Connector>(`/connectors/${existing!.id}`, payload)
        : await api.post<Connector>("/connectors", { ...payload, connector_type: type.key, mode });
      let test: { ok: boolean; message: string } | null = null;
      if (andTest) {
        const t = await api.post(`/connectors/${r.data.id}/test`);
        test = { ok: t.data.ok, message: t.data.message };
      }
      return { connector: r.data, test };
    },
    onSuccess: ({ connector, test }) => {
      qc.invalidateQueries({ queryKey: ["connectors"] });
      if (test && !test.ok) {
        // Saved, but the tool said no: stay open so the admin can fix the field and retry.
        setTestMsg(test);
        setErr("");
        if (!editing) onSaved(connector, test);
        return;
      }
      onSaved(connector, test);
    },
    onError: (e: any) => setErr(errText(e, "Could not save the connection.")),
  });

  const field = (f: FieldDef, group: "config" | "creds") => {
    if (!visible(f, all)) return null;
    const id = `f-${group}-${f.name}`;
    const value = group === "config" ? config[f.name] : creds[f.name] ?? "";
    const set = (v: string | boolean) => group === "config"
      ? setConfig((c) => ({ ...c, [f.name]: v }))
      : setCreds((c) => ({ ...c, [f.name]: String(v) }));
    const keepHint = group === "creds" && editing && existing?.credentials_set;
    const required = f.required || (group === "creds" && !editing && f.secret && !!f.show_when);
    if (f.type === "checkbox") {
      return (
        <label key={id} className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={Boolean(value)} onChange={(e) => set(e.target.checked)} />
          {f.label}
        </label>
      );
    }
    return (
      <div key={id}>
        <label htmlFor={id} className="text-sm font-medium">{f.label}{required && !keepHint ? " *" : ""}</label>
        {f.type === "select" ? (
          <select id={id} value={String(value)} onChange={(e) => set(e.target.value)} className={inputCls + " mt-1"}>
            {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        ) : f.type === "textarea" ? (
          <textarea id={id} value={String(value)} onChange={(e) => set(e.target.value)} rows={5}
            placeholder={keepHint ? "Leave blank to keep the stored value" : f.placeholder ?? undefined}
            className={inputCls + " mt-1 font-mono text-caption"} spellCheck={false} autoComplete="off" />
        ) : (
          <input id={id} value={String(value)} onChange={(e) => set(e.target.value)}
            type={f.secret || f.type === "password" ? "password" : f.type === "number" ? "number" : "text"}
            autoComplete={f.secret ? "new-password" : "off"}
            placeholder={keepHint ? "Leave blank to keep the stored value" : f.placeholder ?? undefined}
            className={inputCls + " mt-1"} />
        )}
        {f.help && <div className="mt-1 text-caption text-txt3">{f.help}</div>}
      </div>
    );
  };

  return (
    <Modal open onClose={onClose} size="lg"
      title={editing ? `Edit ${existing!.name}` : `Connect ${type.display_name}`}>
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(true); }}>
        {!editing && type.setup_steps.length > 0 && (
          <details className="rounded-md border border-bd bg-canvas px-3 py-2 text-label text-txt2" open>
            <summary className="cursor-pointer font-medium text-ink">Before you start</summary>
            <ol className="mt-1.5 list-decimal space-y-1 pl-5">
              {type.setup_steps.map((s, i) => <li key={i}>{s}</li>)}
            </ol>
          </details>
        )}
        <div>
          <label htmlFor="conn-name" className="text-sm font-medium">Name *</label>
          <input id="conn-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120}
            className={inputCls + " mt-1"} required />
        </div>
        {!editing && type.modes.length > 1 && (
          <div>
            <label htmlFor="conn-mode" className="text-sm font-medium">Mode</label>
            <select id="conn-mode" value={mode} onChange={(e) => setMode(e.target.value)} className={inputCls + " mt-1"}>
              {type.modes.map((m) => <option key={m} value={m}>{m === "BUNDLED" ? "Bundled" : "External"}</option>)}
            </select>
          </div>
        )}
        {/* A type that neither needs nor defaults a base URL (OpenVAS: GMP host + port are
            settings) gets no field for one, rather than an optional box that does nothing. */}
        {(type.base_url_required || type.default_base_url || baseUrl) && (
          <div>
            <label htmlFor="conn-url" className="text-sm font-medium">Base URL{type.base_url_required ? " *" : ""}</label>
            <input id="conn-url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)}
              placeholder={type.default_base_url ?? "https://"} className={inputCls + " mt-1"} />
            {type.default_base_url && (
              <div className="mt-1 text-caption text-txt3">Leave blank for {type.default_base_url}.</div>)}
          </div>)}
        {type.config_fields.map((f) => field(f, "config"))}
        {type.credential_fields.length > 0 && (
          <div className="flex flex-col gap-3 rounded-md border border-bd p-3">
            <div className="eyebrow">Credentials{editing && existing?.credentials_hint ? ` · stored ${existing.credentials_hint}` : ""}</div>
            {type.credential_fields.map((f) => field(f, "creds"))}
            <div className="text-caption text-txt3">Encrypted at rest. Never shown again after saving.</div>
          </div>
        )}
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="conn-interval" className="text-sm font-medium">Sync every</label>
            <select id="conn-interval" value={syncEvery} onChange={(e) => setSyncEvery(Number(e.target.value))}
              className={inputCls + " mt-1"}>
              {intervals.map((i) => <option key={i.minutes} value={i.minutes}>{i.label}</option>)}
            </select>
          </div>
          <label className="mt-7 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={autoSync} onChange={(e) => setAutoSync(e.target.checked)} />
            Sync automatically
          </label>
        </div>
        <div className="rounded-md border border-bd">
          <button type="button" onClick={() => setShowTls((s) => !s)}
            className="flex w-full items-center justify-between px-3 py-2 text-left text-sm font-medium">
            TLS options <span className="text-micro text-txt3">{showTls ? "▾" : "▸"}</span>
          </button>
          {showTls && (
            <div className="flex flex-col gap-3 border-t border-bd p-3">
              <div>
                <label htmlFor="conn-ca" className="text-sm font-medium">Custom CA certificate (PEM)</label>
                <textarea id="conn-ca" value={caPem} onChange={(e) => setCaPem(e.target.value)} rows={4}
                  placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false}
                  className={inputCls + " mt-1 font-mono text-caption"} />
                <div className="mt-1 text-caption text-txt3">For a tool behind your own certificate authority.</div>
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={skipVerify} onChange={(e) => setSkipVerify(e.target.checked)} />
                Skip certificate verification
              </label>
              {skipVerify && (
                <div className="flex items-start gap-2 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">
                  <AlertTriangle size={15} className="mt-0.5 shrink-0" />
                  Anyone on the network path could read the credentials and alter what is collected.
                  Use a custom CA instead whenever you can.
                </div>)}
            </div>
          )}
        </div>
        {testMsg && (
          <div className={cn("rounded-md px-3 py-2 text-label", testMsg.ok ? "bg-ok-bg text-ok" : "bg-bad-bg text-bad")}>
            {testMsg.ok ? "Connected: " : "Saved, but the test failed: "}{testMsg.message}
          </div>)}
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <div className="flex gap-2">
          <button type="submit" disabled={!name.trim() || save.isPending}
            className="btn btn-primary disabled:opacity-50">
            {save.isPending ? "Saving…" : "Save & test"}</button>
          <button type="button" disabled={!name.trim() || save.isPending} onClick={() => save.mutate(false)}
            className="btn disabled:opacity-50">Save</button>
          <button type="button" onClick={onClose} className="btn ml-auto">Cancel</button>
        </div>
      </form>
    </Modal>
  );
}
