import { useRef, useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, inputCls, Modal } from "../../lib/ui";
import {
  fillRef, fmtFingerprint, fmtWhen, OS_OPTIONS, TRUST_LABEL, urlPort, type BundledState, type CaCert,
  type CaMode, type Enrollment, type EnrollmentCreated, type InstallLink, type PackageOs, type Transport,
} from "../../lib/servers";

export function CopyBox({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard API is unavailable on plain-http LAN hosts; the text stays selectable.
    }
  }
  return (
    <div className="relative">
      <pre aria-label={label}
        className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border border-bd bg-ink px-3 py-2.5 pr-11 font-mono text-label text-white">
        {text}</pre>
      <button onClick={copy} aria-label={`Copy ${label}`}
        className="absolute right-1.5 top-1.5 grid h-7 w-7 place-items-center rounded-md bg-white/10 text-white hover:bg-white/20">
        {copied ? <Check size={14} /> : <Copy size={14} />}</button>
    </div>
  );
}

/**
 * The two ways a package reaches a server. Shared by the wizard and the Enrolment packages tab
 * (after "New install link"), because the token only exists in the response that minted it.
 */
export function InstallTabs({ enr, link }: { enr: Enrollment; link: InstallLink | null }) {
  const [tab, setTab] = useState<"download" | "lan">(link ? "lan" : "download");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function download() {
    setBusy(true); setErr("");
    try {
      await downloadFile(`/servers/enrollments/${enr.id}/package`, enr.package_filename ?? "auditrail-agent");
    } catch (e) {
      setErr(await blobErrText(e, "Could not download the package."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div>
      <div className="mb-3 flex gap-1 border-b border-bd">
        {([["download", "Download package"], ["lan", "LAN one-liner"]] as const).map(([k, l]) => (
          <button key={k} onClick={() => setTab(k)}
            className={cn("-mb-px border-b-2 px-3 py-2 text-sm font-medium",
              tab === k ? "border-accent text-ink" : "border-transparent text-txt2")}>{l}</button>))}
      </div>
      {tab === "download" ? (
        <div className="space-y-3 text-sm">
          <p className="text-txt2">
            Download the installer here, copy it to the server (SCP, USB, file share) and install it as an
            administrator. It already trusts this AuditRail and never contacts the internet.
          </p>
          <button onClick={download} disabled={busy} className="btn btn-primary">
            {busy ? "Downloading…" : `Download ${enr.package_filename ?? "package"}`}</button>
          {enr.package_sha256 && (
            <div className="text-caption text-txt3">SHA-256 <span className="break-all font-mono">{enr.package_sha256}</span></div>)}
          <InstallHint os={enr.package_os} file={enr.package_filename ?? `auditrail-agent.${enr.package_os.toLowerCase()}`} />
          {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        </div>
      ) : !link ? (
        <p className="text-sm text-txt2">
          The install link is shown only once, when it is created. Use <em>New install link</em> on the
          Enrolment packages tab to get a fresh one.
        </p>
      ) : enr.one_liner_unavailable || !enr.one_liner_template ? (
        <p className="rounded-md bg-warn-bg px-3 py-2 text-sm text-warn">{enr.one_liner_unavailable ?? "The LAN one-liner is not available."}</p>
      ) : (
        <div className="space-y-3 text-sm">
          <p className="text-txt2">
            Run this on the server as {enr.package_os === "MSI" ? "Administrator in PowerShell" : "root"}. It downloads
            the installer from this AuditRail over your LAN, checks the certificate pin and the package hash, then installs.
          </p>
          <CopyBox label="install command" text={fillRef(enr.one_liner_template, link.ref)} />
          <p className="text-caption text-txt3">
            Shown once — this link is not stored. Valid until {fmtWhen(enr.download_expires_at)} for up
            to {enr.max_downloads} downloads.
          </p>
        </div>
      )}
    </div>
  );
}

function InstallHint({ os, file }: { os: PackageOs; file: string }) {
  const cmd = {
    DEB: `sudo apt install ./${file}`,
    RPM: `sudo dnf install ./${file}`,
    MSI: `msiexec /i ${file} /quiet`,
    PKG: `sudo installer -pkg ${file} -target /`,
  }[os];
  return <div className="text-caption text-txt3">Then: <span className="font-mono text-txt2">{cmd}</span></div>;
}

/** The custom CA a 443 package can trust instead of the agent's bundled public CAs: shown by
 * fingerprint, uploaded or removed by someone who may edit Integrations. */
function CustomCa({ certs, onChanged }: { certs: CaCert[]; onChanged: () => void }) {
  const can = useCan();
  const editable = can("connectors", "edit");
  const file = useRef<HTMLInputElement>(null);
  const [err, setErr] = useState("");
  const upload = useMutation({
    mutationFn: (pem: string) => api.put("/servers/bundled/custom-ca", { pem }),
    onSuccess: () => { setErr(""); onChanged(); },
    onError: (e) => setErr(errText(e, "Could not use that certificate.")),
  });
  const remove = useMutation({
    mutationFn: () => api.delete("/servers/bundled/custom-ca"),
    onSuccess: () => { setErr(""); onChanged(); },
    onError: (e) => setErr(errText(e, "Could not remove the certificate.")),
  });
  async function picked(f: File | undefined) {
    if (!f) return;
    if (f.size > 32 * 1024) { setErr("That file is larger than 32 KB — choose the CA certificate (.pem / .crt) only."); return; }
    upload.mutate(await f.text());
    if (file.current) file.current.value = "";
  }
  return (
    <div className="space-y-2 rounded-md border border-bd bg-canvas px-3 py-2.5">
      {certs.length > 0 ? (
        <ul className="space-y-1.5">
          {certs.map((c) => (
            <li key={c.sha256} className="text-caption">
              <div className="font-medium text-ink">{c.subject}</div>
              <div className="text-txt3">SHA-256 <span className="break-all font-mono">{fmtFingerprint(c.sha256)}</span> · until {fmtWhen(c.not_after)}</div>
            </li>))}
        </ul>
      ) : (
        <p className="text-caption text-txt3">
          No custom CA yet. Upload the CA certificate that issued this site's certificate (PEM, not the site's own
          certificate and never a private key).
        </p>
      )}
      {editable ? (
        <div className="flex flex-wrap gap-2">
          <input ref={file} type="file" accept=".pem,.crt,.cer,application/x-pem-file" className="hidden"
            aria-label="Custom CA certificate file" onChange={(e) => picked(e.target.files?.[0])} />
          <button type="button" onClick={() => file.current?.click()} disabled={upload.isPending} className="btn py-1.5">
            {upload.isPending ? "Checking…" : certs.length ? "Replace certificate…" : "Upload CA certificate…"}</button>
          {certs.length > 0 && (
            <button type="button" onClick={() => remove.mutate()} disabled={remove.isPending} className="btn py-1.5">Remove</button>)}
        </div>
      ) : certs.length === 0 && (
        <p className="text-caption text-txt3">Someone who can edit Integrations can upload it.</p>
      )}
      {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
    </div>
  );
}

function TransportCard({ checked, disabled, onSelect, title, children }: {
  checked: boolean; disabled?: boolean; onSelect: () => void; title: string; children: ReactNode;
}) {
  return (
    <button type="button" role="radio" aria-checked={checked} disabled={disabled} onClick={onSelect}
      className={cn("rounded-lg border px-3 py-2.5 text-left disabled:cursor-not-allowed disabled:opacity-60",
        checked ? "border-accent ring-2 ring-accent/20" : "border-bd hover:bg-canvas")}>
      <div className="flex items-center gap-2 text-sm font-medium">
        <span className={cn("grid h-4 w-4 place-items-center rounded-full border", checked ? "border-accent" : "border-bd")}>
          {checked && <span className="h-2 w-2 rounded-full bg-accent" />}</span>
        {title}
      </div>
      <div className="mt-1 text-caption text-txt3">{children}</div>
    </button>
  );
}

export function AddServerWizard({ lanHost, onClose, onDone }: {
  lanHost: string | null; onClose: () => void; onDone: () => void;
}) {
  const qc = useQueryClient();
  const [os, setOs] = useState<PackageOs>("DEB");
  const [label, setLabel] = useState("");
  const [stage, setStage] = useState<"server" | "connection">("server");
  const [picked, setPicked] = useState<Transport | null>(null);
  const [useCustom, setUseCustom] = useState(false);
  const [host, setHost] = useState("");
  const [created, setCreated] = useState<EnrollmentCreated | null>(null);
  const [err, setErr] = useState("");

  const bundled = useQuery({ queryKey: ["servers", "bundled"], queryFn: () => get<BundledState>("/servers/bundled") });
  const b = bundled.data;
  const mainSiteOk = !!(b?.relay_enabled && b.main_site_url);
  // Through the main site unless this server cannot offer it.
  const transport: Transport = picked ?? (b && !mainSiteOk ? "AGENT_PORT" : "MAIN_SITE");
  const customCerts = b?.custom_ca_certs ?? [];
  const caMode: CaMode = transport === "AGENT_PORT" ? "INTERNAL" : useCustom ? "CUSTOM" : "SYSTEM";
  const lanNames = (b?.lan_host ?? lanHost ?? "").split(/[,\s]+/).filter(Boolean);
  const lanChoice = host || lanNames[0] || "";
  const url = transport === "MAIN_SITE"
    ? b?.main_site_url ?? null
    : lanChoice ? `https://${lanChoice.includes(":") ? `[${lanChoice}]` : lanChoice}:${b?.agent_port ?? 8443}` : null;
  const ready = transport === "MAIN_SITE" ? mainSiteOk && (caMode !== "CUSTOM" || customCerts.length > 0) : !!url;

  const create = useMutation({
    mutationFn: () => api.post<EnrollmentCreated>("/servers/enrollments", {
      os, label: label.trim(), transport, ca_mode: caMode,
      lan_host: transport === "AGENT_PORT" ? host || null : null }).then((r) => r.data),
    onSuccess: (d) => { setCreated(d); setErr(""); qc.invalidateQueries({ queryKey: ["servers", "enrollments"] }); },
    onError: (e) => setErr(errText(e, "Could not start the build.")),
  });
  // A build takes seconds (MSI) to a few minutes (first PKG); poll until it settles.
  const poll = useQuery({
    queryKey: ["servers", "enrollments", created?.id],
    queryFn: () => get<Enrollment>(`/servers/enrollments/${created!.id}`),
    enabled: !!created,
    refetchInterval: (q) => (q.state.data && q.state.data.status !== "BUILDING" ? false : 2500),
  });
  const enr = poll.data ?? created;
  const step = !created ? (stage === "server" ? 1 : 2) : enr?.status === "BUILDING" ? 3 : 4;

  return (
    <Modal open onClose={step === 4 ? onDone : onClose} title="Add server" size="lg">
      <ol className="mb-5 flex gap-2 text-label">
        {["Server", "Connection", "Build package", "Install"].map((l, i) => (
          <li key={l} className={cn("flex flex-1 items-center gap-2 rounded-md border px-2.5 py-1.5",
            step === i + 1 ? "border-accent text-ink" : step > i + 1 ? "border-bd text-ok" : "border-bd text-txt3")}>
            <span className="grid h-5 w-5 place-items-center rounded-full bg-canvas text-caption font-semibold">{i + 1}</span>{l}
          </li>))}
      </ol>

      {step === 1 && (
        <div className="space-y-4">
          <div>
            <div className="mb-1.5 text-label font-semibold">Operating system</div>
            <div className="grid grid-cols-2 gap-2">
              {OS_OPTIONS.map((o) => (
                <button key={o.os} type="button" onClick={() => setOs(o.os)} aria-pressed={os === o.os}
                  className={cn("rounded-lg border px-3 py-2.5 text-left",
                    os === o.os ? "border-accent ring-2 ring-accent/20" : "border-bd hover:bg-canvas")}>
                  <div className="text-sm font-medium">{o.label}</div>
                  <div className="text-caption text-txt3">{o.hint}</div>
                </button>))}
            </div>
          </div>
          <label className="block">
            <div className="mb-1 text-label font-semibold">Label</div>
            <input value={label} onChange={(e) => setLabel(e.target.value)} maxLength={120} className={inputCls}
              placeholder="e.g. Payments DB servers" />
            <div className="mt-1 text-caption text-txt3">For your own reference — one package can enrol many servers.</div>
          </label>
          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="btn">Cancel</button>
            <button onClick={() => setStage("connection")} disabled={!label.trim()} className="btn btn-primary disabled:opacity-50">Next</button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="space-y-4">
          <div>
            <div className="mb-1.5 text-label font-semibold">How the server reports in</div>
            <div role="radiogroup" aria-label="Connection" className="grid grid-cols-2 gap-2">
              <TransportCard checked={transport === "MAIN_SITE"} disabled={!!b && !mainSiteOk}
                onSelect={() => setPicked("MAIN_SITE")} title="Through the main site (443)">
                {b && !mainSiteOk
                  ? (b.relay_enabled ? b.main_site_problem : "The agent relay is turned off on this server (AGENT_RELAY_ENABLED).")
                  : "Recommended. The server uses the same HTTPS address as people do, so no extra port or firewall rule is needed."}
              </TransportCard>
              <TransportCard checked={transport === "AGENT_PORT"} onSelect={() => setPicked("AGENT_PORT")}
                title={`Dedicated agent port (${b?.agent_port ?? 8443})`}>
                For air-gapped or LAN-only installs. The server must reach this AuditRail on port {b?.agent_port ?? 8443}.
              </TransportCard>
            </div>
          </div>

          {transport === "MAIN_SITE" ? (
            <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={useCustom} onChange={(e) => setUseCustom(e.target.checked)} />
                Use a custom CA certificate…
              </label>
              <div className="text-caption text-txt3">
                Only if this site's certificate comes from your company's own CA. The agent does not use the
                Windows or macOS certificate store, so a CA trusted through group policy must be uploaded here.
              </div>
              {useCustom && <CustomCa certs={customCerts} onChanged={() => qc.invalidateQueries({ queryKey: ["servers"] })} />}
            </div>
          ) : lanNames.length > 1 && (
            <label className="block">
              <div className="mb-1 text-label font-semibold">AuditRail address the server reaches</div>
              <select value={lanChoice} onChange={(e) => setHost(e.target.value)} className={inputCls}>
                {lanNames.map((n) => <option key={n} value={n}>{n}</option>)}
              </select>
              <div className="mt-1 text-caption text-txt3">Names on the gateway certificate. Add another under Integrations → Fleet.</div>
            </label>
          )}

          {url && (
            <div className="rounded-md bg-canvas px-3 py-2 text-label" aria-label="Package summary">
              <span className="font-mono">{url}</span> · port {urlPort(url)} · {TRUST_LABEL[caMode]}
            </div>
          )}
          <p className="text-caption text-txt3">
            Servers already enrolled keep the address baked into their package (port {b?.agent_port ?? 8443} for packages
            built before this option existed). To move one to the main site, install a new package built here on it.
          </p>
          {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
          <div className="flex justify-between gap-2">
            <button onClick={() => setStage("server")} className="btn">Back</button>
            <button onClick={() => create.mutate()} disabled={!ready || create.isPending} className="btn btn-primary disabled:opacity-50">
              {create.isPending ? "Starting…" : "Build package"}</button>
          </div>
        </div>
      )}

      {step === 3 && (
        <div className="py-6 text-center" role="status">
          <div className="mx-auto mb-3 h-8 w-8 animate-spin rounded-full border-2 border-bd border-t-accent" />
          <div className="text-sm font-medium">Building the {OS_OPTIONS.find((o) => o.os === os)?.label} installer…</div>
          <div className="mt-1 text-label text-txt3">Usually under a minute. You can close this — the package keeps building and appears under Enrolment packages.</div>
        </div>
      )}

      {step === 4 && enr && created && (
        enr.status === "READY" ? (
          <>
            <InstallTabs enr={enr} link={created.link} />
            <div className="mt-5 flex items-center justify-between gap-3 border-t border-bd pt-4">
              <span className="text-label text-txt3">The server appears in the list a few minutes after installing.</span>
              <button onClick={onDone} className="btn btn-primary">Done</button>
            </div>
          </>
        ) : (
          <div className="space-y-3">
            <div className="rounded-md bg-bad-bg px-3 py-2 text-sm text-bad">
              The build {enr.status === "FAILED" ? "failed" : `is ${enr.status.toLowerCase()}`}.
              {enr.build_error ? ` ${enr.build_error}` : ""}</div>
            <div className="flex justify-end gap-2">
              <button onClick={onClose} className="btn">Close</button>
              <button onClick={() => { setCreated(null); create.reset(); }} className="btn btn-primary">Try again</button>
            </div>
          </div>
        )
      )}
    </Modal>
  );
}
