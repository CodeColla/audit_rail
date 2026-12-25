import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { cn, inputCls, Modal } from "../../lib/ui";
import {
  fillRef, fmtWhen, OS_OPTIONS, type Enrollment, type EnrollmentCreated, type InstallLink, type PackageOs,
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

export function AddServerWizard({ lanHost, onClose, onDone }: {
  lanHost: string | null; onClose: () => void; onDone: () => void;
}) {
  const qc = useQueryClient();
  const [os, setOs] = useState<PackageOs>("DEB");
  const [label, setLabel] = useState("");
  const [host, setHost] = useState("");
  const [created, setCreated] = useState<EnrollmentCreated | null>(null);
  const [err, setErr] = useState("");

  const create = useMutation({
    mutationFn: () => api.post<EnrollmentCreated>("/servers/enrollments", {
      os, label: label.trim(), lan_host: host.trim() || null }).then((r) => r.data),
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
  const step = !created ? 1 : enr?.status === "BUILDING" ? 2 : 3;

  return (
    <Modal open onClose={step === 3 ? onDone : onClose} title="Add server" size="lg">
      <ol className="mb-5 flex gap-2 text-label">
        {["Server", "Build package", "Install"].map((l, i) => (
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
          <label className="block">
            <div className="mb-1 text-label font-semibold">AuditRail address the server reaches <span className="font-normal text-txt3">(optional)</span></div>
            <input value={host} onChange={(e) => setHost(e.target.value)} maxLength={255} className={inputCls}
              placeholder={lanHost ?? "auditrail.corp.local"} />
            <div className="mt-1 text-caption text-txt3">Leave blank to use {lanHost ? <span className="font-mono">{lanHost}</span> : "the address set when the agent was enabled"}.</div>
          </label>
          {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="btn">Cancel</button>
            <button onClick={() => create.mutate()} disabled={!label.trim() || create.isPending} className="btn btn-primary disabled:opacity-50">
              {create.isPending ? "Starting…" : "Build package"}</button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="py-6 text-center" role="status">
          <div className="mx-auto mb-3 h-8 w-8 animate-spin rounded-full border-2 border-bd border-t-accent" />
          <div className="text-sm font-medium">Building the {OS_OPTIONS.find((o) => o.os === os)?.label} installer…</div>
          <div className="mt-1 text-label text-txt3">Usually under a minute. You can close this — the package keeps building and appears under Enrolment packages.</div>
        </div>
      )}

      {step === 3 && enr && created && (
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
