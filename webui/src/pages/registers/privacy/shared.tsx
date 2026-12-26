import { ReactNode, useEffect, useRef, useState } from "react";
import { ChevronDown, Download } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { inputCls, Modal, Pill } from "../../../lib/ui";
import { Policies, Regime, REGIME_LABEL, REGIMES, dueText, dueTone } from "../../../lib/privacy";

export function RegimePill({ regime }: { regime: Regime }) {
  return <span className="rounded-full border border-bd bg-paper px-2 py-[2px] text-caption font-semibold text-txt2">{REGIME_LABEL[regime]}</span>;
}

export function DueCell({ r }: { r: { days_left: number | null; overdue: boolean; status: string; closed_on_time: boolean | null } }) {
  return <Pill tone={dueTone(r)}>{dueText(r)}</Pill>;
}

export function Field({ label, children, wide }: { label: string; children: ReactNode; wide?: boolean }) {
  return <label className={"text-label text-txt2" + (wide ? " col-span-2" : "")}>{label}{children}</label>;
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-txt3">{k}</dt><dd className="min-w-0 break-words">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function ErrorNote({ msg }: { msg: string }) {
  if (!msg) return null;
  return <div role="alert" className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{msg}</div>;
}

/** CSV / PDF export with an optional regime filter (and a received-date window for requests). */
export function ReportMenu({ base, label, filename, dates }: { base: string; label: string; filename: string; dates?: boolean }) {
  const [open, setOpen] = useState(false);
  const [regime, setRegime] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  async function go(fmt: "csv" | "pdf") {
    setBusy(fmt); setErr("");
    const qs = new URLSearchParams({ ...(regime ? { regime } : {}), ...(from ? { from } : {}), ...(to ? { to } : {}) });
    try {
      await downloadFile(`${base}.${fmt}?${qs}`, `${filename}.${fmt}`);
      setOpen(false);
    } catch (e) {
      setErr(await blobErrText(e, "Could not build the report."));
    } finally {
      setBusy("");
    }
  }

  return (
    <div ref={box} className="relative">
      <button onClick={() => setOpen((o) => !o)} className="btn" aria-haspopup="menu" aria-expanded={open}>
        <Download size={15} strokeWidth={2} /> {label} <ChevronDown size={14} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-full z-30 mt-1.5 w-64 rounded-xl border border-bd bg-paper p-3 shadow-drawer">
          <label className="text-label text-txt2">Regime
            <select value={regime} onChange={(e) => setRegime(e.target.value)} className={inputCls + " mt-1"} aria-label="Report regime">
              <option value="">All</option>
              {REGIMES.map((r) => <option key={r} value={r}>{REGIME_LABEL[r]}</option>)}
            </select>
          </label>
          {dates && (
            <div className="mt-2 grid grid-cols-2 gap-2">
              <label className="text-label text-txt2">Received from
                <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} className={inputCls + " mt-1"} /></label>
              <label className="text-label text-txt2">to
                <input type="date" value={to} onChange={(e) => setTo(e.target.value)} className={inputCls + " mt-1"} /></label>
            </div>
          )}
          <div className="mt-3 flex gap-2">
            <button onClick={() => go("csv")} disabled={!!busy} className="btn flex-1 justify-center">{busy === "csv" ? "…" : "CSV"}</button>
            <button onClick={() => go("pdf")} disabled={!!busy} className="btn flex-1 justify-center">{busy === "pdf" ? "…" : "PDF"}</button>
          </div>
          {err && <div className="mt-2 rounded-md bg-bad-bg px-2.5 py-1.5 text-caption text-bad">{err}</div>}
        </div>
      )}
    </div>
  );
}

export function usePolicies(enabled = true) {
  return useQuery({ queryKey: ["privacy", "policies"], enabled, queryFn: () => get<Policies>("/privacy/deadline-policies") });
}

/** Admins (privacy.approve) set each law's response window; BOTH is derived, never stored. */
export function DeadlinePoliciesModal({ onClose }: { onClose: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const pols = usePolicies();
  const [draft, setDraft] = useState<Record<string, Record<string, string>>>({});
  const [err, setErr] = useState("");
  const editable = can("privacy", "approve");
  const save = useMutation({
    mutationFn: async () => {
      for (const regime of ["GDPR", "DPDP"] as const) {
        const d = draft[regime];
        if (!d) continue;
        const p = pols.data![regime];
        await api.put(`/privacy/deadline-policies/${regime}`, {
          due_days: Number(d.due_days ?? p.due_days),
          max_extension_days: Number(d.max_extension_days ?? p.max_extension_days),
          reminder_days_before: Number(d.reminder_days_before ?? p.reminder_days_before),
        });
      }
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["privacy"] }); onClose(); },
    onError: (e) => setErr(errText(e)),
  });
  const val = (regime: "GDPR" | "DPDP", k: "due_days" | "max_extension_days" | "reminder_days_before") =>
    draft[regime]?.[k] ?? String(pols.data?.[regime][k] ?? "");
  const set = (regime: string, k: string, v: string) =>
    setDraft((d) => ({ ...d, [regime]: { ...(d[regime] ?? {}), [k]: v } }));

  return (
    <Modal open onClose={onClose} title="Response deadlines" size="lg">
      {!pols.data ? <div className="text-sm text-txt3">Loading…</div> : (
        <div className="flex flex-col gap-4">
          <p className="text-sm text-txt2">
            How long you have to answer a rights request under each law. Changing a deadline applies to requests logged
            afterwards; existing due dates stay as they were. These defaults are not legal advice: confirm them with your counsel.
          </p>
          <table className="w-full text-sm">
            <thead><tr className="text-left text-caption text-txt2">
              <th className="py-1.5">Regime</th><th>Respond within (days)</th><th>Max extension (days)</th><th>Remind (days before)</th>
            </tr></thead>
            <tbody>
              {(["GDPR", "DPDP"] as const).map((r) => (
                <tr key={r} className="border-t border-bd">
                  <td className="py-2 font-medium">{r}
                    <span className="block text-caption font-normal text-txt3">
                      default {pols.data.defaults[r].due_days} / {pols.data.defaults[r].max_extension_days}</span></td>
                  {(["due_days", "max_extension_days", "reminder_days_before"] as const).map((k) => (
                    <td key={k} className="pr-2">
                      <input type="number" min={0} disabled={!editable} aria-label={`${r} ${k.replace(/_/g, " ")}`}
                        value={val(r, k)} onChange={(e) => set(r, k, e.target.value)} className={inputCls} />
                    </td>
                  ))}
                </tr>
              ))}
              <tr className="border-t border-bd text-txt2">
                <td className="py-2 font-medium">GDPR + DPDP<span className="block text-caption font-normal text-txt3">the stricter of the two</span></td>
                <td>{pols.data.BOTH.due_days}</td><td>{pols.data.BOTH.max_extension_days}</td><td>{pols.data.BOTH.reminder_days_before}</td>
              </tr>
            </tbody>
          </table>
          <ErrorNote msg={err} />
          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="btn">{editable ? "Cancel" : "Close"}</button>
            {editable && <button onClick={() => save.mutate()} disabled={save.isPending || !Object.keys(draft).length}
              className="btn btn-primary">{save.isPending ? "Saving…" : "Save deadlines"}</button>}
          </div>
        </div>
      )}
    </Modal>
  );
}

/** Chips for a free list of categories; values come from an editable lookup list. */
export function ChipPicker({ kind, value, onChange, label }: { kind: string; value: string[]; onChange: (v: string[]) => void; label: string }) {
  const q = useQuery({
    queryKey: ["lookups", kind],
    queryFn: () => get<{ kinds: Record<string, { values: { id: string; value: string }[] }> }>(`/lookups?kind=${kind}`),
  });
  const options = (q.data?.kinds?.[kind]?.values ?? []).map((v) => v.value).filter((v) => !value.includes(v));
  return (
    <div className="mt-1">
      <div className="flex flex-wrap gap-1.5">
        {value.map((v) => (
          <span key={v} className="inline-flex items-center gap-1 rounded-full bg-canvas px-2 py-[2px] text-caption">
            {v}<button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}
              className="text-txt3 hover:text-bad">×</button>
          </span>
        ))}
      </div>
      <select value="" aria-label={label} onChange={(e) => e.target.value && onChange([...value, e.target.value])}
        className={inputCls + " mt-1"}>
        <option value="">Add…</option>
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </div>
  );
}
