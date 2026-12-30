import { useState } from "react";
import { Link } from "react-router-dom";
import { X } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../lib/api";
import { useCan } from "../lib/auth";

export type SupportingDoc = { id: string; title: string; document_type: string };

/**
 * #87: the documents that support one SoA clause — a network diagram for "network segregation",
 * say. Lives in its own file so the SoA page (shared with #86) carries a one-line hunk.
 */
export function SoaSupportingDocs({ fid, clauseId, docs, editable }:
  { fid: string; clauseId: string; docs: SupportingDoc[]; editable: boolean }) {
  const qc = useQueryClient();
  const can = useCan();
  const [picking, setPicking] = useState(false);
  const [err, setErr] = useState("");
  const all = useQuery({
    queryKey: ["documents", "all-for-picker"], enabled: picking && can("documents", "view"),
    queryFn: () => get<SupportingDoc[]>("/documents"),
  });
  const change = useMutation({
    mutationFn: ({ docId, link }: { docId: string; link: boolean }) => link
      ? api.post(`/frameworks/${fid}/soa/clauses/${clauseId}/documents`, { document_id: docId })
      : api.delete(`/frameworks/${fid}/soa/clauses/${clauseId}/documents/${docId}`),
    onSuccess: (_r, { docId }) => {
      setErr(""); setPicking(false);
      qc.invalidateQueries({ queryKey: ["soa", fid] });
      qc.invalidateQueries({ queryKey: ["document-links", docId] });
    },
    onError: (e: any) => setErr(errText(e, "Could not change the link.")),
  });
  if (!docs.length && !editable) return null;
  const linked = new Set(docs.map((d) => d.id));
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1" data-testid="soa-supporting-docs">
      {docs.map((d) => (
        <span key={d.id} className="inline-flex items-center gap-1 rounded border border-bd bg-canvas px-1.5 py-0.5 text-caption">
          <Link to={`/documents/${d.id}`} className="hover:text-accent">{d.title}</Link>
          {editable && <button aria-label={`Unlink ${d.title}`} onClick={() => change.mutate({ docId: d.id, link: false })}
            className="text-txt3 hover:text-bad"><X size={11} /></button>}
        </span>))}
      {editable && (picking
        ? <select autoFocus aria-label="Supporting document" defaultValue=""
            onBlur={() => setPicking(false)}
            onChange={(e) => e.target.value && change.mutate({ docId: e.target.value, link: true })}
            className="rounded border border-bd px-1 py-0.5 text-caption">
            <option value="">{all.isLoading ? "Loading…" : "Pick a document…"}</option>
            {(all.data ?? []).filter((d) => !linked.has(d.id)).map((d) =>
              <option key={d.id} value={d.id}>{d.title}</option>)}
          </select>
        : <button onClick={() => setPicking(true)} className="text-caption text-txt3 hover:text-accent">+ document</button>)}
      {err && <span role="alert" className="text-caption text-bad">{err}</span>}
    </div>
  );
}
