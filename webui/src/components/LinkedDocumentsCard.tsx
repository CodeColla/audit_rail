import { useState } from "react";
import { Link } from "react-router-dom";
import { FileText, Network, X } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../lib/api";
import { useCan } from "../lib/auth";
import { Card, inputCls } from "../lib/ui";

type Doc = { id: string; title: string; document_type: string };

/**
 * #87: the documents that describe one asset — typically the network diagram it sits on. Read
 * through the documents list's own `asset_id` filter. Renders nothing without `documents.view`
 * (the asset drawer is readable with `assets.view` alone); linking needs `assets.edit`.
 */
export function LinkedDocumentsCard({ assetId }: { assetId: string }) {
  const can = useCan();
  const qc = useQueryClient();
  const allowed = can("documents", "view");
  const canEdit = can("assets", "edit");
  const [adding, setAdding] = useState("");
  const [err, setErr] = useState("");
  const key = ["documents", "by-asset", assetId];
  const linked = useQuery({
    queryKey: key, enabled: allowed,
    queryFn: () => get<Doc[]>(`/documents?asset_id=${encodeURIComponent(assetId)}`),
  });
  const all = useQuery({
    queryKey: ["documents", "all-for-picker"], enabled: allowed && canEdit,
    queryFn: () => get<Doc[]>("/documents"),
  });
  const change = useMutation({
    mutationFn: ({ docId, link }: { docId: string; link: boolean }) =>
      link ? api.put(`/documents/${docId}/assets/${assetId}`)
           : api.delete(`/documents/${docId}/assets/${assetId}`),
    onSuccess: (_r, { docId }) => {
      setErr(""); setAdding("");
      qc.invalidateQueries({ queryKey: key });
      qc.invalidateQueries({ queryKey: ["document-links", docId] });
    },
    onError: (e: any) => setErr(errText(e, "Could not change the link.")),
  });
  if (!allowed) return null;
  const rows = linked.data ?? [];
  const ids = new Set(rows.map((d) => d.id));
  // Diagrams first: "which diagram is this switch on?" is the question this card answers.
  const choices = (all.data ?? []).filter((d) => !ids.has(d.id))
    .sort((a, b) => Number(b.document_type === "DIAGRAM") - Number(a.document_type === "DIAGRAM"));
  return (
    <Card>
      <div className="mb-2 eyebrow">Documents & diagrams · {rows.length}</div>
      {linked.isLoading ? <p className="text-label text-txt3">Loading…</p>
        : rows.length === 0 ? <p className="text-label text-txt3">Nothing linked yet.</p> : (
        <div className="flex flex-col">
          {rows.map((d) => (
            <div key={d.id} className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0">
              {d.document_type === "DIAGRAM"
                ? <Network size={14} strokeWidth={1.8} className="shrink-0 text-txt3" />
                : <FileText size={14} strokeWidth={1.8} className="shrink-0 text-txt3" />}
              <Link to={`/documents/${d.id}`} className="min-w-0 flex-1 truncate font-medium hover:text-accent">{d.title}</Link>
              <span className="shrink-0 text-caption capitalize text-txt3">{d.document_type.toLowerCase()}</span>
              {canEdit && (
                <button aria-label={`Unlink ${d.title}`} onClick={() => change.mutate({ docId: d.id, link: false })}
                  className="shrink-0 text-txt3 hover:text-bad"><X size={14} /></button>)}
            </div>))}
        </div>)}
      {canEdit && (
        <div className="mt-2 flex gap-2">
          <select value={adding} onChange={(e) => setAdding(e.target.value)} aria-label="Link a document"
            className={inputCls + " min-w-0 flex-1 py-1"}>
            <option value="">Link a document…</option>
            {choices.map((d) => <option key={d.id} value={d.id}>{d.title} ({d.document_type.toLowerCase()})</option>)}
          </select>
          <button disabled={!adding || change.isPending} onClick={() => change.mutate({ docId: adding, link: true })}
            className="btn py-1 disabled:opacity-50">Link</button>
        </div>)}
      {err && <p role="alert" className="mt-1 text-caption text-bad">{err}</p>}
    </Card>
  );
}
