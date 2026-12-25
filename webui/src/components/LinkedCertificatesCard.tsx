import { Link } from "react-router-dom";
import { BadgeCheck } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { get } from "../lib/api";
import { useCan } from "../lib/auth";
import { Card, Pill } from "../lib/ui";
import { BADGE_LABEL, BADGE_TONE, Certificate, KIND_LABEL, fmtDate } from "../lib/certificates";

/**
 * The certificates and licences that support one asset or data item (#68), read through the
 * list's own `asset_id` / `data_item_id` filter so the badge is the API's. Renders nothing
 * without `certificates.view`: the asset drawer is readable with `assets.view` alone.
 */
export function LinkedCertificatesCard({ assetId, dataItemId }: { assetId?: string; dataItemId?: string }) {
  const can = useCan();
  const allowed = can("certificates", "view");
  const param = assetId ? `asset_id=${encodeURIComponent(assetId)}`
    : dataItemId ? `data_item_id=${encodeURIComponent(dataItemId)}` : "";
  const q = useQuery({
    queryKey: ["certificates", "linked", param],
    queryFn: () => get<Certificate[]>(`/certificates?${param}`),
    enabled: allowed && !!param,
  });
  if (!allowed || !param) return null;
  const rows = q.data ?? [];
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <div className="eyebrow">Certificates & licences · {rows.length}</div>
        <Link to="/certificates" className="text-label text-txt3 hover:text-accent">Open register</Link>
      </div>
      {q.isLoading ? <p className="text-label text-txt3">Loading…</p>
        : rows.length === 0 ? <p className="text-label text-txt3">Nothing linked yet.</p> : (
        <div className="flex flex-col">
          {rows.map((c) => (
            <Link key={c.id} to={`/certificates/view/${c.id}`}
              className="flex items-center gap-2 border-t border-bd py-1.5 text-label first:border-t-0 hover:text-accent">
              <BadgeCheck size={14} strokeWidth={1.8} className="shrink-0 text-txt3" />
              <span className="min-w-0 flex-1 truncate font-medium">{c.name}</span>
              <span className="shrink-0 text-caption text-txt3">{KIND_LABEL[c.kind]} · {fmtDate(c.expiry_date)}</span>
              <Pill tone={BADGE_TONE[c.badge]}>{BADGE_LABEL[c.badge]}</Pill>
            </Link>))}
        </div>)}
    </Card>
  );
}
