import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { cn, PageHead } from "../../lib/ui";
import { DataTab } from "./Registers";
import ProcessingActivities from "./privacy/ProcessingActivities";
import Dpias from "./privacy/Dpias";
import DpiaDetail from "./privacy/DpiaDetail";
import RightsRequests from "./privacy/RightsRequests";

type TabId = "inventory" | "processing" | "dpias" | "requests";
const TABS: { id: TabId; label: string; path: string; module: string; lead: string }[] = [
  { id: "inventory", label: "Inventory", path: "/data", module: "data",
    lead: "The kinds of data you hold and how each is classified. Assets point at these, so a bank can see what sits where." },
  { id: "processing", label: "Processing activities", path: "/data/processing", module: "privacy",
    lead: "Your Record of Processing Activities (GDPR Art. 30 / DPDP): why you use personal data, on what basis, and who else sees it." },
  { id: "dpias", label: "DPIAs", path: "/data/dpias", module: "privacy",
    lead: "Impact assessments for high-risk processing and cross-border transfers, with a frozen, signed-off record of each decision." },
  { id: "requests", label: "Rights requests", path: "/data/requests", module: "privacy",
    lead: "Access, correction, erasure and other data-subject requests, each with its statutory deadline." },
];

function tabFor(pathname: string): TabId {
  const seg = pathname.split("/")[2] ?? "";
  return (["processing", "dpias", "requests"] as TabId[]).includes(seg as TabId) ? (seg as TabId) : "inventory";
}

/**
 * P4-S3: Data inventory is its own module. #34 adds the privacy registers as tabs beside it, each
 * its own route (/data/processing, /data/dpias, /data/requests) so links and notifications land on
 * the right one. The inventory table and drawer still live in Registers.tsx.
 */
export default function DataInventory() {
  const can = useCan();
  const nav = useNavigate();
  const { pathname } = useLocation();
  const visible = TABS.filter((t) => can(t.module, "view"));
  const tab = tabFor(pathname);
  const current = TABS.find((t) => t.id === tab)!;
  // Registers.tsx's inventory table reads this from the cache for its "Processing activities"
  // column; the query lives here because that table cannot add a hook where its column is built.
  useQuery({ queryKey: ["privacy", "data-item-usage"], enabled: tab === "inventory" && can("privacy", "view"),
    queryFn: () => get<Record<string, number>>("/privacy/data-item-usage") });

  if (!can(current.module, "view")) {
    if (visible.length) return <Navigate to={visible[0].path} replace />;
    return (
      <>
        <PageHead eyebrow="Program" title="Data inventory" />
        <div className="rounded-xl border border-dashed border-bd bg-paper p-10 text-center text-sm text-txt2">
          You don't have access to the data inventory or the privacy registers.
        </div>
      </>
    );
  }
  const detail = tab === "dpias" && pathname.split("/").length > 3;
  return (
    <>
      <PageHead eyebrow="Program" title={tab === "inventory" ? "Data inventory" : "Data privacy"} lead={detail ? undefined : current.lead} />
      {visible.length > 1 && (
        <div role="tablist" className="mb-5 flex gap-1 border-b border-bd">
          {visible.map((t) => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => nav(t.path)}
              className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
                tab === t.id ? "border-accent text-ink" : "border-transparent text-txt2")}>
              {t.label}
            </button>
          ))}
        </div>
      )}
      {tab === "inventory" && <DataTab />}
      {tab === "processing" && <ProcessingActivities />}
      {tab === "dpias" && (detail ? <DpiaDetail /> : <Dpias />)}
      {tab === "requests" && <RightsRequests />}
    </>
  );
}
