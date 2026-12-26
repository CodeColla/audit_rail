import { useLocation, useNavigate } from "react-router-dom";
import { cn } from "../../../lib/ui";

/** #35: the Third parties module's own tabs. Each is a real route, so a tab is deep-linkable. */
const TABS = [
  { id: "vendors", label: "Vendors", path: "/third-parties" },
  { id: "assessments", label: "Assessments", path: "/third-parties/assessments" },
  { id: "templates", label: "Questionnaire templates", path: "/third-parties/templates" },
] as const;

export type VendorTab = (typeof TABS)[number]["id"];

export function vendorTabFor(pathname: string): VendorTab {
  if (pathname.startsWith("/third-parties/assessments") || pathname.startsWith("/third-parties/questionnaires"))
    return "assessments";
  if (pathname.startsWith("/third-parties/templates")) return "templates";
  return "vendors";
}

export function VendorTabs() {
  const { pathname } = useLocation();
  const nav = useNavigate();
  const tab = vendorTabFor(pathname);
  return (
    <div role="tablist" className="mb-5 flex gap-1 border-b border-bd">
      {TABS.map((t) => (
        <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => nav(t.path)}
          className={cn("-mb-px border-b-2 px-3.5 py-2.5 text-sm font-medium",
            tab === t.id ? "border-accent text-ink" : "border-transparent text-txt2")}>
          {t.label}</button>))}
    </div>
  );
}
