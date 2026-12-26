import { Link, useLocation } from "react-router-dom";
import { useCan } from "../lib/auth";
import { cn } from "../lib/ui";
import { isTabActive, type SectionTab } from "./nav";

/**
 * A tab bar over sibling pages that keep their own routes (#80: Settings, Audits). A tab shows only
 * when its own module is viewable, so folding pages together grants and hides nothing.
 * `data-section-tabs` is what spec 81's reachability crawl follows.
 */
export function SectionTabs({ label, tabs }: { label: string; tabs: SectionTab[] }) {
  const can = useCan();
  const { pathname } = useLocation();
  const shown = tabs.filter((t) => can(t.module, "view"));
  // One tab is just the page itself; a bar with a single entry is noise.
  if (shown.length < 2) return null;
  return (
    <div role="tablist" aria-label={label} data-section-tabs className="mb-4 flex gap-1 border-b border-bd">
      {shown.map((t) => {
        const active = isTabActive(t, pathname);
        return (
          <Link key={t.to} to={t.to} role="tab" aria-selected={active} aria-current={active ? "page" : undefined}
            className={cn("-mb-px border-b-2 px-3 py-2 text-sm",
              active ? "border-accent font-semibold text-ink" : "border-transparent text-txt2 hover:text-ink")}>
            {t.label}
          </Link>
        );
      })}
    </div>
  );
}
