import {
  LayoutGrid, ClipboardCheck, Diamond, FileText, FolderCheck, CalendarClock, BarChart3, Users,
  Boxes, Flame, Database, Truck, Siren, GraduationCap, UserCheck, BadgeCheck, Server, ShieldAlert,
  ListChecks, FlaskConical, type LucideIcon,
} from "lucide-react";
import { Crosshair } from "lucide-react"; // 1.6.0 #86: own line, so the shared import above stays untouched

/**
 * The sidebar (#80), as data, so the Shell, the section tab bars and the specs share one definition.
 *
 * An entry is visible when the user can view ANY of its `modules`. That is what keeps every entry
 * point of 1.4.0 alive for custom roles now that Answer library and the four admin screens are
 * tabs: a role holding only `answer_library.view` still gets "Audits", pointed at the one tab it
 * can open. No permission key changed; spec 81 proves the reachable pages per role are identical.
 */

export type Can = (module: string, action: string) => boolean;

export type NavItem = {
  to: string | ((can: Can) => string);
  label: string;
  icon: LucideIcon;
  modules: string[];
  /** Extra path prefixes that light this entry up (its own target always does). */
  activePrefixes?: string[];
  /** Match the target path exactly, never its sub-paths. */
  end?: boolean;
  badge?: string;
};

export type NavGroup = { id: string; section: string; collapsible: boolean; items: NavItem[] };

export type SectionTab = { to: string; label: string; module: string; end?: boolean };

/** Settings: the four admin screens, unchanged routes, each behind its own permission. */
export const SETTINGS_TABS: SectionTab[] = [
  { to: "/admin", label: "General", module: "users", end: true },
  { to: "/roles", label: "Roles", module: "roles" },
  { to: "/admin/api-tokens", label: "API tokens", module: "org" },
  { to: "/admin/trust", label: "Trust page", module: "trust_center" },
];

/** `/answer-library` stays canonical: `/audits/:id` would capture `/audits/answer-library`. */
export const AUDITS_TABS: SectionTab[] = [
  { to: "/audits", label: "Audits", module: "audits" },
  { to: "/answer-library", label: "Answer library", module: "answer_library" },
];
// [1.6.0 #85 ACCESS_TABS]
/** #85: the standing access register sits beside the periodic reviews, each behind its own module. */
export const ACCESS_TABS: SectionTab[] = [
  { to: "/access-reviews", label: "Access reviews", module: "access_reviews" },
  { to: "/access-register", label: "Access register", module: "access_register" },
];

export function firstPermitted(tabs: SectionTab[], can: Can): string | null {
  return tabs.find((t) => can(t.module, "view"))?.to ?? null;
}

// Obligations is deliberately absent: hidden, not deleted, and still permissioned.
export const NAV: NavGroup[] = [
  { id: "overview", section: "Overview", collapsible: false, items: [
    { to: "/", label: "Dashboard", icon: LayoutGrid, end: true, modules: ["dashboard"] },
    { to: "/reports", label: "Reports", icon: BarChart3, modules: ["reports"] },
  ]},
  { id: "compliance", section: "Compliance", collapsible: true, items: [
    { to: (can) => firstPermitted(AUDITS_TABS, can) ?? "/audits", label: "Audits", icon: ClipboardCheck,
      modules: ["audits", "answer_library"], activePrefixes: ["/audits", "/answer-library", "/mappings"] },
    { to: "/controls", label: "Controls", icon: Diamond, modules: ["controls"], activePrefixes: ["/frameworks"] },
    { to: "/control-tests", label: "Control tests", icon: FlaskConical, modules: ["control_tests"] },
    { to: "/evidence", label: "Evidence", icon: FolderCheck, modules: ["evidence"] },
    // #69: every finding in the organisation, gated by audits like the rest of audit work.
    { to: "/findings", label: "Findings", icon: ListChecks, modules: ["audits"] },
    { to: "/documents", label: "Documents", icon: FileText, modules: ["documents"] },
  ]},
  { id: "governance", section: "Governance & Risk", collapsible: true, items: [
    { to: "/risks", label: "Risks", icon: Flame, modules: ["risks"] },
    { to: "/third-parties", label: "Third parties", icon: Truck, modules: ["third_parties"] },
    // `privacy` arrives with #34; until then can() is simply false for it.
    { to: (can) => (can("data", "view") ? "/data" : "/data/processing"), label: "Data inventory",
      icon: Database, modules: ["data", "privacy"], activePrefixes: ["/data"] },
    { to: "/incidents", label: "Incidents", icon: Siren, modules: ["incidents"] },
    { to: "/tasks", label: "Tasks & Calendar", icon: CalendarClock, modules: ["tasks"] }, // [1.6.0 #91 label]
    // [1.6.0 #86 item]
    { to: "/scope", label: "Scope & SoA profile", icon: Crosshair, modules: ["soa"] },
  ]},
  { id: "security", section: "Security & Infrastructure", collapsible: true, items: [
    { to: "/assets", label: "Assets", icon: Boxes, modules: ["assets"] },
    { to: "/servers", label: "Servers", icon: Server, modules: ["servers"] },
    { to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert, modules: ["vulnerabilities"] },
    { to: "/certificates", label: "Certificates & licences", icon: BadgeCheck, modules: ["certificates"] },
  ]},
  { id: "people", section: "People & Access", collapsible: true, items: [
    { to: "/people", label: "People", icon: Users, modules: ["people"] },
    // #31: also shown without training.view to anyone linked to a person, for My training.
    { to: "/training", label: "Training", icon: GraduationCap, modules: ["training"] },
    { to: (can) => firstPermitted(ACCESS_TABS, can) ?? "/access-reviews", label: "Access reviews", icon: UserCheck,
      modules: ["access_reviews", "access_register"], activePrefixes: ["/access-reviews", "/access-register"] }, // [1.6.0 #85 any-of]
  ]},
];

export function navTarget(item: NavItem, can: Can): string {
  return typeof item.to === "function" ? item.to(can) : item.to;
}

export function isVisible(item: NavItem, can: Can): boolean {
  return item.modules.some((m) => can(m, "view"));
}

/** Segment-wise, so `/data` does not light up on `/dashboard`. */
export function underPath(pathname: string, prefix: string, end = false): boolean {
  if (end || prefix === "/") return pathname === prefix;
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

export function isItemActive(item: NavItem, pathname: string, can: Can): boolean {
  return [navTarget(item, can), ...(item.activePrefixes ?? [])].some((p) => underPath(pathname, p, item.end));
}

export function isTabActive(tab: SectionTab, pathname: string): boolean {
  return underPath(pathname, tab.to, tab.end);
}

/** The group holding the current page, which the sidebar forces open. */
export function activeGroupId(pathname: string, can: Can): string | null {
  return NAV.find((g) => g.items.some((i) => isItemActive(i, pathname, can)))?.id ?? null;
}
