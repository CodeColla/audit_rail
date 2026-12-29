import { ReactNode, useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { ChevronDown, KeyRound, LogOut, Plug, Settings, type LucideIcon } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { get } from "../lib/api";
import { Avatar, OrgLogo } from "./Avatar";
import { GlobalSearch } from "./GlobalSearch";
import { NotificationBell } from "./NotificationBell";
import { useAuth, useCan } from "../lib/auth";
import { cn } from "../lib/ui";
import { PoweredBy, Wordmark } from "./Brand";
import {
  activeGroupId, firstPermitted, isItemActive, isTabActive, isVisible, NAV, navTarget, SETTINGS_TABS,
  underPath, type NavGroup, type NavItem,
} from "./nav";

const NAV_OPEN_KEY = "ar.nav.open";

/** The groups this browser left open, or null before the user has ever folded one. */
function readOpenGroups(): Set<string> | null {
  try {
    const v = JSON.parse(localStorage.getItem(NAV_OPEN_KEY) ?? "null");
    if (Array.isArray(v)) return new Set(v.filter((x): x is string => typeof x === "string"));
  } catch { /* a corrupt value falls back to the default */ }
  return null;
}

const TITLES: Record<string, string> = {
  "/": "Dashboard", "/people": "People", "/audits": "Audits", "/answer-library": "Answer library", "/controls": "Controls", "/frameworks": "Controls", "/training": "Training", "/access-reviews": "Access reviews",
  "/risks": "Risks", "/assets": "Assets", "/data": "Data inventory",
  "/certificates": "Certificates & licences", "/servers": "Servers",
  "/vulnerabilities": "Vulnerabilities", "/findings": "Findings", "/control-tests": "Control tests",
  "/third-parties": "Third parties", "/incidents": "Incidents",
  "/documents": "Documents", "/roles": "Roles", "/admin/api-tokens": "API tokens",
  "/admin/trust": "Trust page", "/admin/integrations": "Integrations",
  "/account/password": "Account",
  "/evidence": "Evidence", "/tasks": "Tasks", "/reports": "Reports", "/admin": "Admin",
  "/settings": "Settings",
  // [1.6.0 #85]
  "/access-register": "Access register",
  // [1.6.0 #86]
  "/scope": "Scope & SoA profile", "/onboarding": "Set up your ISMS scope",
};

/** Longest matching prefix, so `/risks/view/:id` still reads "Risks" instead of blank. */
function titleFor(pathname: string): string {
  if (TITLES[pathname]) return TITLES[pathname];
  const hit = Object.keys(TITLES)
    .filter((k) => k !== "/" && pathname.startsWith(k))
    .sort((a, b) => b.length - a.length)[0];
  return hit ? TITLES[hit] : "";
}

/**
 * The organisation this session is scoped to, and — for anyone who belongs to more than one
 * — a way to move between them. Switching re-issues the token for the chosen org, which is
 * all that's needed: every query in the app already scopes by the token's tenant.
 */
function OrgSwitcher() {
  const { user, switchOrg } = useAuth();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const orgs = user?.organisations ?? [];
  const current = orgs.find((o) => o.tenant_id === user?.tenant_id);
  const name = current?.name ?? "Your organisation";

  async function pick(tenantId: string) {
    if (tenantId === user?.tenant_id) return setOpen(false);
    setBusy(true);
    try {
      await switchOrg(tenantId);
      window.location.assign("/");     // hard reload so every cached query refetches
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative mx-1 mb-4">
      <button
        onClick={() => orgs.length > 1 && setOpen((o) => !o)}
        disabled={busy}
        aria-label="Organisation"
        className={cn("flex w-full items-center gap-2.5 rounded-md border border-bd bg-canvas px-2.5 py-2.5 text-left",
          orgs.length > 1 && "hover:border-accent")}>
        {/* P6: a real uploaded mark when the organisation has one, its initials otherwise.
            The stray `|| "KI"` this replaced hardcoded the FIRST customer's initials as the
            fallback for every organisation in the product. */}
        <OrgLogo name={name} size="sm" />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-label font-semibold leading-tight">{name}</span>
          <span className="block text-micro text-txt3">
            {orgs.length > 1 ? `${orgs.length} organisations · switch` : "Compliance workspace"}
          </span>
        </span>
        {orgs.length > 1 && <span className="shrink-0 text-micro text-txt3">▾</span>}
      </button>
      {open && (
        <div className="absolute left-0 right-0 top-full z-40 mt-1 overflow-hidden rounded-md border border-bd bg-paper shadow-drawer">
          {orgs.map((o) => (
            <button key={o.tenant_id} onClick={() => pick(o.tenant_id)}
              className={cn("flex w-full items-center justify-between px-3 py-2 text-left text-label hover:bg-canvas",
                o.tenant_id === user?.tenant_id && "font-semibold text-ink")}>
              <span className="truncate">{o.name}</span>
              {o.tenant_id === user?.tenant_id && (
                <span className="ml-2 shrink-0 text-micro capitalize text-txt3">{user?.role_label ?? o.role}</span>)}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * The account menu (P6).
 *
 * Replaces a bare sign-out button wedged into the bottom of the sidebar. Two reasons that was
 * wrong for a product: signing out was the ONLY thing you could do with your own account from
 * anywhere in the app — Change password existed as a route with no link to it — and the
 * bottom-left corner is where nobody looks for their profile.
 */
function AccountMenu() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, []);

  return (
    <div ref={box} className="relative shrink-0">
      <button onClick={() => setOpen((o) => !o)} aria-label="Account"
        aria-expanded={open} aria-haspopup="menu"
        className="flex items-center gap-2 rounded-full border border-bd bg-paper py-1 pl-1 pr-2.5 hover:border-hair">
        <Avatar name={user?.full_name} size="sm" />
        <span className="hidden text-label font-medium text-ink sm:block">{user?.full_name}</span>
      </button>
      {open && (
        <div role="menu"
          className="absolute right-0 top-full z-40 mt-1.5 w-60 overflow-hidden rounded-xl border border-bd bg-paper shadow-drawer">
          <div className="flex items-center gap-2.5 border-b border-bd px-3 py-3">
            <Avatar name={user?.full_name} size="md" />
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold">{user?.full_name}</div>
              <div className="truncate text-caption capitalize text-txt3" data-testid="role-label">{user?.role_label ?? user?.role}</div>
            </div>
          </div>
          <Link to="/account/password" onClick={() => setOpen(false)} role="menuitem"
            className="flex items-center gap-2.5 px-3 py-2.5 text-sm text-txt2 hover:bg-canvas hover:text-ink">
            <KeyRound size={15} strokeWidth={1.8} /> Change password
          </Link>
          <button onClick={logout} role="menuitem"
            className="flex w-full items-center gap-2.5 border-t border-bd px-3 py-2.5 text-left text-sm text-txt2 hover:bg-canvas hover:text-bad">
            <LogOut size={15} strokeWidth={1.8} /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}

const ROW = "relative flex items-center gap-3 rounded-md px-3 py-1.5 text-sm font-medium";

function NavRow({ to, label, icon: Icon, active, badge }:
  { to: string; label: string; icon: LucideIcon; active: boolean; badge?: string }) {
  return (
    <Link to={to} aria-current={active ? "page" : undefined}
      className={cn(ROW, active ? "bg-[rgba(249,115,22,0.09)] font-semibold text-ink" : "text-txt2 hover:bg-canvas hover:text-ink")}>
      {active && <span className="absolute -left-4 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r bg-accent" />}
      <Icon size={17} strokeWidth={1.7} className={active ? "text-accent" : "opacity-70"} />
      {label}
      {badge && (
        <span className="ml-auto rounded bg-accent px-1.5 py-px text-micro font-bold uppercase tracking-wide text-white">{badge}</span>
      )}
    </Link>
  );
}

/**
 * The grouped menu (#80). The group holding the current page is always open: a user who reached a
 * page by URL or from an in-page link still sees where they are. Everything else stays as the user
 * left it, remembered per browser.
 */
function SideNav({ visible }: { visible: (item: NavItem) => boolean }) {
  const can = useCan();
  const { pathname } = useLocation();
  const active = activeGroupId(pathname, can);
  const [stored, setStored] = useState(readOpenGroups);
  // First visit: only the first group the role can see (Compliance for nearly everyone), so the
  // whole sidebar, footer included, fits a 1280x720 laptop without scrolling.
  const firstGroup = NAV.find((g) => g.collapsible && g.items.some(visible))?.id;
  const open = stored ?? new Set(firstGroup ? [firstGroup] : []);
  // Collapsing the CURRENT group has to work too, but only until the next navigation reopens it.
  const [closedActive, setClosedActive] = useState<string | null>(null);
  const navRef = useRef<HTMLElement>(null);
  useEffect(() => setClosedActive(null), [pathname]);

  // Several open groups can outgrow a laptop screen; keep the current entry inside the list's own
  // scroll box. Done by hand because scrollIntoView would also scroll the page.
  useEffect(() => {
    const nav = navRef.current;
    const el = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (!nav || !el) return;
    const n = nav.getBoundingClientRect(), e = el.getBoundingClientRect();
    if (e.bottom > n.bottom) nav.scrollTop += Math.ceil(e.bottom - n.bottom) + 4;
    else if (e.top < n.top) nav.scrollTop -= Math.ceil(n.top - e.top) + 4;
  }, [pathname, stored]);

  const isOpen = (g: NavGroup) =>
    !g.collapsible || (g.id === active ? closedActive !== g.id : open.has(g.id));

  function toggle(g: NavGroup) {
    const wasOpen = isOpen(g);
    const next = new Set(open);
    if (wasOpen) next.delete(g.id); else next.add(g.id);
    if (g.id === active) setClosedActive(wasOpen ? g.id : null);
    setStored(next);
    try { localStorage.setItem(NAV_OPEN_KEY, JSON.stringify([...next])); } catch { /* private mode */ }
  }

  return (
    <nav ref={navRef} aria-label="Main" className="-mr-2 flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto pb-1 pr-2">
      {NAV.map((g) => {
        const items = g.items.filter(visible);
        if (!items.length) return null;
        const expanded = isOpen(g);
        const panel = `nav-group-${g.id}`;
        // Tighter tracking than the old 0.18em: "Security & Infrastructure" must stay on one line.
        const heading = "whitespace-nowrap pl-3 pr-1 text-micro font-semibold uppercase tracking-[0.1em] text-txt3";
        return (
          <div key={g.id} data-nav-group={g.id} className="flex flex-col gap-0.5">
            {g.collapsible ? (
              // "<Group> section", not the bare group name: Documents has its own "Compliance" button.
              <button type="button" onClick={() => toggle(g)} aria-expanded={expanded} aria-controls={panel}
                aria-label={`${g.section} section`}
                className={cn(heading, "flex w-full items-center justify-between rounded pb-1 pt-2.5 text-left hover:text-ink")}>
                {g.section}
                <ChevronDown size={13} strokeWidth={2} aria-hidden
                  className={cn("shrink-0 transition-transform", !expanded && "-rotate-90")} />
              </button>
            ) : (
              <div className={cn(heading, "pb-1 pt-0.5")}>{g.section}</div>
            )}
            {/* `hidden` alone loses to the `flex` utility, hence the class swap. */}
            <div id={panel} hidden={!expanded} className={cn("flex-col gap-0.5", expanded ? "flex" : "hidden")}>
              {items.map((n) => (
                <NavRow key={n.label} to={navTarget(n, can)} label={n.label} icon={n.icon} badge={n.badge}
                  active={isItemActive(n, pathname, can)} />
              ))}
            </div>
          </div>
        );
      })}
    </nav>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const can = useCan();
  const loc = useLocation();
  // Only asked when the role lacks training.view: then the menu entry exists for My training,
  // and only for someone whose login is linked to a person who can be assigned training.
  const trainingMe = useQuery({
    queryKey: ["training", "me"], queryFn: () => get<{ person: unknown }>("/training/me"),
    enabled: !!user && !can("training", "view"), staleTime: 60_000,
  });
  const visible = (item: NavItem) =>
    isVisible(item, can) || (item.modules.includes("training") && !!trainingMe.data?.person);
  const settingsTo = firstPermitted(SETTINGS_TABS, can);
  const title = titleFor(loc.pathname);
  const orgName = user?.organisations?.find((o) => o.tenant_id === user?.tenant_id)?.name
    ?? "Your organisation";

  return (
    <div className="grid min-h-screen grid-cols-[236px_1fr]">
      {/* sidebar (fully light) */}
      {/* The nav list scrolls INSIDE the sidebar, so the pinned footer can never fall below the
          fold, whatever the window height and however many groups are open. */}
      <aside className="sticky top-0 flex h-screen flex-col gap-1 overflow-hidden border-r border-bd bg-paper p-4">
        <div className="flex shrink-0 items-center px-2 pb-3 pt-1">
          {/* 16px, not the 20px the old "SR" used: the org switcher sits directly beneath,
              and in-app the identity that matters is the customer's, not ours. */}
          <Wordmark size="sm" />
        </div>
        <div className="shrink-0"><OrgSwitcher /></div>
        <SideNav visible={visible} />
        <div className="shrink-0 border-t border-bd pt-2">
          {/* [1.4.0 #36] Admins connect; Editors and Viewers can look but not change. */}
          {can("connectors", "view") && (
            <NavRow to="/admin/integrations" label="Integrations" icon={Plug}
              active={underPath(loc.pathname, "/admin/integrations")} />
          )}
          {/* #80: General (Masters), Roles, API tokens and Trust page, as tabs over their own
              routes. Matched per tab, not by prefix: "/admin" would also claim Integrations. */}
          {settingsTo && (
            <NavRow to={settingsTo} label="Settings" icon={Settings}
              active={SETTINGS_TABS.some((t) => isTabActive(t, loc.pathname))} />
          )}
          {/* Unconditional, so a role with neither link still gets a footer with something in
              it rather than a bare hairline. */}
          <PoweredBy className="px-3 pb-0.5 pt-2" />
        </div>
      </aside>

      {/* main */}
      <div className="flex min-w-0 flex-col">
        {/* P6. What this replaced: a grey mono crumb reading "ORG / Page" with the page name
            repeated directly beneath it in 20px — and then a THIRD time by the page's own
            PageHead. "Controls" appeared three times above the fold. The header now carries
            identity (whose workspace am I in, who am I signed in as); the page owns its title. */}
        <header className="sticky top-0 z-30 flex items-center gap-4 border-b border-bd bg-canvas/90 px-6 py-2.5 backdrop-blur">
          <OrgLogo name={orgName} size="md" />
          <div className="min-w-0">
            <div className="truncate text-body font-semibold leading-tight">{orgName}</div>
            {/* Still exposed for the specs and for orientation, just no longer shouting. */}
            <div data-testid="page-title" className="truncate text-caption text-txt3">{title}</div>
          </div>
          {/* P5-S6: this was a bare <input> with no value, no handler and no query — chrome
              that looked like a feature, and the first item in Sumit's Phase 5 feedback. */}
          <GlobalSearch />
          <NotificationBell />
          <AccountMenu />
        </header>
        <div className="mx-auto w-full max-w-[1220px] px-6 pb-16 pt-6">{children}</div>
      </div>
    </div>
  );
}
