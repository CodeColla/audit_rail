import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Bell } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { useCan } from "../lib/auth";
import { cn } from "../lib/ui";
import { NotificationRow, notificationLink } from "../lib/notificationLinks";

const POLL_MS = 60_000;

/** "just now", "5 min ago", "3 h ago", "2 d ago", then the date. */
export function relativeTime(iso: string, now = Date.now()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 7 * 86_400) return `${Math.floor(s / 86_400)} d ago`;
  return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

/**
 * The in-app inbox (#68). Until 1.4.0 the API wrote notifications that nothing in the UI ever
 * read, so an owner of a People record with no login, or anyone not watching their email,
 * never heard about an overdue task.
 *
 * The poll asks for one unread row: the total comes from the `X-Unread-Count` header, so the
 * badge is right even past the list limit. The latest 20 are fetched only while open.
 */
export function NotificationBell() {
  const can = useCan();
  const nav = useNavigate();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const enabled = can("dashboard", "view");

  const count = useQuery({
    queryKey: ["notifications", "unread-count"],
    queryFn: () => api.get<NotificationRow[]>("/notifications", { params: { unread: true, limit: 1 } })
      .then((r) => Number(r.headers["x-unread-count"] ?? 0)),
    enabled, refetchInterval: POLL_MS, refetchOnWindowFocus: true,
  });
  const list = useQuery({
    queryKey: ["notifications", "latest"],
    queryFn: () => api.get<NotificationRow[]>("/notifications", { params: { limit: 20 } }).then((r) => r.data),
    enabled: enabled && open, refetchInterval: open ? POLL_MS : false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["notifications"] });
  const readOne = useMutation({ mutationFn: (id: string) => api.post(`/notifications/${id}/read`), onSuccess: refresh });
  const readAll = useMutation({ mutationFn: () => api.post("/notifications/read-all"), onSuccess: refresh });

  useEffect(() => {
    if (!open) return;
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
  }, [open]);

  if (!enabled) return null;
  const unread = count.data ?? 0;
  const rows = list.data ?? [];

  function pick(n: NotificationRow) {
    if (!n.read_at) readOne.mutate(n.id);
    const to = notificationLink(n);
    setOpen(false);
    if (to) nav(to);
  }

  return (
    <div ref={box} className="relative shrink-0">
      <button onClick={() => setOpen((o) => !o)} data-testid="notification-bell"
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
        aria-expanded={open} aria-haspopup="menu"
        className="relative grid h-9 w-9 place-items-center rounded-full border border-bd bg-paper text-txt2 hover:border-hair hover:text-ink">
        <Bell size={17} strokeWidth={1.8} />
        {unread > 0 && (
          <span data-testid="notification-count"
            className="absolute -right-1 -top-1 min-w-[18px] rounded-full bg-accent px-1 text-center text-micro font-bold leading-[18px] text-white">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>
      {open && (
        <div role="menu"
          className="absolute right-0 top-full z-40 mt-1.5 w-[22rem] overflow-hidden rounded-xl border border-bd bg-paper shadow-drawer">
          <div className="flex items-center justify-between border-b border-bd px-3.5 py-2.5">
            <div className="text-sm font-semibold">Notifications</div>
            <button onClick={() => readAll.mutate()} disabled={!unread || readAll.isPending}
              className="text-label text-accent hover:underline disabled:cursor-default disabled:text-txt3 disabled:no-underline">
              Mark all read</button>
          </div>
          <div className="max-h-[26rem] overflow-y-auto">
            {list.isLoading ? (
              <div className="px-3.5 py-6 text-center text-label text-txt3">Loading…</div>
            ) : rows.length === 0 ? (
              <div className="px-3.5 py-8 text-center text-label text-txt3">You're all caught up.</div>
            ) : rows.map((n) => (
              <button key={n.id} role="menuitem" onClick={() => pick(n)}
                className={cn("flex w-full gap-2.5 border-b border-bd px-3.5 py-2.5 text-left last:border-b-0 hover:bg-canvas",
                  !n.read_at && "bg-[rgba(249,115,22,0.04)]")}>
                <span className={cn("mt-1.5 h-2 w-2 shrink-0 rounded-full", n.read_at ? "bg-transparent" : "bg-accent")}
                  aria-label={n.read_at ? undefined : "unread"} />
                <span className="min-w-0 flex-1">
                  <span className={cn("block text-label leading-snug", n.read_at ? "text-txt2" : "font-semibold text-ink")}>
                    {n.title}</span>
                  {n.body && <span className="mt-0.5 line-clamp-2 block text-caption text-txt3">{n.body}</span>}
                  <span className="mt-0.5 block text-micro text-txt3" title={n.created_at}>{relativeTime(n.created_at)}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
