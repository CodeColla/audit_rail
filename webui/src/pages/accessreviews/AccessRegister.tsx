import { useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Download, FileText, Pencil, Plus, Rocket, Trash2, Upload } from "lucide-react";
import { api, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { useDebounced } from "../../lib/useDebounced";
import { Card, cn, Drawer, Empty, inputCls, Loading, Modal, PageHead, Pill, Table, Td } from "../../lib/ui";
import { fmtDay } from "../../lib/answerLibrary";
import { SectionTabs } from "../../components/SectionTabs";
import { ACCESS_TABS } from "../../components/nav";
import { LookupSelect, OwnerSelect } from "../registers/Registers";
import AccessRegisterImport, { LaunchReviewModal } from "./AccessRegisterImport";
import {
  ACCESS_TYPE_LABEL, Application, AUTH_LABEL, CRITICALITY_TONE, EVENT_LABEL, Grant, GrantDetail,
  GRANT_STATUS_LABEL, GRANT_STATUS_TONE, GrantStatus, MFA_LABEL, PRIVILEGE_LABEL,
} from "./registerShared";

// #85 — the standing register of who has access to which application, beside Access reviews.

type Summary = { applications: number; active_grants: number; pending_revoke: number; privileged: number;
                 unmatched: number; expired: number; reviews_overdue: number; leavers: number };
type PersonRow = { person_id: string; full_name: string; inactive: boolean; applications: number;
                   live_grants: number; privileged: number; pending_revoke: number };
type View = "apps" | "people" | "leavers";

const VIEWS: { key: View; label: string }[] = [
  { key: "apps", label: "By application" },
  { key: "people", label: "By person" },
  { key: "leavers", label: "Leavers" },
];

function Stat({ label, value, tone, testid }: { label: string; value: number | string; tone?: string; testid: string }) {
  return (
    <div className="card p-4" data-testid={testid}>
      <div className="eyebrow">{label}</div>
      <div className={cn("mt-2 text-[26px] font-semibold leading-none tnum", tone)}>{value}</div>
    </div>
  );
}

function useRegisterRefresh() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ["access-register"] });
}

function reportUrl(fmt: "csv" | "pdf", q: Record<string, string>) {
  const p = new URLSearchParams(q).toString();
  return `/access-register/report.${fmt}${p ? `?${p}` : ""}`;
}

function ReportButtons({ q, name }: { q: Record<string, string>; name: string }) {
  return (
    <div className="flex gap-2">
      <button className="btn" data-testid="reg-report-csv"
        onClick={() => downloadFile(reportUrl("csv", q), `${name}.csv`)}><Download size={15} /> CSV</button>
      <button className="btn" data-testid="reg-report-pdf"
        onClick={() => downloadFile(reportUrl("pdf", q), `${name}.pdf`)}><FileText size={15} /> PDF</button>
    </div>
  );
}

export default function AccessRegister() {
  const { appId } = useParams();
  const nav = useNavigate();
  const can = useCan();
  const canAdd = can("access_register", "add");
  const canLaunch = can("access_reviews", "add") && can("access_reviews", "edit");
  const [view, setView] = useState<View>("apps");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [creating, setCreating] = useState(false);
  const [launching, setLaunching] = useState(false);

  const summary = useQuery({ queryKey: ["access-register", "summary"],
    queryFn: () => get<Summary>("/access-register/summary") });
  const s = summary.data;

  return (
    <>
      <SectionTabs label="Access" tabs={ACCESS_TABS} />
      <PageHead eyebrow="Organisation" title="Access register"
        lead="Who has access to which application, kept current between reviews. Launch an access review from it, and revoke decisions flow back here."
        action={(canAdd || canLaunch) ? (
          <div className="flex gap-2">
            {canLaunch && (
              <button className="btn" data-testid="reg-launch" onClick={() => setLaunching(true)}>
                <Rocket size={15} /> Launch review</button>
            )}
            {canAdd && (
              <button className="btn btn-primary" data-testid="reg-new-app" onClick={() => setCreating(true)}>
                <Plus size={16} strokeWidth={2.4} /> New application</button>
            )}
          </div>
        ) : undefined} />

      {s && (
        <div className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7" data-testid="reg-summary">
          <Stat label="Applications" value={s.applications} testid="reg-stat-apps" />
          <Stat label="Active access" value={s.active_grants} testid="reg-stat-active" />
          <Stat label="Privileged" value={s.privileged} tone={s.privileged ? "text-warn" : undefined} testid="reg-stat-privileged" />
          <Stat label="Pending revoke" value={s.pending_revoke} tone={s.pending_revoke ? "text-warn" : undefined} testid="reg-stat-pending" />
          <Stat label="No matching person" value={s.unmatched} tone={s.unmatched ? "text-bad" : undefined} testid="reg-stat-unmatched" />
          <Stat label="Leavers with access" value={s.leavers} tone={s.leavers ? "text-bad" : undefined} testid="reg-stat-leavers" />
          <Stat label="Reviews overdue" value={s.reviews_overdue} tone={s.reviews_overdue ? "text-bad" : undefined} testid="reg-stat-overdue" />
        </div>
      )}

      <div className="mb-3 flex flex-wrap items-center gap-2">
        {VIEWS.map((v) => (
          <button key={v.key} onClick={() => setView(v.key)} data-testid={`reg-view-${v.key}`}
            className={cn("rounded-full border px-3 py-1.5 text-label font-medium",
              view === v.key ? "border-accent bg-[rgba(249,115,22,0.09)] text-ink" : "border-bd bg-paper text-txt2")}>
            {v.label}{v.key === "leavers" && s ? <span className="ml-1 text-txt3 tnum">{s.leavers}</span> : null}
          </button>
        ))}
        {view === "apps" && (
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search applications…"
            aria-label="Search applications" className={cn(inputCls, "ml-auto w-56")} />
        )}
        {view !== "apps" && <div className="ml-auto"><ReportButtons q={{}} name="access-register" /></div>}
      </div>

      {view === "apps" && <ApplicationsView q={dq} onOpen={(id) => nav(`/access-register/apps/${id}`)} />}
      {view === "people" && <PeopleView />}
      {view === "leavers" && <LeaversView />}

      {appId && <ApplicationDrawer id={appId} onClose={() => nav("/access-register")} />}
      {creating && <ApplicationModal onClose={() => setCreating(false)}
        onSaved={(id) => { setCreating(false); nav(`/access-register/apps/${id}`); }} />}
      {launching && <LaunchReviewModal onClose={() => setLaunching(false)} />}
    </>
  );
}

function ApplicationsView({ q, onOpen }: { q: string; onOpen: (id: string) => void }) {
  const apps = useQuery({
    queryKey: ["access-register", "applications", "list", q],
    queryFn: () => get<Application[]>(`/access-register/applications${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ""}`),
    placeholderData: keepPreviousData,
  });
  if (apps.isLoading) return <Loading />;
  const rows = apps.data ?? [];
  if (rows.length === 0) return <Empty>{q ? "No application matches." : "No applications in the register yet."}</Empty>;
  return (
    <Table head={["Application", "Criticality", "Owners", "Access", "Last review", ""]}>
      {rows.map((a) => (
        <tr key={a.id} data-testid="reg-app-row" data-name={a.name} className="cursor-pointer hover:bg-canvas"
          onClick={() => onOpen(a.id)}>
          <Td className="max-w-[280px]">
            <div className="font-medium">{a.name}</div>
            <div className="text-caption text-txt3">
              {[a.category, a.auth_method ? AUTH_LABEL[a.auth_method] : null].filter(Boolean).join(" · ") || "—"}</div>
          </Td>
          <Td><Pill tone={CRITICALITY_TONE[a.criticality]}>{a.criticality.toLowerCase()}</Pill>
            {a.status === "RETIRED" && <span className="ml-1"><Pill tone="na">retired</Pill></span>}</Td>
          <Td className="text-caption text-txt2">
            <div>{a.business_owner_name ?? "—"}</div>
            {a.technical_owner_name && <div className="text-txt3">{a.technical_owner_name} (technical)</div>}
          </Td>
          <Td className="text-caption tnum" >
            <span className="font-semibold" data-testid="reg-app-active">{a.counts.active}</span> active
            {a.counts.privileged > 0 && <span className="text-warn"> · {a.counts.privileged} privileged</span>}
            {a.counts.pending_revoke > 0 && <span className="text-warn"> · {a.counts.pending_revoke} pending revoke</span>}
            {a.counts.unmatched > 0 && <span className="text-bad"> · {a.counts.unmatched} unmatched</span>}
            {a.counts.expired > 0 && <span className="text-bad"> · {a.counts.expired} expired</span>}
          </Td>
          <Td className="whitespace-nowrap text-caption">
            {a.last_review ? fmtDay(a.last_review) : "Never"}
            {a.review_due && (
              <div className={a.review_overdue ? "font-semibold text-bad" : "text-txt3"}>
                {a.review_overdue ? "Overdue since " : "Due "}{fmtDay(a.review_due)}</div>
            )}
          </Td>
          <Td className="text-right text-label text-accent">Open</Td>
        </tr>
      ))}
    </Table>
  );
}

function PeopleView() {
  const people = useQuery({ queryKey: ["access-register", "people"],
    queryFn: () => get<{ people: PersonRow[]; unmatched: number }>("/access-register/people") });
  if (people.isLoading) return <Loading />;
  const d = people.data;
  if (!d || (d.people.length === 0 && d.unmatched === 0)) return <Empty>Nobody holds access in the register yet.</Empty>;
  return (
    <>
      {d.unmatched > 0 && (
        <div className="card mb-3 px-4 py-2.5 text-label text-bad" data-testid="reg-people-unmatched">
          {d.unmatched} live account(s) are not matched to anyone in People. Open the application to link them.
        </div>
      )}
      <Table head={["Person", "Applications", "Live access", ""]}>
        {d.people.map((p) => (
          <tr key={p.person_id} data-testid="reg-person-row" data-name={p.full_name}>
            <Td>
              <div className="font-medium">{p.full_name}</div>
              {p.inactive && <Pill tone="bad">left / inactive</Pill>}
            </Td>
            <Td className="tnum">{p.applications}</Td>
            <Td className="text-caption tnum">{p.live_grants}
              {p.privileged > 0 && <span className="text-warn"> · {p.privileged} privileged</span>}
              {p.pending_revoke > 0 && <span className="text-warn"> · {p.pending_revoke} pending revoke</span>}</Td>
            <Td className="text-right">
              <Link className="text-label font-medium text-accent hover:underline" to={`/access-register/people/${p.person_id}`}
                data-testid="reg-person-open">View access</Link></Td>
          </tr>
        ))}
      </Table>
    </>
  );
}

function LeaversView() {
  const rows = useQuery({ queryKey: ["access-register", "leavers"], queryFn: () => get<Grant[]>("/access-register/leavers") });
  const [open, setOpen] = useState<string | null>(null);
  if (rows.isLoading) return <Loading />;
  const list = rows.data ?? [];
  if (list.length === 0) return <Empty>No leaver still holds access. Inactive people and people past their contract end show here.</Empty>;
  return (
    <>
      <GrantTable grants={list} showApp showPerson onOpen={setOpen} testid="reg-leaver-row" />
      {open && <GrantModal id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

function GrantTable({ grants, showApp, showPerson = true, onOpen, testid = "reg-grant-row" }: {
  grants: Grant[]; showApp?: boolean; showPerson?: boolean; onOpen: (id: string) => void; testid?: string;
}) {
  const head = [showApp ? "Application" : null, "Account", showPerson ? "Person" : null, "Role / privilege",
                "MFA", "Last login", "Expires", "Status"].filter((x): x is string => !!x);
  return (
    <Table head={head}>
      {grants.map((g) => (
        <tr key={g.id} data-testid={testid} data-account={g.account_name} data-status={g.status}
          className="cursor-pointer hover:bg-canvas" onClick={() => onOpen(g.id)}>
          {showApp && <Td className="font-medium">{g.application_name}</Td>}
          <Td className="max-w-[240px]">
            <div className="break-all font-medium">{g.account_name}</div>
            {g.email && g.email !== g.account_name && <div className="break-all text-caption text-txt3">{g.email}</div>}
            {g.access_type !== "USER" && <div className="text-caption text-txt3">{ACCESS_TYPE_LABEL[g.access_type]}</div>}
          </Td>
          {showPerson && (
            <Td className="text-caption">
              {g.person_name ? <span className={g.person_inactive ? "font-semibold text-bad" : "text-txt2"}>
                {g.person_name}{g.person_inactive ? " (left)" : ""}</span>
                : <span className="text-bad">No matching person</span>}
            </Td>
          )}
          <Td className="max-w-[220px] text-caption">
            <div className="text-txt2">{g.role ?? "—"}</div>
            {g.privileged && <Pill tone="warn">{PRIVILEGE_LABEL[g.privilege_level] === "Standard" ? "Privileged role" : PRIVILEGE_LABEL[g.privilege_level]}</Pill>}
          </Td>
          <Td><Pill tone={g.mfa_status === "ENABLED" ? "ok" : g.mfa_status === "DISABLED" ? "bad" : "na"}>{MFA_LABEL[g.mfa_status]}</Pill></Td>
          <Td className="whitespace-nowrap tnum text-caption">{g.last_login ? fmtDay(g.last_login) : "—"}</Td>
          <Td className={cn("whitespace-nowrap tnum text-caption", g.expired && "font-semibold text-bad")}>
            {g.expires_at ? fmtDay(g.expires_at) : "—"}{g.expired && " (expired)"}</Td>
          <Td data-testid="reg-grant-status"><Pill tone={GRANT_STATUS_TONE[g.status]}>{GRANT_STATUS_LABEL[g.status]}</Pill>
            {g.revoked_at && <div className="mt-0.5 text-caption text-txt3">{fmtDay(g.revoked_at)}</div>}</Td>
        </tr>
      ))}
    </Table>
  );
}

function ApplicationDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const canAdd = can("access_register", "add");
  const canEdit = can("access_register", "edit");
  const canDelete = can("access_register", "delete");
  const canLaunch = can("access_reviews", "add") && can("access_reviews", "edit");
  const refresh = useRegisterRefresh();
  const [status, setStatus] = useState<GrantStatus | "">("");
  const [editing, setEditing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [adding, setAdding] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [err, setErr] = useState("");
  const app = useQuery({ queryKey: ["access-register", "applications", id],
    queryFn: () => get<Application>(`/access-register/applications/${id}`) });
  const grants = useQuery({
    queryKey: ["access-register", "applications", id, "grants", status],
    queryFn: () => get<Grant[]>(`/access-register/applications/${id}/grants${status ? `?status=${status}` : ""}`),
    placeholderData: keepPreviousData,
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/access-register/applications/${id}`),
    onSuccess: () => { refresh(); onClose(); },
    onError: (e) => setErr(errText(e, "Could not delete this application.")),
  });
  if (app.isLoading) return <Drawer open onClose={onClose} title="Loading…"><Loading /></Drawer>;
  if (!app.data) return <Drawer open onClose={onClose} title="Not found"><Empty>This application could not be found.</Empty></Drawer>;
  const a = app.data;
  const active = a.status === "ACTIVE";
  return (
    <Drawer open onClose={onClose} sub={`APPLICATION · ${a.criticality}`} title={a.name}>
      <div className="flex flex-wrap gap-2" data-testid="reg-app-drawer">
        {canEdit && <button className="btn" data-testid="reg-edit-app" onClick={() => setEditing(true)}><Pencil size={14} /> Edit</button>}
        {canAdd && active && <button className="btn" data-testid="reg-add-grant" onClick={() => setAdding(true)}><Plus size={14} /> Add access</button>}
        {canAdd && active && <button className="btn" data-testid="reg-import" onClick={() => setImporting(true)}><Upload size={14} /> Import accounts</button>}
        {canLaunch && active && a.counts.active > 0 && (
          <button className="btn" data-testid="reg-app-launch" onClick={() => setLaunching(true)}><Rocket size={14} /> Review</button>)}
        {canDelete && (
          <button aria-label="Delete application" data-testid="reg-delete-app"
            className="grid h-9 w-9 place-items-center rounded-md border border-bd text-txt2 hover:bg-canvas"
            onClick={() => { if (window.confirm(`Delete ${a.name}? Only an application with no access records can be deleted.`)) remove.mutate(); }}>
            <Trash2 size={14} /></button>
        )}
      </div>
      {notice && <div role="status" data-testid="reg-notice" className="text-label text-ok">{notice}</div>}
      {err && <div role="alert" className="text-label text-bad">{err}</div>}
      <Card>
        <div className="eyebrow mb-2">Details</div>
        {([["Category", a.category], ["Status", a.status === "ACTIVE" ? "Active" : "Retired"],
           ["Sign-in", a.auth_method ? AUTH_LABEL[a.auth_method] : null],
           ["Business owner", a.business_owner_name], ["Technical owner", a.technical_owner_name],
           ["Asset", a.asset_name], ["Vendor", a.third_party_name],
           ["Privileged roles", a.privileged_roles.join(", ")],
           ["Review every", a.review_frequency_months ? `${a.review_frequency_months} months` : null],
           ["Last review", a.last_review ? fmtDay(a.last_review) : "Never"],
           ["Next review", a.review_due ? `${fmtDay(a.review_due)}${a.review_overdue ? " (overdue)" : ""}` : null],
        ] as [string, string | null][]).map(([k, v]) => (
          <div key={k} className="flex gap-3 py-1 text-sm">
            <span className="w-32 shrink-0 text-txt3">{k}</span>
            <span className={cn("font-medium", k === "Next review" && a.review_overdue && "text-bad")}>{v || "—"}</span>
          </div>
        ))}
        {a.description && <p className="mt-2 text-sm text-txt2">{a.description}</p>}
      </Card>
      <div className="flex flex-wrap items-center gap-2">
        <select className={cn(inputCls, "w-auto")} value={status} aria-label="Filter by status"
          onChange={(e) => setStatus(e.target.value as GrantStatus | "")}>
          <option value="">All statuses</option>
          {(Object.keys(GRANT_STATUS_LABEL) as GrantStatus[]).map((s) => <option key={s} value={s}>{GRANT_STATUS_LABEL[s]}</option>)}
        </select>
        <div className="ml-auto"><ReportButtons q={{ application_id: a.id }} name={`access-${a.name}`} /></div>
      </div>
      {grants.isLoading ? <Loading /> : (grants.data ?? []).length === 0
        ? <Empty>No access recorded{status ? " with this status" : ""}.</Empty>
        : <GrantTable grants={grants.data ?? []} onOpen={setOpen} />}

      {editing && <ApplicationModal app={a} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); refresh(); }} />}
      {adding && <GrantFormModal applicationId={a.id} onClose={() => setAdding(false)}
        onSaved={() => { setAdding(false); refresh(); setNotice("Access added."); }} />}
      {importing && <AccessRegisterImport app={a} canEdit={canEdit} onClose={() => setImporting(false)}
        onDone={(r) => {
          setImporting(false); refresh();
          setNotice(`Imported: ${r.created} new, ${r.updated} changed, ${r.unchanged} unchanged` +
            (r.marked_pending_revoke ? `, ${r.marked_pending_revoke} marked pending revoke.` : "."));
        }} />}
      {launching && <LaunchReviewModal preselect={[a.id]} onClose={() => setLaunching(false)} />}
      {open && <GrantModal id={open} onClose={() => setOpen(null)} />}
    </Drawer>
  );
}

const CRITICALITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

function ApplicationModal({ app, onClose, onSaved }: {
  app?: Application; onClose: () => void; onSaved: (id: string) => void;
}) {
  const [f, setF] = useState({
    name: app?.name ?? "", description: app?.description ?? "", category: app?.category ?? "",
    business_owner_person_id: app?.business_owner_person_id ?? "", technical_owner_person_id: app?.technical_owner_person_id ?? "",
    criticality: app?.criticality ?? "MEDIUM", auth_method: app?.auth_method ?? "",
    privileged_roles: (app?.privileged_roles ?? []).join(", "), status: app?.status ?? "ACTIVE",
    review_frequency_months: app?.review_frequency_months ? String(app.review_frequency_months) : "",
    last_reviewed_at: app?.last_reviewed_at?.slice(0, 10) ?? "",
  });
  const [err, setErr] = useState("");
  const set = (k: keyof typeof f) => (v: string) => setF((x) => ({ ...x, [k]: v }));
  const save = useMutation({
    mutationFn: async () => {
      const body = {
        name: f.name.trim(), description: f.description.trim() || null, category: f.category || null,
        business_owner_person_id: f.business_owner_person_id || null,
        technical_owner_person_id: f.technical_owner_person_id || null,
        criticality: f.criticality, auth_method: f.auth_method || null,
        privileged_roles: f.privileged_roles.split(",").map((r) => r.trim()).filter(Boolean),
        status: f.status,
        review_frequency_months: f.review_frequency_months ? Number(f.review_frequency_months) : null,
        last_reviewed_at: f.last_reviewed_at || null,
      };
      if (app) { await api.patch(`/access-register/applications/${app.id}`, body); return app.id; }
      return (await api.post<{ id: string }>("/access-register/applications", body)).data.id;
    },
    onSuccess: onSaved,
    onError: (e) => setErr(errText(e, "Could not save this application.")),
  });
  return (
    <Modal open onClose={onClose} size="lg" title={app ? "Edit application" : "New application"}>
      <div className="grid gap-3 md:grid-cols-2">
        <label className="text-label font-medium md:col-span-2">Name
          <input className={cn(inputCls, "mt-1")} value={f.name} onChange={(e) => set("name")(e.target.value)}
            maxLength={200} aria-label="Application name" data-testid="reg-app-name" /></label>
        <label className="text-label font-medium">Category
          <LookupSelect kind="application_category" value={f.category} onChange={set("category")} /></label>
        <label className="text-label font-medium">Criticality
          <select className={cn(inputCls, "mt-1")} value={f.criticality} onChange={(e) => set("criticality")(e.target.value)}
            aria-label="Criticality">
            {CRITICALITIES.map((c) => <option key={c} value={c}>{c.charAt(0) + c.slice(1).toLowerCase()}</option>)}
          </select></label>
        <label className="text-label font-medium">Business owner
          <OwnerSelect value={f.business_owner_person_id} onChange={set("business_owner_person_id")} label="Business owner" /></label>
        <label className="text-label font-medium">Technical owner
          <OwnerSelect value={f.technical_owner_person_id} onChange={set("technical_owner_person_id")} label="Technical owner" /></label>
        <label className="text-label font-medium">Sign-in method
          <select className={cn(inputCls, "mt-1")} value={f.auth_method} onChange={(e) => set("auth_method")(e.target.value)}
            aria-label="Sign-in method">
            <option value="">— not set —</option>
            {Object.entries(AUTH_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select></label>
        <label className="text-label font-medium">Review every (months)
          <input type="number" min={1} max={60} className={cn(inputCls, "mt-1")} value={f.review_frequency_months}
            onChange={(e) => set("review_frequency_months")(e.target.value)} aria-label="Review frequency in months" /></label>
        <label className="text-label font-medium md:col-span-2">Privileged roles (comma separated)
          <input className={cn(inputCls, "mt-1")} value={f.privileged_roles} onChange={(e) => set("privileged_roles")(e.target.value)}
            placeholder="Administrator, Finance approver" aria-label="Privileged roles" /></label>
        <label className="text-label font-medium">Last reviewed outside Audit Rail
          <input type="date" className={cn(inputCls, "mt-1")} value={f.last_reviewed_at}
            onChange={(e) => set("last_reviewed_at")(e.target.value)} aria-label="Last reviewed" /></label>
        {app && (
          <label className="text-label font-medium">Status
            <select className={cn(inputCls, "mt-1")} value={f.status} onChange={(e) => set("status")(e.target.value)} aria-label="Status">
              <option value="ACTIVE">Active</option><option value="RETIRED">Retired</option>
            </select></label>
        )}
        <label className="text-label font-medium md:col-span-2">Description
          <textarea className={cn(inputCls, "mt-1")} rows={2} value={f.description} maxLength={4000}
            onChange={(e) => set("description")(e.target.value)} aria-label="Description" /></label>
      </div>
      {err && <div role="alert" className="mt-3 text-label text-bad">{err}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-app-save"
          disabled={!f.name.trim() || save.isPending} onClick={() => save.mutate()}>Save</button>
      </div>
    </Modal>
  );
}

function GrantFormModal({ applicationId, grant, onClose, onSaved }: {
  applicationId: string; grant?: Grant; onClose: () => void; onSaved: () => void;
}) {
  const [f, setF] = useState({
    account_name: grant?.account_name ?? "", email: grant?.email ?? "", person_id: grant?.person_id ?? "",
    role: grant?.role ?? "", privilege_level: grant?.privilege_level ?? "STANDARD",
    access_type: grant?.access_type ?? "USER", mfa_status: grant?.mfa_status ?? "UNKNOWN",
    last_login: grant?.last_login?.slice(0, 10) ?? "", granted_at: grant?.granted_at?.slice(0, 10) ?? "",
    expires_at: grant?.expires_at?.slice(0, 10) ?? "", notes: grant?.notes ?? "",
  });
  const [err, setErr] = useState("");
  const set = (k: keyof typeof f) => (v: string) => setF((x) => ({ ...x, [k]: v }));
  const save = useMutation({
    mutationFn: () => {
      const body = {
        account_name: f.account_name.trim() || null, email: f.email.trim() || null, person_id: f.person_id || null,
        role: f.role.trim() || null, privilege_level: f.privilege_level, access_type: f.access_type,
        mfa_status: f.mfa_status, last_login: f.last_login || null, granted_at: f.granted_at || null,
        expires_at: f.expires_at || null, notes: f.notes.trim() || null,
      };
      return grant ? api.patch(`/access-register/grants/${grant.id}`, body)
        : api.post("/access-register/grants", { ...body, application_id: applicationId });
    },
    onSuccess: onSaved,
    onError: (e) => setErr(errText(e, "Could not save this access.")),
  });
  const sel = (k: "privilege_level" | "access_type" | "mfa_status", labels: Record<string, string>, aria: string) => (
    <select className={cn(inputCls, "mt-1")} value={f[k]} onChange={(e) => set(k)(e.target.value)} aria-label={aria}>
      {Object.entries(labels).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
  return (
    <Modal open onClose={onClose} size="lg" title={grant ? "Edit access" : "Add access"}>
      <div className="grid gap-3 md:grid-cols-2">
        <label className="text-label font-medium">Account name
          <input className={cn(inputCls, "mt-1")} value={f.account_name} onChange={(e) => set("account_name")(e.target.value)}
            maxLength={200} aria-label="Account name" data-testid="reg-grant-account" /></label>
        <label className="text-label font-medium">Email
          <input className={cn(inputCls, "mt-1")} value={f.email} onChange={(e) => set("email")(e.target.value)}
            maxLength={320} aria-label="Account email" /></label>
        <label className="text-label font-medium">Person (blank: match by email)
          <OwnerSelect value={f.person_id} onChange={set("person_id")} label="Person" /></label>
        <label className="text-label font-medium">Role
          <input className={cn(inputCls, "mt-1")} value={f.role} onChange={(e) => set("role")(e.target.value)}
            maxLength={200} aria-label="Role" /></label>
        <label className="text-label font-medium">Privilege{sel("privilege_level", PRIVILEGE_LABEL, "Privilege level")}</label>
        <label className="text-label font-medium">Account type{sel("access_type", ACCESS_TYPE_LABEL, "Account type")}</label>
        <label className="text-label font-medium">MFA{sel("mfa_status", MFA_LABEL, "MFA status")}</label>
        <label className="text-label font-medium">Last login
          <input type="date" className={cn(inputCls, "mt-1")} value={f.last_login} onChange={(e) => set("last_login")(e.target.value)} aria-label="Last login" /></label>
        <label className="text-label font-medium">Granted
          <input type="date" className={cn(inputCls, "mt-1")} value={f.granted_at} onChange={(e) => set("granted_at")(e.target.value)} aria-label="Granted on" /></label>
        <label className="text-label font-medium">Expires
          <input type="date" className={cn(inputCls, "mt-1")} value={f.expires_at} onChange={(e) => set("expires_at")(e.target.value)} aria-label="Expires on" /></label>
        <label className="text-label font-medium md:col-span-2">Notes
          <textarea className={cn(inputCls, "mt-1")} rows={2} value={f.notes} maxLength={2000}
            onChange={(e) => set("notes")(e.target.value)} aria-label="Notes" /></label>
      </div>
      {err && <div role="alert" className="mt-3 text-label text-bad">{err}</div>}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-grant-save"
          disabled={!(f.account_name.trim() || f.email.trim()) || save.isPending} onClick={() => save.mutate()}>Save</button>
      </div>
    </Modal>
  );
}

function eventText(e: GrantDetail["events"][number]): string {
  if (e.kind === "STATUS") return `${e.from_status ? GRANT_STATUS_LABEL[e.from_status as GrantStatus] : "—"} → ${GRANT_STATUS_LABEL[e.to_status as GrantStatus] ?? e.to_status}`;
  if (e.kind === "UPDATED") return Object.keys(e.field_changes ?? {}).join(", ");
  return "";
}

function GrantModal({ id, onClose }: { id: string; onClose: () => void }) {
  const can = useCan();
  const canEdit = can("access_register", "edit");
  const canReviews = can("access_reviews", "view");
  const refresh = useRegisterRefresh();
  const [editing, setEditing] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const g = useQuery({ queryKey: ["access-register", "grant", id], queryFn: () => get<GrantDetail>(`/access-register/grants/${id}`) });
  const setStatus = useMutation({
    mutationFn: (status: "ACTIVE" | "PENDING_REVOKE") => api.patch(`/access-register/grants/${id}`, { status, reason: reason.trim() || null }),
    onSuccess: () => { setErr(""); setReason(""); refresh(); },
    onError: (e) => setErr(errText(e, "Could not change the status.")),
  });
  const revoke = useMutation({
    mutationFn: () => api.post(`/access-register/grants/${id}/revoke`, { reason: reason.trim() }),
    onSuccess: () => { setErr(""); setReason(""); setRevoking(false); refresh(); },
    onError: (e) => setErr(errText(e, "Could not revoke this access.")),
  });
  if (!g.data) return <Modal open onClose={onClose} title="Access"><Loading /></Modal>;
  const d = g.data;
  return (
    <Modal open onClose={onClose} size="lg" title={`${d.account_name} · ${d.application_name ?? ""}`}>
      <div className="mb-3 flex flex-wrap items-center gap-2" data-testid="reg-grant-detail" data-status={d.status}>
        <Pill tone={GRANT_STATUS_TONE[d.status]}>{GRANT_STATUS_LABEL[d.status]}</Pill>
        {d.privileged && <Pill tone="warn">Privileged</Pill>}
        <Pill tone={d.mfa_status === "ENABLED" ? "ok" : d.mfa_status === "DISABLED" ? "bad" : "na"}>{MFA_LABEL[d.mfa_status]}</Pill>
        {d.expired && <Pill tone="bad">Expired</Pill>}
        <span className="text-caption text-txt3">source: {d.source.toLowerCase().replace("_", " ")}</span>
      </div>
      <div className="grid gap-x-4 text-sm md:grid-cols-2">
        {([["Person", d.person_name ? `${d.person_name}${d.person_inactive ? " (left)" : ""}` : "No matching person"],
           ["Email", d.email], ["Role", d.role], ["Privilege", PRIVILEGE_LABEL[d.privilege_level]],
           ["Account type", ACCESS_TYPE_LABEL[d.access_type]], ["Last login", d.last_login && fmtDay(d.last_login)],
           ["Granted", d.granted_at && fmtDay(d.granted_at)], ["Expires", d.expires_at && fmtDay(d.expires_at)],
           ["Revoked", d.revoked_at && fmtDay(d.revoked_at)]] as [string, string | null][]).map(([k, v]) => (
          <div key={k} className="flex gap-3 py-1"><span className="w-28 shrink-0 text-txt3">{k}</span><span className="font-medium">{v || "—"}</span></div>
        ))}
      </div>
      {d.notes && <p className="mt-2 text-sm text-txt2">{d.notes}</p>}

      {canEdit && d.status !== "REVOKED" && (
        <div className="mt-4 rounded-lg border border-bd p-3">
          <label className="text-label font-medium">Reason (kept in the history)
            <input className={cn(inputCls, "mt-1")} value={reason} onChange={(e) => setReason(e.target.value)}
              maxLength={2000} aria-label="Reason" data-testid="reg-reason" /></label>
          <div className="mt-2 flex flex-wrap gap-2">
            <button className="btn" data-testid="reg-edit-grant" onClick={() => setEditing(true)}><Pencil size={14} /> Edit</button>
            {d.status === "ACTIVE" && <button className="btn" data-testid="reg-mark-pending"
              disabled={setStatus.isPending} onClick={() => setStatus.mutate("PENDING_REVOKE")}>Mark pending revoke</button>}
            {d.status === "PENDING_REVOKE" && <button className="btn" data-testid="reg-mark-active"
              disabled={setStatus.isPending} onClick={() => setStatus.mutate("ACTIVE")}>Keep (back to active)</button>}
            {!revoking ? (
              <button className="btn text-bad" data-testid="reg-revoke" onClick={() => setRevoking(true)}>Revoked in the system…</button>
            ) : (
              <button className="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50" data-testid="reg-revoke-confirm"
                disabled={!reason.trim() || revoke.isPending} title={reason.trim() ? undefined : "Give a reason first"}
                onClick={() => revoke.mutate()}>Confirm revoked</button>
            )}
          </div>
          {revoking && <p className="mt-2 text-caption text-txt3">Confirm only once the access has been removed in {d.application_name}. This cannot be undone; re-granting is a new record.</p>}
        </div>
      )}
      {err && <div role="alert" className="mt-3 text-label text-bad">{err}</div>}

      {d.reviews.length > 0 && (
        <div className="mt-4">
          <div className="eyebrow mb-1.5">Access reviews</div>
          <ul className="space-y-1 text-label" data-testid="reg-grant-reviews">
            {d.reviews.map((r) => (
              <li key={r.entry_id}>
                {canReviews ? <Link className="font-medium text-accent hover:underline" to={`/access-reviews/${r.campaign_id}`}>{r.campaign_name}</Link>
                  : <span className="font-medium">{r.campaign_name}</span>}
                <span className="text-txt3"> · {r.decision.toLowerCase()}{r.decided_at ? ` ${fmtDay(r.decided_at)}` : ""}
                  {r.revocation_actioned_at ? ` · actioned ${fmtDay(r.revocation_actioned_at)}` : ""}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="mt-4">
        <div className="eyebrow mb-1.5">History</div>
        <ol className="space-y-1.5" data-testid="reg-grant-history">
          {d.events.map((e) => (
            <li key={e.id} className="text-label" data-testid="reg-event" data-kind={e.kind}>
              <Pill tone={e.kind === "STATUS" ? GRANT_STATUS_TONE[(e.to_status ?? "ACTIVE") as GrantStatus] : "na"}>{EVENT_LABEL[e.kind] ?? e.kind}</Pill>
              <span className="ml-2">{eventText(e)}</span>
              <span className="ml-2 text-txt3">{e.actor_name ?? (e.access_review_entry_id ? "access review" : "system")} · {e.created_at.slice(0, 16).replace("T", " ")} UTC</span>
              {e.reason && <div className="ml-1 mt-0.5 text-txt3">{e.reason}</div>}
            </li>
          ))}
        </ol>
      </div>
      {editing && <GrantFormModal applicationId={d.application_id} grant={d} onClose={() => setEditing(false)}
        onSaved={() => { setEditing(false); refresh(); }} />}
    </Modal>
  );
}

/** /access-register/people/:personId — every application one person can reach. */
export function PersonAccess() {
  const { personId = "" } = useParams();
  const [open, setOpen] = useState<string | null>(null);
  const [showRevoked, setShowRevoked] = useState(false);
  const q = useQuery({
    queryKey: ["access-register", "person", personId],
    queryFn: () => get<{ person: { id: string; full_name: string; email: string | null; inactive: boolean;
                                   state: string; contract_end_date: string | null };
                         applications: number; live_grants: number; grants: Grant[] }>(
      `/access-register/people/${personId}/grants`),
  });
  if (q.isLoading) return <Loading />;
  if (!q.data) return <Empty>This person could not be found.</Empty>;
  const { person, grants } = q.data;
  const rows = showRevoked ? grants : grants.filter((g) => g.status !== "REVOKED");
  return (
    <>
      <SectionTabs label="Access" tabs={ACCESS_TABS} />
      <PageHead eyebrow="Access register" title={person.full_name}
        lead={`${q.data.applications} application(s) · ${q.data.live_grants} live account(s)`}
        action={<ReportButtons q={{ person_id: person.id, ...(showRevoked ? { include_revoked: "true" } : {}) }}
          name={`access-${person.full_name}`} />} />
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <Link to="/access-register" className="text-label text-accent hover:underline">← Access register</Link>
        {person.inactive && <span data-testid="reg-person-left"><Pill tone="bad">Left / inactive: every live account below should be revoked</Pill></span>}
        <label className="ml-auto flex items-center gap-2 text-label">
          <input type="checkbox" checked={showRevoked} onChange={(e) => setShowRevoked(e.target.checked)} data-testid="reg-show-revoked" />
          Show revoked</label>
      </div>
      {rows.length === 0 ? <Empty>No access recorded for {person.full_name}.</Empty>
        : <GrantTable grants={rows} showApp showPerson={false} onOpen={setOpen} />}
      {open && <GrantModal id={open} onClose={() => setOpen(null)} />}
    </>
  );
}
