import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertTriangle, Plug, RefreshCw } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../../lib/api";
import { useCan } from "../../../lib/auth";
import { Card, Empty, Loading, PageHead, Pill, Table, Td, cn } from "../../../lib/ui";
import { ConnectModal } from "./ConnectModal";
import { BundledCardActions, EnableBundledModal } from "./BundledSetup";
import {
  CATEGORY_LABEL, STATUS_TONE, relative, titleCase,
  type Category, type Connector, type ConnectorTypeDef,
} from "./types";

/** A logo without shipping third-party artwork: the type's initial in a tile. */
export function TypeMark({ name, size = "md" }: { name: string; size?: "sm" | "md" }) {
  return (
    <span className={cn("grid shrink-0 place-items-center rounded-md border border-bd bg-canvas font-semibold text-txt2",
      size === "sm" ? "h-6 w-6 text-caption" : "h-9 w-9 text-body")}>
      {name.replace(/^[^A-Za-z0-9]+/, "").charAt(0).toUpperCase() || <Plug size={14} />}
    </span>
  );
}

export function useConnectorTypes() {
  return useQuery({
    queryKey: ["connectors", "types"],
    queryFn: () => get<ConnectorTypeDef[]>("/connectors/types?include_unavailable=true"),
    staleTime: 60_000,
  });
}

function ConnectedRow({ c, canEdit, canDelete, onError }: {
  c: Connector; canEdit: boolean; canDelete: boolean; onError: (msg: string) => void;
}) {
  const qc = useQueryClient();
  const [menu, setMenu] = useState(false);
  const done = () => qc.invalidateQueries({ queryKey: ["connectors"] });
  const fail = (fallback: string) => (e: any) => onError(errText(e, fallback));
  const test = useMutation({
    mutationFn: () => api.post(`/connectors/${c.id}/test`),
    onSuccess: (r) => { onError(r.data.ok ? "" : `${c.name}: ${r.data.message}`); done(); },
    onError: fail("Could not test the connection."),
  });
  const sync = useMutation({
    mutationFn: () => api.post(`/connectors/${c.id}/sync`),
    onSuccess: () => { onError(""); done(); },
    onError: fail("Could not start a sync."),
  });
  const auto = useMutation({
    mutationFn: (v: boolean) => api.patch(`/connectors/${c.id}`, { auto_sync: v }),
    onSuccess: done, onError: fail("Could not change auto-sync."),
  });
  const disconnect = useMutation({
    mutationFn: () => api.delete(`/connectors/${c.id}`),
    onSuccess: () => { setMenu(false); done(); },
    onError: fail("Could not disconnect."),
  });
  const gone = c.status === "DISCONNECTED";
  const runnable = !gone && c.status !== "DISABLED";

  return (
    <tr className="hover:bg-canvas" data-testid={`connector-row-${c.name}`}>
      <Td>
        <Link to={`/admin/integrations/${c.id}`} className="font-medium hover:text-accent">{c.name}</Link>
        {!c.verify_tls && (
          <span title="Certificate verification is off" className="ml-1.5 inline-flex align-middle text-bad">
            <AlertTriangle size={13} /></span>)}
      </Td>
      <Td><span className="flex items-center gap-2"><TypeMark name={c.type_display_name} size="sm" />{c.type_display_name}</span></Td>
      <Td><Pill tone={c.mode === "BUNDLED" ? "info" : "na"}>{titleCase(c.mode)}</Pill></Td>
      <Td><Pill tone={STATUS_TONE[c.status]}>{titleCase(c.status)}</Pill></Td>
      <Td className="text-txt2">
        {c.running ? <span className="inline-flex items-center gap-1.5 text-info"><RefreshCw size={13} className="animate-spin" /> Syncing…</span>
          : c.last_sync ? (
            <span title={c.last_sync.summary ?? ""} data-testid="last-sync">
              {relative(c.last_sync.finished_at ?? c.last_sync.started_at)} ·{" "}
              <span className={cn(c.last_sync.status === "FAILED" ? "text-bad" : c.last_sync.status === "PARTIAL" ? "text-warn" : "text-ok")}>
                {titleCase(c.last_sync.status)}</span>
            </span>) : "Never"}
      </Td>
      <Td className="text-txt2">{runnable && c.auto_sync ? relative(c.next_sync_at) : "—"}</Td>
      <Td>
        <input type="checkbox" aria-label={`Auto-sync ${c.name}`} checked={c.auto_sync}
          disabled={!canEdit || gone || auto.isPending} onChange={(e) => auto.mutate(e.target.checked)} />
      </Td>
      <Td>
        <span className="flex items-center justify-end gap-1.5">
          {canEdit && runnable && (
            <>
              <button onClick={() => test.mutate()} disabled={test.isPending || c.running}
                className="rounded-md border border-bd px-2 py-1 text-label text-txt2 hover:border-hair disabled:opacity-50">
                {test.isPending ? "Testing…" : "Test"}</button>
              <button onClick={() => sync.mutate()} disabled={sync.isPending || c.running}
                className="rounded-md border border-bd px-2 py-1 text-label text-txt2 hover:border-hair disabled:opacity-50">
                Sync now</button>
            </>
          )}
          {canDelete && !gone && (
            <span className="relative">
              <button aria-label={`More actions for ${c.name}`} onClick={() => setMenu((m) => !m)}
                className="rounded-md border border-bd px-2 py-1 text-label text-txt2">⋯</button>
              {menu && (
                <span className="absolute right-0 top-full z-20 mt-1 w-40 rounded-md border border-bd bg-paper shadow-drawer">
                  <button onClick={() => {
                    if (confirm(`Disconnect "${c.name}"?\n\nIts stored credentials are deleted and it stops syncing. ` +
                      "Everything it already collected — evidence, history, objects — is kept.")) disconnect.mutate();
                  }} className="block w-full px-3 py-2 text-left text-label text-bad hover:bg-canvas">Disconnect</button>
                </span>)}
            </span>
          )}
        </span>
      </Td>
    </tr>
  );
}

export default function Integrations() {
  const can = useCan();
  const nav = useNavigate();
  const canAdd = can("connectors", "add");
  const canEdit = can("connectors", "edit");
  const canDelete = can("connectors", "delete");
  const [connecting, setConnecting] = useState<ConnectorTypeDef | null>(null);
  const [enabling, setEnabling] = useState<ConnectorTypeDef | null>(null);
  const [rowErr, setRowErr] = useState("");
  const types = useConnectorTypes();
  const list = useQuery({
    queryKey: ["connectors", "list"], queryFn: () => get<Connector[]>("/connectors"),
    refetchInterval: (q) => ((q.state.data ?? []).some((c) => c.running) ? 3000 : false),
  });
  if (list.isLoading || types.isLoading) return <Loading />;
  const connected = list.data ?? [];
  const groups = (Object.keys(CATEGORY_LABEL) as Category[])
    .map((cat) => ({ cat, items: (types.data ?? []).filter((t) => t.category === cat) }))
    .filter((g) => g.items.length);

  return (
    <>
      <PageHead eyebrow="Administration" title="Integrations"
        lead="Connect the tools where your proof lives. AuditRail collects through their APIs; you never need their consoles." />

      <div className="eyebrow mb-2">Connected</div>
      {rowErr && <div className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{rowErr}</div>}
      {connected.length === 0 ? (
        <Empty>No connections yet.{canAdd ? " Pick a tool below to connect it." : " An administrator can connect one."}</Empty>
      ) : (
        <Table head={["Name", "Type", "Mode", "Status", "Last sync", "Next sync", "Auto-sync", ""]}>
          {connected.map((c) => (
            <ConnectedRow key={c.id} c={c} canEdit={canEdit} canDelete={canDelete} onError={setRowErr} />
          ))}
        </Table>
      )}

      <div className="eyebrow mb-2 mt-8">Available</div>
      {groups.map((g) => (
        <section key={g.cat} className="mb-6">
          <h2 className="mb-2 text-sm font-semibold text-txt2">{CATEGORY_LABEL[g.cat]}</h2>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {g.items.map((t) => (
              <Card key={t.key} className={cn("flex flex-col gap-2", !t.available && "opacity-70")}>
                <div className="flex items-center gap-2.5">
                  <TypeMark name={t.display_name} />
                  <div className="font-semibold">{t.display_name}</div>
                </div>
                <p className="text-label text-txt2">{t.description}</p>
                {t.evidence_keys.length > 0 && (
                  <ul className="list-disc pl-4 text-caption text-txt3">
                    {t.evidence_keys.map((k) => <li key={k.key}>{k.title}</li>)}
                  </ul>)}
                <div className="mt-auto pt-1">
                  {t.available && t.bundled_setup_path ? (
                    <BundledCardActions type={t} connected={connected} canAdd={canAdd}
                      onEnable={() => setEnabling(t)}
                      // The Connect form only ever does EXTERNAL here; BUNDLED is paired above.
                      onConnectExternal={() => setConnecting({ ...t, modes: ["EXTERNAL"] })} />
                  ) : !t.available ? (
                    <span className="text-caption text-txt3">
                      {t.category === "BUNDLED_TOOL" ? "Requires the agent profile" : "Not available on this server"}
                      {t.requires_setting ? ` (${t.requires_setting})` : ""}</span>
                  ) : canAdd ? (
                    <button onClick={() => setConnecting(t)} className="btn btn-primary py-1.5">Connect</button>
                  ) : null}
                </div>
              </Card>
            ))}
          </div>
        </section>
      ))}

      {enabling && <EnableBundledModal type={enabling} onClose={() => setEnabling(null)} />}
      {connecting && (
        <ConnectModal type={connecting} onClose={() => setConnecting(null)}
          onSaved={(c) => { setConnecting(null); nav(`/admin/integrations/${c.id}`); }} />
      )}
    </>
  );
}
