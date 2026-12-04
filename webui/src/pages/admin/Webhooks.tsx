import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card, Empty, inputCls, Loading, Modal, Pill, Table, Td } from "../../lib/ui";

/**
 * Outbound webhooks (#30). AuditRail calls a URL the organisation registers when a task,
 * document or evidence event happens. Admin-only: it sits behind the Organisation permission.
 */

type Endpoint = {
  id: string;
  url: string;
  description: string | null;
  event_types: string[];
  status: "ACTIVE" | "DISABLED";
  disabled_reason: string | null;
  consecutive_failures: number;
};

type Attempt = { attempt: number; response_status: number | null; error: string | null; attempted_at: string };
type Delivery = {
  id: string;
  event_type: string;
  status: "PENDING" | "DELIVERED" | "FAILED";
  attempts: number;
  last_error: string | null;
  created_at: string;
  attempt_log: Attempt[];
};

type Meta = {
  event_types: string[];
  retry_delays_seconds: number[];
  max_attempts: number;
  disable_after_consecutive_failures: number;
};

const toneFor = (status: string) => (status === "ACTIVE" ? "ok" : "bad");

function NewEndpoint({ meta, onClose, onCreated }: {
  meta: Meta; onClose: () => void; onCreated: (secret: string) => void;
}) {
  const [url, setUrl] = useState("");
  const [description, setDescription] = useState("");
  const [events, setEvents] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const create = useMutation({
    mutationFn: () => api.post("/webhooks", {
      url, description: description || null, event_types: events,
    }).then((r) => r.data),
    onSuccess: (data) => onCreated(data.signing_secret),
    onError: (e) => setErr(errText(e, "Could not create the endpoint.")),
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (events.length === 0) return setErr("Pick at least one event.");
    create.mutate();
  }

  return (
    <Modal open onClose={onClose} title="Add a webhook endpoint">
      <form onSubmit={submit} className="space-y-4" data-testid="webhook-new-form">
        <label className="block text-label text-txt2">URL
          <input className={inputCls + " mt-1 w-full"} value={url} placeholder="https://hooks.example.com/auditrail"
            onChange={(e) => setUrl(e.target.value)} data-testid="webhook-url" required />
        </label>
        <label className="block text-label text-txt2">Description (optional)
          <input className={inputCls + " mt-1 w-full"} value={description}
            onChange={(e) => setDescription(e.target.value)} data-testid="webhook-description" />
        </label>
        <fieldset>
          <legend className="mb-1 text-label text-txt2">Events</legend>
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
            {meta.event_types.map((ev) => (
              <label key={ev} className="flex items-center gap-2 text-label">
                <input type="checkbox" data-testid={`webhook-event-${ev}`} checked={events.includes(ev)}
                  onChange={(e) => setEvents((cur) => e.target.checked
                    ? [...cur, ev] : cur.filter((x) => x !== ev))} />
                <code className="text-txt2">{ev}</code>
              </label>
            ))}
          </div>
        </fieldset>
        {err && <div className="text-label text-bad" data-testid="webhook-error">{err}</div>}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={create.isPending} data-testid="webhook-create">
            {create.isPending ? "Creating…" : "Create endpoint"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function SecretOnce({ secret, onDone }: { secret: string; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Card className="mb-4 border border-amber-300 p-4" data-testid="webhook-secret-once">
      <div className="mb-2 font-medium">Copy this signing secret now</div>
      <p className="mb-2 text-label text-txt2">
        It is shown only once. Use it to verify the <code>X-AuditRail-Signature</code> header
        (HMAC-SHA256 of the raw request body, prefixed <code>sha256=</code>).
      </p>
      <div className="flex items-center gap-2">
        <code className="flex-1 break-all rounded bg-canvas px-2 py-1 text-label" data-testid="webhook-secret">{secret}</code>
        <button className="btn" onClick={() => { navigator.clipboard?.writeText(secret); setCopied(true); }}>
          {copied ? "Copied" : "Copy"}
        </button>
        <button className="btn-primary" onClick={onDone} data-testid="webhook-secret-done">I have copied it</button>
      </div>
    </Card>
  );
}

function DeliveryLog({ endpointId }: { endpointId: string }) {
  const { data, isLoading } = useQuery({
    queryKey: ["webhook-deliveries", endpointId],
    queryFn: () => get<{ deliveries: Delivery[] }>(`/webhooks/${endpointId}/deliveries`),
  });
  if (isLoading) return <Loading />;
  const rows = data?.deliveries ?? [];
  if (rows.length === 0) return <Empty>No deliveries yet. Send a test ping to check the URL.</Empty>;
  return (
    <div className="space-y-2" data-testid="webhook-deliveries">
      {rows.map((d) => (
        <div key={d.id} className="rounded border border-line p-2 text-label" data-testid="webhook-delivery-row">
          <div className="flex flex-wrap items-center gap-2">
            <code>{d.event_type}</code>
            <Pill tone={d.status === "DELIVERED" ? "ok" : d.status === "FAILED" ? "bad" : "warn"}>{d.status}</Pill>
            <span className="text-txt2">{d.attempts} of attempts · {d.created_at}</span>
          </div>
          {d.last_error && <div className="mt-1 text-bad">{d.last_error}</div>}
          <ul className="mt-1 text-txt2">
            {d.attempt_log.map((a) => (
              <li key={a.attempt}>
                Attempt {a.attempt} at {a.attempted_at}: {a.response_status ?? "no response"}
                {a.error ? ` — ${a.error}` : ""}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

export default function Webhooks() {
  const can = useCan();
  const canEdit = can("org", "edit");
  const canAdd = can("org", "add");
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [openLog, setOpenLog] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

  const list = useQuery({
    queryKey: ["webhooks"],
    queryFn: () => get<{ endpoints: Endpoint[] }>("/webhooks"),
  });
  const meta = useQuery({
    queryKey: ["webhook-meta"],
    queryFn: () => get<Meta>("/webhooks/event-types"),
  });

  const refresh = () => qc.invalidateQueries({ queryKey: ["webhooks"] });

  const patch = useMutation({
    mutationFn: ({ id, body }: { id: string; body: object }) =>
      api.patch(`/webhooks/${id}`, body).then((r) => r.data),
    onSuccess: () => { setNotice(""); refresh(); },
    onError: (e) => setNotice(errText(e, "Could not update the endpoint.")),
  });

  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/webhooks/${id}`),
    onSuccess: () => { setNotice(""); refresh(); },
    onError: (e) => setNotice(errText(e, "Could not delete the endpoint.")),
  });

  const ping = useMutation({
    mutationFn: (id: string) => api.post(`/webhooks/${id}/test`).then((r) => r.data),
    onSuccess: (r: { ok: boolean; response_status: number | null; error: string | null }, id) => {
      setNotice(r.ok ? `Test ping accepted (HTTP ${r.response_status}).`
        : `Test ping failed: ${r.error ?? `HTTP ${r.response_status}`}`);
      setOpenLog(id);
      qc.invalidateQueries({ queryKey: ["webhook-deliveries", id] });
    },
    onError: (e) => setNotice(errText(e, "Could not send the test ping.")),
  });

  if (list.isLoading || meta.isLoading) return <Loading />;
  const endpoints = list.data?.endpoints ?? [];

  return (
    <section className="mt-8" data-testid="webhooks-section">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div>
          <h2 className="text-title font-medium">Webhooks</h2>
          <p className="text-label text-txt2">
            AuditRail sends a signed JSON POST to these URLs when task, document or evidence events
            happen. A URL that fails {meta.data?.disable_after_consecutive_failures ?? 5} deliveries in
            a row is switched off automatically.
          </p>
        </div>
        {canAdd && (
          <button className="btn-primary" onClick={() => setAdding(true)} data-testid="webhook-add">
            Add endpoint
          </button>
        )}
      </div>

      {secret && <SecretOnce secret={secret} onDone={() => setSecret(null)} />}
      {notice && <div className="mb-3 text-label text-txt2" data-testid="webhook-notice">{notice}</div>}

      {endpoints.length === 0 ? (
        <Empty>No endpoints yet.</Empty>
      ) : (
        <Table head={["URL", "Events", "Status", "Failures in a row", ""]}>
          {endpoints.map((ep) => (
            <tr key={ep.id} data-testid="webhook-row">
              <Td>
                <div className="break-all">{ep.url}</div>
                {ep.description && <div className="text-label text-txt2">{ep.description}</div>}
              </Td>
              <Td>
                <div className="flex flex-wrap gap-1">
                  {ep.event_types.map((e) => <code key={e} className="text-label">{e}</code>)}
                </div>
              </Td>
              <Td>
                <Pill tone={toneFor(ep.status)}>{ep.status}</Pill>
                {ep.status === "DISABLED" && ep.disabled_reason && (
                  <div className="mt-1 text-label text-bad" data-testid="webhook-disabled-reason">
                    {ep.disabled_reason}
                  </div>
                )}
              </Td>
              <Td>{ep.consecutive_failures}</Td>
              <Td>
                <div className="flex flex-wrap justify-end gap-2">
                  <button className="btn" onClick={() => setOpenLog(openLog === ep.id ? null : ep.id)}>
                    {openLog === ep.id ? "Hide deliveries" : "Deliveries"}
                  </button>
                  {canEdit && (
                    <>
                      <button className="btn" disabled={ping.isPending}
                        onClick={() => ping.mutate(ep.id)} data-testid="webhook-ping">Send test ping</button>
                      {ep.status === "ACTIVE"
                        ? <button className="btn" onClick={() => patch.mutate({ id: ep.id, body: { status: "DISABLED" } })}>Disable</button>
                        : <button className="btn" onClick={() => patch.mutate({ id: ep.id, body: { status: "ACTIVE" } })} data-testid="webhook-enable">Enable</button>}
                      <button className="btn text-bad" onClick={() => {
                        if (window.confirm("Delete this endpoint and its queued deliveries?")) remove.mutate(ep.id);
                      }}>Delete</button>
                    </>
                  )}
                </div>
                {openLog === ep.id && <div className="mt-3 text-left"><DeliveryLog endpointId={ep.id} /></div>}
              </Td>
            </tr>
          ))}
        </Table>
      )}

      {adding && meta.data && (
        <NewEndpoint meta={meta.data} onClose={() => setAdding(false)}
          onCreated={(s) => { setAdding(false); setSecret(s); refresh(); }} />
      )}
    </section>
  );
}
