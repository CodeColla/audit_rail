import { useState } from "react";
import { Copy, Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Loading, Modal, PageHead, Pill, Table, Td, inputCls } from "../../lib/ui";
import { Matrix, type Vocab } from "../people/Roles";
import { SettingsTabs } from "./SettingsTabs";

/**
 * Scoped API tokens for machine access (#27). Create, copy once, list, revoke.
 *
 * The raw token exists only in the create response. The dialog keeps it in component state, and
 * closing the dialog drops it. Nothing on the list can show it again, because the server never
 * returns it after creation.
 */

type Token = {
  id: string; name: string; token_prefix: string; permissions: string[];
  actor_user_id: string | null; actor_email: string | null; created_at: string;
  expires_at: string | null; last_used_at: string | null; revoked_at: string | null;
  status: "active" | "revoked" | "expired";
};
type Person = { id: string; full_name: string; email: string | null; user_id: string | null };

const when = (iso: string | null) => (iso ? iso.replace("T", " ").replace("Z", " UTC") : "—");

function CreateModal({ vocab, people, canPeople, onClose }: {
  vocab: Vocab; people: Person[]; canPeople: boolean; onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [expires, setExpires] = useState("");
  const [perms, setPerms] = useState<Set<string>>(new Set());
  const [actor, setActor] = useState("");
  const [err, setErr] = useState("");
  const [created, setCreated] = useState<{ token: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const linkable = people.filter((p) => p.user_id);
  const needsLogin = [...perms].some((p) => !p.endsWith(".view"));

  const save = useMutation({
    mutationFn: () => api.post("/api-tokens", {
      name: name.trim(),
      permissions: [...perms],
      expires_on: expires || null,
      actor_user_id: actor || null,
    }),
    onSuccess: (r) => {
      setErr("");
      setCreated({ token: r.data.token });
      qc.invalidateQueries({ queryKey: ["api-tokens"] });
    },
    onError: (e: any) => setErr(errText(e, "Could not create the token.")),
  });

  if (created) {
    return (
      <Modal open onClose={onClose} size="lg" title="Token created">
        <div className="flex flex-col gap-3">
          <div className="rounded-md bg-canvas px-3 py-2 text-label text-txt2">
            Copy this token now. It is shown only once. After you close this dialog it cannot be
            retrieved, only revoked and replaced.
          </div>
          <div className="flex gap-2">
            <input readOnly aria-label="New API token" value={created.token}
              className={inputCls + " font-mono text-label"} onFocus={(e) => e.currentTarget.select()} />
            <button className="btn shrink-0" onClick={() => {
              navigator.clipboard?.writeText(created.token);
              setCopied(true);
            }}>
              <Copy size={14} /> {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <button className="btn btn-primary justify-center" onClick={onClose}>Done</button>
        </div>
      </Modal>
    );
  }

  return (
    <Modal open onClose={onClose} size="xl" title="New API token">
      <div className="flex flex-col gap-3">
        <div>
          <label htmlFor="token-name" className="text-sm font-medium">Name</label>
          <input id="token-name" value={name} onChange={(e) => setName(e.target.value)}
            className={inputCls + " mt-1"} placeholder="GitHub evidence sync" maxLength={100} />
        </div>
        <div>
          <label htmlFor="token-expiry" className="text-sm font-medium">Expires (optional)</label>
          <input id="token-expiry" type="date" value={expires}
            onChange={(e) => setExpires(e.target.value)} className={inputCls + " mt-1"} />
          <div className="mt-1 text-caption text-txt3">Leave blank for no expiry.</div>
        </div>
        <div>
          <div className="eyebrow mb-1.5">Permissions · {perms.size} selected</div>
          <Matrix vocab={vocab} value={perms} onChange={setPerms} />
        </div>
        <div>
          <label htmlFor="token-actor" className="text-sm font-medium">Linked login</label>
          {canPeople ? (
            <select id="token-actor" value={actor} onChange={(e) => setActor(e.target.value)}
              className={inputCls + " mt-1"}>
              <option value="">None (read-only token)</option>
              {linkable.map((p) => (
                <option key={p.id} value={p.user_id ?? ""}>
                  {p.full_name}{p.email ? ` (${p.email})` : ""}
                </option>
              ))}
            </select>
          ) : (
            <div className="mt-1 text-caption text-txt3">
              You need People view permission to pick a login. Without one, only read permissions are allowed.
            </div>
          )}
          <div className="mt-1 text-caption text-txt3">
            {needsLogin
              ? "Required: this token can change records, and every change needs an author in the audit trail."
              : "Required if the token can add, edit, delete, approve or publish. Its changes are recorded under this login."}
          </div>
        </div>
        {err && <div className="rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
        <button disabled={!name.trim() || perms.size === 0 || save.isPending}
          onClick={() => save.mutate()}
          className="btn btn-primary justify-center disabled:opacity-50">
          {save.isPending ? "Creating…" : "Create token"}
        </button>
      </div>
    </Modal>
  );
}

export default function ApiTokens() {
  const can = useCan();
  const qc = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [revokeErr, setRevokeErr] = useState("");
  const canEdit = can("org", "edit");
  const canPeople = can("people", "view");

  const tokens = useQuery({
    queryKey: ["api-tokens"], queryFn: () => get<{ tokens: Token[] }>("/api-tokens"),
    enabled: can("org", "view"),
  });
  const vocab = useQuery({ queryKey: ["role-vocab"], queryFn: () => get<Vocab>("/roles/vocabulary") });
  const people = useQuery({
    queryKey: ["people"], queryFn: () => get<Person[]>("/people"), enabled: canPeople && creating,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.post(`/api-tokens/${id}/revoke`),
    onSuccess: () => { setRevokeErr(""); qc.invalidateQueries({ queryKey: ["api-tokens"] }); },
    onError: (e: any) => setRevokeErr(errText(e, "Could not revoke the token.")),
  });

  if (!can("org", "view")) {
    return <div className="text-label text-txt2">You need Organisation access to manage API tokens.</div>;
  }
  if (tokens.isLoading || vocab.isLoading || !vocab.data) return <Loading />;

  return (
    <>
      <SettingsTabs />
      <PageHead eyebrow="Settings" title="API tokens"
        lead="A token lets a script or connector call the API without a person's login. It can only do what its permissions allow, can be revoked at any time, and its use is recorded under its own name."
        action={canEdit
          ? <button onClick={() => setCreating(true)} className="btn btn-primary">
              <Plus size={15} strokeWidth={2.4} /> New token
            </button>
          : undefined} />

      {revokeErr && <div className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{revokeErr}</div>}

      <Table head={["Name", "Token", "Permissions", "Linked login", "Last used", "Expires", "Status", ""]}>
        {(tokens.data?.tokens ?? []).map((t) => (
          <tr key={t.id} className="hover:bg-canvas">
            <Td><span className="font-medium">{t.name}</span></Td>
            <Td><span className="font-mono text-caption text-txt2">{t.token_prefix}…</span></Td>
            <Td className="text-txt2 tnum">{t.permissions.length}</Td>
            <Td className="text-txt2">{t.actor_email ?? "None"}</Td>
            <Td className="text-txt2">{when(t.last_used_at)}</Td>
            <Td className="text-txt2">{t.expires_at ? when(t.expires_at) : "Never"}</Td>
            <Td><Pill tone={t.status === "active" ? "ok" : "na"}>{t.status}</Pill></Td>
            <Td>
              <span className="flex justify-end">
                {t.status === "active" && canEdit && (
                  <button onClick={() => {
                    if (confirm(`Revoke the token "${t.name}"? Anything using it will stop working.`)) {
                      revoke.mutate(t.id);
                    }
                  }} className="rounded-md border border-bd px-2 py-1 text-label text-txt2 hover:border-bad hover:text-bad">
                    Revoke
                  </button>
                )}
              </span>
            </Td>
          </tr>
        ))}
      </Table>

      {creating && vocab.data && (
        <CreateModal vocab={vocab.data} people={people.data ?? []} canPeople={canPeople}
          onClose={() => { setCreating(false); qc.invalidateQueries({ queryKey: ["api-tokens"] }); }} />
      )}
    </>
  );
}
