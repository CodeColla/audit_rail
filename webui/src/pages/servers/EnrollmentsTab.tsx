import { useState } from "react";
import { Plus } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Empty, Loading, Modal, Pill, Table, Td } from "../../lib/ui";
import { fmtWhen, STATUS_TONE, type Enrollment, type EnrollmentCreated } from "../../lib/servers";
import { InstallTabs } from "./AddServerWizard";

function RevokeModal({ enr, onClose }: { enr: Enrollment; onClose: () => void }) {
  const qc = useQueryClient();
  const [rotate, setRotate] = useState(false);
  const [err, setErr] = useState("");
  const revoke = useMutation({
    mutationFn: () => api.delete(`/servers/enrollments/${enr.id}${rotate ? "?rotate_enroll_secret=true" : ""}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["servers", "enrollments"] }); onClose(); },
    onError: (e) => setErr(errText(e, "Could not revoke the package.")),
  });
  return (
    <Modal open onClose={onClose} title={`Revoke “${enr.label}”`}>
      <p className="text-sm text-txt2">
        The install link stops working at once. Servers already enrolled keep reporting.
      </p>
      <label className="mt-3 flex items-start gap-2.5 rounded-md border border-bd p-3 text-sm">
        <input type="checkbox" checked={rotate} onChange={(e) => setRotate(e.target.checked)} className="mt-0.5" />
        <span>
          <span className="font-medium">Also rotate the enrol secret</span>
          <span className="block text-label text-txt3">
            Use this if a package file may have leaked: no installer built before now can enrol a new
            server. Build fresh packages afterwards.
          </span>
        </span>
      </label>
      {err && <div className="mt-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <div className="mt-4 flex justify-end gap-2">
        <button onClick={onClose} className="btn">Cancel</button>
        <button onClick={() => revoke.mutate()} disabled={revoke.isPending}
          className="btn border-bad bg-bad text-white hover:bg-bad/90">{revoke.isPending ? "Revoking…" : "Revoke"}</button>
      </div>
    </Modal>
  );
}

export function EnrollmentsTab({ bundledReady, onAdd }: { bundledReady: boolean; onAdd: () => void }) {
  const can = useCan();
  const qc = useQueryClient();
  const [revoking, setRevoking] = useState<Enrollment | null>(null);
  const [issued, setIssued] = useState<EnrollmentCreated | null>(null);
  const [err, setErr] = useState("");
  const { data, isLoading } = useQuery({
    queryKey: ["servers", "enrollments"], queryFn: () => get<Enrollment[]>("/servers/enrollments"),
    // Keep a BUILDING row moving without the user refreshing.
    refetchInterval: (q) => (q.state.data?.some((e) => e.status === "BUILDING") ? 4000 : false),
  });
  const newLink = useMutation({
    mutationFn: (id: string) => api.post<EnrollmentCreated>(`/servers/enrollments/${id}/link`).then((r) => r.data),
    onSuccess: (d) => { setIssued(d); setErr(""); qc.invalidateQueries({ queryKey: ["servers", "enrollments"] }); },
    onError: (e) => setErr(errText(e, "Could not issue a new install link.")),
  });

  if (isLoading) return <Loading />;
  const rows = data ?? [];
  return (
    <>
      <p className="mb-3 max-w-[75ch] text-sm text-txt2">
        Each package is an offline installer built for this organisation. Its LAN install link expires
        and allows a limited number of downloads; the package itself can enrol any number of servers
        until revoked.
      </p>
      {err && <div className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      {rows.length === 0 ? (
        <Empty>
          No enrolment packages yet.
          {bundledReady && can("servers", "add") && (
            <button onClick={onAdd} className="btn btn-primary mx-auto mt-3 flex"><Plus size={15} /> Add server</button>)}
        </Empty>
      ) : (
        <Table head={["Package", "Status", "Link", "Agent", "Created", ""]}>
          {rows.map((e) => (
            <tr key={e.id}>
              <Td>
                <div className="font-medium">{e.label}</div>
                <div className="text-caption text-txt3">{e.os_label} · {e.transport === "MAIN_SITE" ? "main site (443)" : `agent port${e.lan_host ? ` · ${e.lan_host}` : ""}`}</div>
              </Td>
              <Td>
                <Pill tone={STATUS_TONE[e.status]}>{e.status.toLowerCase()}</Pill>
                {e.status === "FAILED" && e.build_error && (
                  <div className="mt-1 max-w-[28ch] text-caption text-bad">{e.build_error}</div>)}
              </Td>
              <Td className="text-label text-txt2">
                {e.status === "READY" ? (
                  <>
                    <div className="tnum">{e.downloads_left} of {e.max_downloads} downloads left</div>
                    <div className="text-caption text-txt3">until {fmtWhen(e.download_expires_at)}</div>
                    {e.last_downloaded_at && (
                      <div className="text-caption text-txt3">Last: {fmtWhen(e.last_downloaded_at)}{e.last_download_ip ? ` from ${e.last_download_ip}` : ""}</div>)}
                  </>
                ) : "—"}
              </Td>
              <Td className="text-label text-txt2">
                {e.orbit_version ? <>orbit {e.orbit_version}<div className="text-caption text-txt3">osquery {e.osquery_version}</div></> : "—"}
              </Td>
              <Td className="text-label text-txt2">
                {fmtWhen(e.created_at)}{e.created_by && <div className="text-caption text-txt3">{e.created_by}</div>}
              </Td>
              <Td className="whitespace-nowrap text-right">
                {can("servers", "add") && (e.status === "READY" || e.status === "EXPIRED") && !e.revoked_at && (
                  <button onClick={() => newLink.mutate(e.id)} disabled={newLink.isPending}
                    className="mr-3 text-label text-accent hover:underline">New install link</button>)}
                {can("servers", "delete") && e.status !== "REVOKED" && (
                  <button onClick={() => setRevoking(e)} className="text-label text-txt3 hover:text-bad">Revoke</button>)}
              </Td>
            </tr>))}
        </Table>
      )}
      {revoking && <RevokeModal enr={revoking} onClose={() => setRevoking(null)} />}
      {issued && (
        <Modal open onClose={() => setIssued(null)} title={`Install “${issued.label}”`} size="lg">
          <InstallTabs enr={issued} link={issued.link} />
        </Modal>)}
    </>
  );
}
