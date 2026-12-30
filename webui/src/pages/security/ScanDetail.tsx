import { Fragment, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, Download, X } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, blobErrText, downloadFile, errText, get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Bar, Card, Loading, PageHead, Pill, Table, Td } from "../../lib/ui";
import {
  PROFILE_LABEL, SCAN_TONE, SEV_LABEL, SEVERITIES, SOURCE_LABEL, ScanDetailRow, Vulnerability, fmtDate, sevWhy,
  where,
} from "../../lib/vulnerabilities";

/** #93: exactly which templates a CUSTOM scan was asked to run, as the report PDF records it. */
function ScopeTested({ s }: { s: ScanDetailRow }) {
  const scope = s.scope;
  if (!scope) return null;
  const rows: [string, string[]][] = [["Tags", scope.tags], ["Categories", scope.categories],
    ["Severities", scope.severities], ["Templates by id", scope.template_ids]];
  return (
    <Card className="mt-4">
      <div className="eyebrow mb-2">Scope tested</div>
      <p className="mb-2 text-caption text-txt3">Templates carrying a listed tag or in a listed category (limited to the listed
        severities, if any), plus each template listed by id. Code, headless and intrusive, DoS, fuzzing and brute-force
        templates are excluded by design.</p>
      <div className="grid gap-1 text-label md:grid-cols-[10rem_1fr]" data-testid="scan-scope">
        {rows.map(([label, vals]) => (
          <Fragment key={label}><span className="text-txt3">{label} ({vals.length})</span>
            <span className="break-words font-mono text-caption">{vals.length ? vals.join(", ") : "—"}</span></Fragment>))}
        <span className="text-txt3">Templates resolved</span>
        <span className="tnum" data-testid="scan-scope-resolved">{scope.resolved_count ?? "not reported yet"}</span>
        <span className="text-txt3">Template index</span><span className="font-mono text-caption">{scope.index_version ?? "—"}</span>
        {s.scope_digest && <><span className="text-txt3">Selection digest</span>
          <span className="truncate font-mono text-caption" title={s.scope_digest}>{s.scope_digest.slice(0, 16)}</span></>}
      </div>
    </Card>
  );
}
import { SevPill, StatusPill } from "./Vulnerabilities";

export default function ScanDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const can = useCan();
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const scan = useQuery({
    queryKey: ["vuln-scans", "detail", id], queryFn: () => get<ScanDetailRow>(`/vulnerabilities/scans/${id}`),
    refetchInterval: (q) => (q.state.data && ["QUEUED", "RUNNING"].includes(q.state.data.status) ? 5000 : false),
  });
  const vulns = useQuery({ queryKey: ["vulnerabilities", "scan", id],
    queryFn: () => get<Vulnerability[]>(`/vulnerabilities?scan_id=${id}`), enabled: scan.data?.status === "COMPLETED" });
  const cancel = useMutation({
    mutationFn: () => api.post(`/vulnerabilities/scans/${id}/cancel`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["vuln-scans"] }),
    onError: (e: any) => setErr(errText(e, "Could not cancel.")),
  });
  if (scan.isError) return <div className="p-6 text-sm text-txt2">This scan does not exist, or it belongs to another organisation.</div>;
  const s = scan.data;
  if (!s) return <Loading />;
  const versions = Object.entries(s.tool_versions ?? {}).filter(([, v]) => v != null && typeof v !== "object");
  const running = s.status === "QUEUED" || s.status === "RUNNING";
  async function report() {
    setErr("");
    try { await downloadFile(`/vulnerabilities/scans/${id}/report.pdf`, "vulnerability-scan.pdf"); }
    catch (e) { setErr(await blobErrText(e, "Could not build the report.")); }
  }
  return (
    <>
      <Link to="/vulnerabilities?tab=scans" className="mb-2 inline-flex items-center gap-1 text-label text-txt3 hover:text-accent">
        <ArrowLeft size={14} /> Vulnerabilities</Link>
      <PageHead eyebrow={SOURCE_LABEL[s.source] ?? s.source} title={s.name}
        lead={`${s.profile ? `${PROFILE_LABEL[s.profile] ?? s.profile} · ` : ""}scan date ${fmtDate(s.scan_date)}${s.created_by_name ? ` · by ${s.created_by_name}` : ""}`}
        action={
          <div className="flex gap-2">
            {running && can("vulnerabilities", "approve") && (
              <button className="btn" onClick={() => cancel.mutate()} disabled={cancel.isPending}><X size={14} /> Cancel scan</button>)}
            {s.status === "COMPLETED" && <button className="btn" onClick={report}><Download size={14} /> Report PDF</button>}
          </div>} />
      {err && <div className="mb-3 rounded-md bg-bad-bg px-3 py-2 text-label text-bad">{err}</div>}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <div className="eyebrow mb-2">Status</div>
          <div className="flex items-center gap-2"><Pill tone={SCAN_TONE[s.status]}>{s.status.toLowerCase()}</Pill>
            {s.progress_pct != null && <span className="tnum text-label text-txt2">{s.progress_pct}%</span>}</div>
          {s.progress_pct != null && <div className="mt-2"><Bar pct={s.progress_pct} muted={!running && s.status !== "COMPLETED"} /></div>}
          <div className="mt-2 text-caption text-txt3">
            {s.started_at && <>Started {s.started_at.slice(0, 16).replace("T", " ")}</>}
            {s.finished_at && <> · finished {s.finished_at.slice(0, 16).replace("T", " ")}</>}</div>
          {s.error && <p className="mt-2 text-label text-bad">{s.error}</p>}
        </Card>
        <Card>
          <div className="eyebrow mb-2">Counts</div>
          <div className="grid grid-cols-2 gap-1 text-label">
            <span className="text-txt3">New</span><span className="tnum">{s.counts?.new ?? "—"}</span>
            <span className="text-txt3">Seen again</span><span className="tnum">{s.counts?.seen_again ?? "—"}</span>
            <span className="text-txt3">Reopened</span><span className="tnum">{s.counts?.reopened ?? "—"}</span>
            <span className="text-txt3">Closed (not detected)</span><span className="tnum">{s.counts?.closed ?? "—"}</span>
            {s.counts?.adjusted != null && <><span className="text-txt3" title="Graded differently from the scanner by a severity rule or by hand">
              Graded in context</span><span className="tnum">{s.counts.adjusted}</span></>}
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {SEVERITIES.filter((sev) => s.counts?.by_severity?.[sev]).map((sev) => (
              <span key={sev} className="text-caption text-txt2">{SEV_LABEL[sev]} {s.counts!.by_severity![sev]}</span>))}
          </div>
        </Card>
        <Card>
          <div className="eyebrow mb-2">Tools & scope</div>
          {versions.length === 0 ? <p className="text-label text-txt3">—</p> : (
            <div className="grid grid-cols-2 gap-1 text-label">
              {versions.map(([k, v]) => <Fragment key={k}><span className="text-txt3">{k.replace(/_/g, " ")}</span>
                <span className="truncate font-mono text-caption">{String(v)}</span></Fragment>)}
            </div>)}
          {s.targets.length > 0 && <div className="mt-2 text-caption text-txt3">Targets: {s.targets.map((t) => t.value).join(", ")}</div>}
          {s.report_evidence && <div className="mt-2 text-caption">
            Report kept as evidence: <Link to={`/evidence/view/${s.report_evidence.id}`} className="text-accent hover:underline">{s.report_evidence.title}</Link></div>}
        </Card>
      </div>
      <ScopeTested s={s} />
      {s.status === "COMPLETED" && (
        <div className="mt-5">
          <div className="eyebrow mb-2">Found in this scan · {s.findings}</div>
          {vulns.isLoading ? <Loading /> : (
            <Table head={["Severity", "Vulnerability", "Host", "Status"]}>
              {(vulns.data ?? []).map((v) => (
                <tr key={v.id} className="cursor-pointer hover:bg-canvas" onClick={() => nav(`/vulnerabilities/view/${v.id}`)}>
                  <Td><SevPill s={v.severity} from={v.scanner_severity} why={sevWhy(v)} /></Td>
                  <Td className="font-medium">{v.title}</Td>
                  <Td className="font-mono text-caption text-txt2">{where(v)}</Td>
                  <Td><StatusPill s={v.status} /></Td>
                </tr>))}
            </Table>)}
        </div>)}
    </>
  );
}
