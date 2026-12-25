import type { ReactNode } from "react";
import { Card, Pill } from "../../../../lib/ui";
import type { PanelProps } from "../types";

/**
 * GitHub at a glance, from the latest snapshot summaries the connector stored. Loaded by
 * IntegrationDetail through import.meta.glob; the file name is the connector type key.
 */
export default function GitHubPanel({ connector, evidence }: PanelProps) {
  const summary = (key: string) =>
    (evidence.find((e) => e.evidence_key === key)?.summary ?? null) as Record<string, any> | null;
  const settings = summary("github.org_security_settings");
  const no2fa = summary("github.members_without_2fa");
  const members = summary("github.org_members");
  const branches = summary("github.default_branch_protection");
  const org = String(connector.config.org ?? "");

  if (!settings && !members && !branches) {
    return (
      <Card>
        <div className="eyebrow mb-1.5">GitHub</div>
        <p className="text-label text-txt3">Nothing collected yet — run a sync to see {org || "the organisation"} here.</p>
      </Card>
    );
  }

  const tile = (label: string, value: ReactNode, note?: string) => (
    <div className="rounded-lg border border-bd bg-canvas px-3 py-2.5">
      <div className="text-caption text-txt3">{label}</div>
      <div className="mt-0.5 text-body font-semibold tnum">{value}</div>
      {note && <div className="text-caption text-txt3">{note}</div>}
    </div>
  );
  const twoFa = settings?.two_factor_required;

  return (
    <Card>
      <div className="eyebrow mb-2.5">GitHub · {org}</div>
      <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
        {tile("2FA required",
          twoFa === true ? <Pill tone="ok">Required</Pill>
            : twoFa === false ? <Pill tone="bad">Not required</Pill>
              : <Pill tone="na">Not visible</Pill>)}
        {tile("SAML SSO", <span className="capitalize">{String(settings?.saml_sso ?? "—")}</span>)}
        {tile("Members without 2FA",
          no2fa?.visible ? String(no2fa.count ?? 0) : "—",
          no2fa?.visible ? undefined : "needs an owner token")}
        {tile("Members", String(members?.count ?? "—"),
          members ? `${members.admins ?? 0} owners · ${members.outside_collaborators ?? "?"} outside` : undefined)}
        {tile("Protected default branches",
          branches ? `${branches.protected} / ${branches.repositories}` : "—",
          branches?.not_visible ? `${branches.not_visible} not readable by this token` : undefined)}
        {tile("Unprotected", String(branches?.unprotected ?? "—"))}
      </div>
    </Card>
  );
}
