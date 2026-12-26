import { SectionTabs } from "../../components/SectionTabs";
import { AUDITS_TABS } from "../../components/nav";

export function AuditsTabs() {
  return <SectionTabs label="Audits" tabs={AUDITS_TABS} />;
}
