import { Navigate } from "react-router-dom";
import { useCan } from "../../lib/auth";
import { NotAllowed } from "../../components/RequireCan";
import { SectionTabs } from "../../components/SectionTabs";
import { firstPermitted, SETTINGS_TABS } from "../../components/nav";

export function SettingsTabs() {
  return <SectionTabs label="Settings" tabs={SETTINGS_TABS} />;
}

/** `/settings` (#80): an alias for the first Settings tab the role can open. */
export function SettingsRedirect() {
  const can = useCan();
  const to = firstPermitted(SETTINGS_TABS, can);
  return to ? <Navigate to={to} replace /> : <NotAllowed what="Settings" />;
}
