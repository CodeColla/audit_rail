import type { PanelProps } from "../types";
import { VulnPanel } from "../byoKit";

/** OpenVAS / GVM at a glance. Loaded by IntegrationDetail through import.meta.glob (file name = type key). */
export default function OpenVasPanel(props: PanelProps) {
  return <VulnPanel {...props} prefix="openvas" title={`OpenVAS · ${props.connector.name}`} />;
}
