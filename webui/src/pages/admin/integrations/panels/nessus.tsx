import type { PanelProps } from "../types";
import { VulnPanel } from "../byoKit";

/** Nessus at a glance. Loaded by IntegrationDetail through import.meta.glob (file name = type key). */
export default function NessusPanel(props: PanelProps) {
  return <VulnPanel {...props} prefix="nessus" title={`Nessus · ${props.connector.name}`} />;
}
