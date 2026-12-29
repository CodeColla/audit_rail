/**
 * #87 network diagrams: everything the rest of the app needs from Excalidraw, without importing it.
 *
 * Excalidraw is a few MB, so it is only ever reached through `loadExcalidraw()` — a dynamic
 * import — and only from a diagram page. Nothing in the main bundle imports the package
 * statically (the `SheetEditor` pattern).
 *
 * Offline is the hard requirement: an appliance may have no route to the internet at all, and a
 * bank portal must not call one. Before the package loads, `EXCALIDRAW_ASSET_PATH` points it at
 * the fonts `vite.config.ts` copies into `public/excalidraw-assets/`; otherwise it fetches them
 * from esm.sh. Everything else that could reach out (library browser, collaboration, Excalidraw+,
 * embeds, AI) is switched off in `DiagramCanvasImpl`, and the API strips remote links and images
 * from every saved scene (`api/domain/diagrams.py`).
 */

export const EXCALIDRAW_ASSET_PATH = "/excalidraw-assets/";

/** Excalidraw's own font id for "Normal" (Nunito): a formal diagram, not the hand-drawn default. */
export const FORMAL_FONT = 6;

export type Scene = {
  type: "excalidraw";
  version: number;
  source?: string;
  elements: any[];
  appState: Record<string, unknown>;
  files: Record<string, any>;
};

declare global {
  interface Window { EXCALIDRAW_ASSET_PATH?: string | string[] }
}

let loading: Promise<typeof import("@excalidraw/excalidraw")> | null = null;

export function loadExcalidraw() {
  if (!loading) {
    window.EXCALIDRAW_ASSET_PATH = EXCALIDRAW_ASSET_PATH;
    loading = Promise.all([
      import("@excalidraw/excalidraw"),
      import("@excalidraw/excalidraw/index.css"),
    ]).then(([mod]) => mod);
  }
  return loading;
}

export function parseScene(json: string | null | undefined): Scene {
  try {
    const s = JSON.parse(json || "{}");
    return {
      type: "excalidraw", version: s.version ?? 2, source: "audit-rail",
      elements: Array.isArray(s.elements) ? s.elements : [],
      appState: s.appState && typeof s.appState === "object" ? s.appState : {},
      files: s.files && typeof s.files === "object" ? s.files : {},
    };
  } catch {
    return { type: "excalidraw", version: 2, source: "audit-rail", elements: [], appState: {}, files: {} };
  }
}

/** The drawing defaults worth keeping with a version; the API keeps the same whitelist. */
const APP_STATE_KEYS = [
  "viewBackgroundColor", "gridSize", "gridStep", "gridModeEnabled",
  "currentItemFontFamily", "currentItemFontSize", "currentItemRoughness",
  "currentItemStrokeWidth", "currentItemStrokeStyle", "currentItemStrokeColor",
  "currentItemBackgroundColor", "currentItemFillStyle", "currentItemRoundness",
  "currentItemTextAlign", "currentItemArrowType", "currentItemOpacity",
] as const;

/** The scene as it is saved: live elements only, and only the pictures they still use. */
export function serialiseScene(elements: readonly any[], appState: Record<string, any>,
                               files: Record<string, any>): string {
  const live = elements.filter((e) => !e.isDeleted);
  const used = new Set(live.filter((e) => e.type === "image" && e.fileId).map((e) => e.fileId));
  const keptFiles: Record<string, any> = {};
  for (const id of Object.keys(files ?? {}).sort()) {
    if (!used.has(id)) continue;
    const f = files[id];
    keptFiles[id] = { id: f.id, mimeType: f.mimeType, dataURL: f.dataURL, created: f.created,
                      ...(f.lastRetrieved ? { lastRetrieved: f.lastRetrieved } : {}) };
  }
  const state: Record<string, unknown> = {};
  for (const k of APP_STATE_KEYS) if (appState?.[k] !== undefined) state[k] = appState[k];
  return JSON.stringify({ type: "excalidraw", version: 2, source: "audit-rail",
                          elements: live, appState: state, files: keptFiles });
}

/**
 * PNG + SVG of a scene, drawn in the browser — the server has no way to render one. The PNG is
 * what approvers see and the PDF embeds; the SVG is the scalable download for auditors. Fonts are
 * inlined into the SVG from our own origin.
 */
export async function exportSnapshot(json: string): Promise<{ png: Blob; svg: Blob }> {
  const ex = await loadExcalidraw();
  const scene = parseScene(json);
  const elements = scene.elements.filter((e) => !e.isDeleted);
  const appState = { ...scene.appState, exportBackground: true, exportWithDarkMode: false,
                     viewBackgroundColor: (scene.appState.viewBackgroundColor as string) || "#ffffff" };
  const png = await ex.exportToBlob({ elements, appState, files: scene.files,
                                      mimeType: "image/png", exportPadding: 24,
                                      getDimensions: (w: number, h: number) => ({ width: w * 2, height: h * 2, scale: 2 }) });
  const svgEl = await ex.exportToSvg({ elements, appState, files: scene.files, exportPadding: 24 });
  const svg = new Blob([new XMLSerializer().serializeToString(svgEl)], { type: "image/svg+xml" });
  return { png, svg };
}

/**
 * A small set of network shapes, drawn from plain Excalidraw primitives. Ours, not a downloaded
 * library: the public library site is switched off (it is an external host), and nothing
 * third-party is bundled, so there is no licence to clear.
 */
export const NETWORK_SHAPES: { key: string; label: string; skeleton: Record<string, unknown> }[] = [
  { key: "internet", label: "Internet / WAN",
    skeleton: { type: "ellipse", width: 180, height: 90, strokeColor: "#1e3a8a", backgroundColor: "#dbeafe" } },
  { key: "firewall", label: "Firewall",
    skeleton: { type: "rectangle", width: 140, height: 70, strokeColor: "#b91c1c", backgroundColor: "#fee2e2", strokeWidth: 2 } },
  { key: "router", label: "Router",
    skeleton: { type: "ellipse", width: 120, height: 70, strokeColor: "#1d4ed8", backgroundColor: "#e0e7ff" } },
  { key: "switch", label: "Switch",
    skeleton: { type: "rectangle", width: 160, height: 50, strokeColor: "#1d4ed8", backgroundColor: "#eff6ff" } },
  { key: "lb", label: "Load balancer",
    skeleton: { type: "diamond", width: 150, height: 90, strokeColor: "#6d28d9", backgroundColor: "#ede9fe" } },
  { key: "server", label: "Server",
    skeleton: { type: "rectangle", width: 120, height: 80, strokeColor: "#374151", backgroundColor: "#f3f4f6" } },
  { key: "db", label: "Database",
    skeleton: { type: "ellipse", width: 120, height: 80, strokeColor: "#047857", backgroundColor: "#d1fae5" } },
  { key: "workstation", label: "Workstation",
    skeleton: { type: "rectangle", width: 120, height: 60, strokeColor: "#4b5563", backgroundColor: "#ffffff" } },
  { key: "wifi", label: "Wireless AP",
    skeleton: { type: "ellipse", width: 110, height: 60, strokeColor: "#0e7490", backgroundColor: "#cffafe" } },
  { key: "zone", label: "Network zone",
    skeleton: { type: "rectangle", width: 420, height: 260, strokeColor: "#64748b", backgroundColor: "transparent", strokeStyle: "dashed" } },
];
