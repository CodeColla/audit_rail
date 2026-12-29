import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// Dev: the SPA runs on 3002 and proxies /api to the FastAPI backend (5007),
// so there are no CORS hoops in local dev.
//
// Both are overridable via env so the Playwright suite can bring up an isolated
// pair (UI 3099 -> API 5099 -> audit_rail_e2e database) without touching the dev
// ports you have open in a browser. See playwright.config.ts.
const uiPort = Number(process.env.VITE_PORT ?? 3002);
const apiTarget = process.env.VITE_API_TARGET ?? "http://127.0.0.1:5007";

const HERE = path.dirname(fileURLToPath(import.meta.url));

/**
 * #87: Excalidraw's fonts, served from our own origin. Left alone, Excalidraw resolves every
 * font against `window.EXCALIDRAW_ASSET_PATH` and falls back to esm.sh, a CDN — which an
 * air-gapped appliance cannot reach and a bank portal must not call. Copying the whole font set
 * (the CJK fallback included, ~14 MB) means the fallback is never needed: the browser only tries
 * the second URL when the first one fails. Regenerated on every dev start and build, and keyed
 * on the installed version, so an upgrade cannot leave stale files behind.
 */
function excalidrawAssets(): Plugin {
  const pkg = path.join(HERE, "node_modules/@excalidraw/excalidraw");
  const out = path.join(HERE, "public/excalidraw-assets");
  return {
    name: "audit-rail-excalidraw-assets",
    configResolved() {
      const version = JSON.parse(readFileSync(path.join(pkg, "package.json"), "utf8")).version;
      const stamp = path.join(out, "VERSION");
      if (existsSync(stamp) && readFileSync(stamp, "utf8") === version) return;
      rmSync(out, { recursive: true, force: true });
      mkdirSync(out, { recursive: true });
      cpSync(path.join(pkg, "dist/prod/fonts"), path.join(out, "fonts"), { recursive: true });
      writeFileSync(stamp, version);
    },
  };
}

export default defineConfig({
  plugins: [react(), excalidrawAssets()],
  // Excalidraw's ESM build reads this at import time; Vite does not define `process`.
  define: { "process.env.IS_PREACT": JSON.stringify("false") },
  server: {
    port: uiPort,
    proxy: {
      "/api": { target: apiTarget, changeOrigin: true },
    },
  },
});
