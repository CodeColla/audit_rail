import { Suspense, lazy, useEffect, useState } from "react";
import { fetchBlob } from "../lib/api";
import { loadExcalidraw } from "../lib/diagram";
import { cn } from "../lib/ui";

/**
 * #87: the diagram canvas, lazy. `loadExcalidraw()` runs first so the asset path is set before
 * the package evaluates; the canvas code and Excalidraw then arrive as their own chunk, only on
 * a page that shows one.
 */
const DiagramCanvasImpl = lazy(() => loadExcalidraw().then(() => import("./DiagramCanvasImpl")));

export function DiagramCanvas({ value, readOnly, onChange, className }: {
  value: string; readOnly?: boolean; onChange?: (json: string) => void; className?: string;
}) {
  return (
    <div className={cn("h-[calc(100vh-190px)] min-h-[480px] w-full overflow-hidden rounded-md border border-bd bg-paper", className)}>
      <Suspense fallback={<div className="grid h-full place-items-center text-label text-txt3">Loading canvas…</div>}>
        <DiagramCanvasImpl value={value} readOnly={readOnly} onChange={onChange} />
      </Suspense>
    </div>
  );
}

/**
 * A version's exported PNG. `fetchPath` goes through the bearer-token API client (the app);
 * `src` is a plain URL the browser can load itself (the logged-out signing page, whose image
 * route is token-scoped). Asked for only when the version has a snapshot, so it never 404s.
 */
export function DiagramSnapshot({ fetchPath, src, label, className, alt = "Diagram" }: {
  fetchPath?: string | null; src?: string | null; label?: string | null;
  className?: string; alt?: string;
}) {
  const [url, setUrl] = useState<string | null>(src ?? null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!fetchPath) { setUrl(src ?? null); return; }
    let live = true;
    let revoke: (() => void) | undefined;
    fetchBlob(fetchPath)
      .then((got) => { if (live) { revoke = got.revoke; setUrl(got.objectUrl); } else got.revoke(); })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; revoke?.(); };
  }, [fetchPath, src]);
  return (
    <figure className={className}>
      {label && <figcaption className="mb-2 text-label font-semibold">{label}</figcaption>}
      {url ? <img src={url} alt={alt} data-testid="diagram-snapshot" className="max-w-full rounded border border-bd bg-white" />
        : <div className="rounded border border-dashed border-bd px-4 py-8 text-center text-label text-txt3">
            {failed ? "The snapshot could not be loaded." : (fetchPath || src) ? "Loading…"
              : "No snapshot has been exported for this version yet."}
          </div>}
    </figure>
  );
}
