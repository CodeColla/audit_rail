/**
 * #87: the Excalidraw canvas itself. Loaded ONLY through `Diagram.tsx`'s React.lazy, after
 * `loadExcalidraw()` has pointed the package at our self-hosted fonts — never import this file
 * statically, or Excalidraw lands in the main bundle and fetches its fonts from a CDN.
 *
 * Switched off, because each one talks to a host other than ours: the library sidebar (its
 * "Browse libraries" link and Publish flow go to excalidraw.com — the "Network shapes" menu
 * replaces it), collaboration, Excalidraw+ and the social links (a custom MainMenu leaves them
 * out), embeds and iframes, and the AI features. Load/save-to-file and the image export dialog
 * are off too: a version is saved to the server and exported through "Request sign-off".
 */
import { useEffect, useMemo, useRef, useState } from "react";
import {
  CaptureUpdateAction, Excalidraw, MainMenu, convertToExcalidrawElements, getSceneVersion,
} from "@excalidraw/excalidraw";
import type { ExcalidrawImperativeAPI } from "@excalidraw/excalidraw/types";
import { FORMAL_FONT, NETWORK_SHAPES, parseScene, serialiseScene } from "../lib/diagram";
import "./DiagramCanvas.css";

const FORMAL_DEFAULTS = {
  currentItemRoughness: 0,
  currentItemFontFamily: FORMAL_FONT,
  currentItemStrokeWidth: 1,
  currentItemRoundness: "sharp",
  currentItemFillStyle: "solid",
} as const;

export default function DiagramCanvasImpl({ value, readOnly, onChange }: {
  value: string; readOnly?: boolean; onChange?: (json: string) => void;
}) {
  const api = useRef<ExcalidrawImperativeAPI | null>(null);
  const [shapesOpen, setShapesOpen] = useState(false);
  const initial = useMemo(() => {
    const s = parseScene(value);
    return {
      elements: s.elements, files: s.files,
      appState: { ...FORMAL_DEFAULTS, ...s.appState, viewModeEnabled: !!readOnly },
      scrollToContent: true,
    };
  // The canvas owns the scene once mounted; a parent re-render must not reset it.
  }, []);   // eslint-disable-line react-hooks/exhaustive-deps

  // Excalidraw calls onChange on every pointer move and selection change. Only a change to the
  // drawing itself (element versions, pictures) is an edit worth saving, and serialising a big
  // scene on every frame would be wasteful, so emit at most every 300ms.
  const seen = useRef({ version: getSceneVersion(initial.elements as any), files: Object.keys(initial.files).length });
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const handleChange = (elements: readonly any[], appState: any, files: any) => {
    if (readOnly || !onChange) return;
    const version = getSceneVersion(elements);
    const nFiles = Object.keys(files ?? {}).length;
    if (version === seen.current.version && nFiles === seen.current.files) return;
    seen.current = { version, files: nFiles };
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => onChange(serialiseScene(elements, appState, files)), 300);
  };

  const addShape = (key: string) => {
    const a = api.current;
    const shape = NETWORK_SHAPES.find((s) => s.key === key);
    if (!a || !shape) return;
    const st = a.getAppState();
    const w = Number(shape.skeleton.width), h = Number(shape.skeleton.height);
    // the middle of what the user is looking at, in scene coordinates
    const x = -st.scrollX + st.width / 2 / st.zoom.value - w / 2;
    const y = -st.scrollY + st.height / 2 / st.zoom.value - h / 2;
    const made = convertToExcalidrawElements([{
      ...shape.skeleton, x, y, roughness: 0, roundness: null, fillStyle: "solid",
      label: { text: shape.label, fontFamily: FORMAL_FONT, fontSize: 16, strokeColor: "#111827" },
    } as any]);
    a.updateScene({ elements: [...a.getSceneElementsIncludingDeleted(), ...made],
                    captureUpdate: CaptureUpdateAction.IMMEDIATELY });
    setShapesOpen(false);
  };

  return (
    <div className="audit-rail-diagram h-full w-full" data-testid="diagram-canvas">
      <Excalidraw
        excalidrawAPI={(x) => { api.current = x; }}
        initialData={initial as any}
        onChange={handleChange}
        viewModeEnabled={!!readOnly}
        isCollaborating={false}
        aiEnabled={false}
        validateEmbeddable={false}
        renderEmbeddable={() => null}
        handleKeyboardGlobally={false}
        autoFocus={!readOnly}
        UIOptions={{
          canvasActions: {
            loadScene: false, saveToActiveFile: false, export: false, saveAsImage: false,
            toggleTheme: false, changeViewBackgroundColor: true, clearCanvas: !readOnly,
          },
          tools: { image: true },
        }}
        renderTopRightUI={() => readOnly ? null : (
          <div className="relative">
            <button type="button" onClick={() => setShapesOpen((o) => !o)}
              className="rounded-md border border-bd bg-paper px-2.5 py-1.5 text-label font-medium shadow-sm hover:bg-canvas">
              Network shapes ▾
            </button>
            {shapesOpen && (
              <div role="menu" className="absolute right-0 top-full z-50 mt-1 w-48 overflow-hidden rounded-md border border-bd bg-paper shadow-drawer">
                {NETWORK_SHAPES.map((s) => (
                  <button key={s.key} role="menuitem" type="button" onClick={() => addShape(s.key)}
                    className="block w-full px-3 py-1.5 text-left text-label hover:bg-canvas">{s.label}</button>
                ))}
              </div>)}
          </div>)}
      >
        <MainMenu>
          {!readOnly && <MainMenu.DefaultItems.ClearCanvas />}
          <MainMenu.DefaultItems.ChangeCanvasBackground />
        </MainMenu>
      </Excalidraw>
    </div>
  );
}
