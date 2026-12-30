"""Network diagrams (#87): what a DIAGRAM version's content may hold, and how two compare.

A DIAGRAM version stores an Excalidraw scene as JSON in `document_versions.content`, so the
existing approval, publish and freeze rules (and the content hash an e-signature pins) apply to it
as they do to any other document. The server never draws the scene; the browser exports PNG + SVG
snapshots (see `api/routers/documents.py`).

`normalise_scene` is the only gate on what gets stored. It is strict on the things that would make
the canvas reach outside the appliance, or make the stored JSON unbounded:

  • a scene is at most `MAX_SCENE_BYTES` and `MAX_ELEMENTS` elements;
  • an embedded picture must be a `data:image/png|jpeg|webp` URI whose decoded bytes really are
    that format and are at most `MAX_FILE_BYTES`. A remote URL would be fetched by every viewer;
  • element links survive only when relative, and embeddable / iframe elements are dropped: either
    would point a viewer's browser at another host;
  • `appState` keeps only a whitelisted set of drawing defaults, so nothing user- or
    session-specific (collaborators, the exporting browser's origin) is frozen into a record.

The output is serialised deterministically, so saving the same scene twice gives the same bytes
and the same `content_sha256`, which is what keeps an exported snapshot current.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

MAX_SCENE_BYTES = 5 * 1024 * 1024
MAX_ELEMENTS = 10_000
MAX_FILE_BYTES = 1024 * 1024

_DATA_URL = re.compile(r"^data:(image/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=\s]+)\Z")
_MAGIC = {"image/png": (b"\x89PNG\r\n\x1a\n",), "image/jpeg": (b"\xff\xd8\xff",)}
_DROPPED_TYPES = ("embeddable", "iframe")
_FILE_KEYS = ("id", "mimeType", "dataURL", "created", "lastRetrieved")
APP_STATE_KEYS = (
    "viewBackgroundColor", "gridSize", "gridStep", "gridModeEnabled",
    "currentItemFontFamily", "currentItemFontSize", "currentItemRoughness",
    "currentItemStrokeWidth", "currentItemStrokeStyle", "currentItemStrokeColor",
    "currentItemBackgroundColor", "currentItemFillStyle", "currentItemRoundness",
    "currentItemTextAlign", "currentItemArrowType", "currentItemOpacity",
)


class DiagramError(ValueError):
    """The content is not a scene this app will store. The message is safe to show."""
    status = 400


class DiagramTooLarge(DiagramError):
    status = 413


def empty_scene() -> str:
    """What a new diagram starts as: formal defaults, no hand-drawn look."""
    return normalise_scene(serialise({"type": "excalidraw", "version": 2, "source": "audit-rail",
                      "elements": [], "files": {},
                      "appState": {"viewBackgroundColor": "#ffffff", "currentItemRoughness": 0,
                                   "currentItemFontFamily": 6}}))


def serialise(scene: dict) -> str:
    return json.dumps(scene, ensure_ascii=False, separators=(",", ":"))


def _relative(link: str) -> bool:
    return (link.startswith("/") and not link.startswith("//") and "\\" not in link) \
        or link.startswith("#")


def _check_file(key: str, entry) -> dict:
    if not isinstance(entry, dict):
        raise DiagramError(f"embedded file {key!r} is not an object")
    m = _DATA_URL.match(entry.get("dataURL") or "")
    if not m:
        raise DiagramError("an embedded picture must be a PNG, JPEG or WebP data: URI — "
                           "pictures are stored inside the diagram, never linked from elsewhere")
    mime = m.group(1)
    try:
        raw = base64.b64decode(m.group(2), validate=False)
    except (binascii.Error, ValueError) as e:
        raise DiagramError("an embedded picture is not valid base64") from e
    if len(raw) > MAX_FILE_BYTES:
        raise DiagramError(f"an embedded picture must be under {MAX_FILE_BYTES // (1024 * 1024)} MB")
    ok = raw[:4] == b"RIFF" and raw[8:12] == b"WEBP" if mime == "image/webp" \
        else any(raw.startswith(sig) for sig in _MAGIC[mime])
    if not ok:
        raise DiagramError(f"an embedded picture does not contain {mime} data")
    out = {k: entry[k] for k in _FILE_KEYS if k in entry}
    out["mimeType"] = mime
    return out


def normalise_scene(content: str | None) -> str:
    """The stored form of a scene, or `DiagramError` saying what is wrong with it."""
    if content is None:
        raise DiagramError("a diagram needs content")
    if len(content.encode("utf-8")) > MAX_SCENE_BYTES:
        raise DiagramTooLarge(f"a diagram must be under {MAX_SCENE_BYTES // (1024 * 1024)} MB")
    try:
        scene = json.loads(content)
    except ValueError as e:
        raise DiagramError("the diagram is not valid JSON") from e
    if not isinstance(scene, dict) or scene.get("type") != "excalidraw":
        raise DiagramError('the diagram must be an Excalidraw scene (type "excalidraw")')
    elements = scene.get("elements", [])
    if not isinstance(elements, list):
        raise DiagramError("elements must be a list")
    if len(elements) > MAX_ELEMENTS:
        raise DiagramError(f"a diagram may hold at most {MAX_ELEMENTS:,} elements")
    kept = []
    for el in elements:
        if not isinstance(el, dict) or not isinstance(el.get("id"), str):
            raise DiagramError("every element must be an object with an id")
        if el.get("type") in _DROPPED_TYPES:
            continue
        link = el.get("link")
        if link is not None and not (isinstance(link, str) and _relative(link)):
            el = {**el, "link": None}
        kept.append(el)
    files = scene.get("files") or {}
    if not isinstance(files, dict):
        raise DiagramError("files must be an object")
    app_state = scene.get("appState") or {}
    if not isinstance(app_state, dict):
        raise DiagramError("appState must be an object")
    return serialise({
        "type": "excalidraw",
        "version": scene.get("version") if isinstance(scene.get("version"), int) else 2,
        "source": "audit-rail",
        "elements": kept,
        "appState": {k: app_state[k] for k in APP_STATE_KEYS
                     if k in app_state and (app_state[k] is None
                                            or isinstance(app_state[k], (str, int, float, bool)))},
        "files": {k: _check_file(k, v) for k, v in files.items()},
    })


# ── comparing two versions ────────────────────────────────────────────────────────────────

def _live(content: str | None) -> dict[str, dict]:
    """Element id -> element, for what a viewer would see. Unreadable content compares as empty
    rather than failing the diff endpoint."""
    try:
        scene = json.loads(content or "{}")
        elements = scene.get("elements", []) if isinstance(scene, dict) else []
    except ValueError:
        return {}
    return {e["id"]: e for e in elements
            if isinstance(e, dict) and isinstance(e.get("id"), str) and not e.get("isDeleted")}


def _labels(live: dict[str, dict]) -> dict[str, str]:
    """A shape's label is the text bound to it, so editing that text relabels the shape rather
    than reading as a separate text element changing."""
    out = {i: (e.get("text") or "").strip() for i, e in live.items() if e.get("type") == "text"}
    for i, e in live.items():
        cid = e.get("containerId")
        if e.get("type") == "text" and cid in live:
            out[cid] = out.pop(i)
    return out


def _describe(e: dict, label: str) -> str:
    kind = e.get("type", "element")
    return f'{kind} "{label}"' if label else f"{kind} {e['id'][:8]}"


def scene_diff(old: str | None, new: str | None) -> dict:
    """Element-level summary, matched by element id: added, removed, moved (position or size)
    and relabelled. A text element bound to a shape counts as that shape's label."""
    a, b = _live(old), _live(new)
    la, lb = _labels(a), _labels(b)
    bound_a = {i for i, e in a.items() if e.get("type") == "text" and e.get("containerId") in a}
    bound_b = {i for i, e in b.items() if e.get("type") == "text" and e.get("containerId") in b}
    out: dict[str, list[str]] = {"added": [], "removed": [], "moved": [], "relabelled": []}
    for i in sorted(set(b) - set(a) - bound_b):
        out["added"].append(_describe(b[i], lb.get(i, "")))
    for i in sorted(set(a) - set(b) - bound_a):
        out["removed"].append(_describe(a[i], la.get(i, "")))
    for i in sorted((set(a) & set(b)) - bound_a - bound_b):
        ea, eb = a[i], b[i]
        if any(ea.get(k) != eb.get(k) for k in ("x", "y", "width", "height", "angle")):
            out["moved"].append(_describe(eb, lb.get(i, "")))
        if la.get(i, "") != lb.get(i, ""):
            out["relabelled"].append(f'{eb.get("type", "element")} "{la.get(i, "")}" → "{lb.get(i, "")}"')
    return out


def diff_lines(summary: dict) -> list[str]:
    """The summary as unified-diff-style lines, so the existing compare view can show it."""
    return ([f"+ added {x}" for x in summary["added"]]
            + [f"- removed {x}" for x in summary["removed"]]
            + [f"@@ moved {x}" for x in summary["moved"]]
            + [f"@@ relabelled {x}" for x in summary["relabelled"]])
