#!/usr/bin/env python3
"""Build the CUSTOM-scope template index (#93) at IMAGE BUILD time.

    python3 build_index.py /out/nuclei-templates

walks a nuclei-templates snapshot and writes `<dir>/.auditrail-index.json`: one entry per
template (id, name, severity, tags, category, protocols, relative path, a short description) and
an `excluded` reason for each template a CUSTOM scan may never select. The runner reads only
this JSON at runtime, so it needs no YAML parser and nothing writable (its root filesystem is
read-only), and a client can never name a path: it names ids, which the runner maps to the
paths recorded here.

Excluded from CUSTOM, with no override (PLAN.md Decision 11):
  * any template tagged intrusive, dos, fuzz, fuzzing, bruteforce or brute-force;
  * code/ and headless/ templates: they need -code / -headless, which the runner never passes;
  * workflows/ (they pull further templates in by reference, past this index), dast/ (needs
    -dast, and is fuzzing by nature) and file/ (reads the scanner's own disk, not a target);
  * templates whose severity is missing or `unknown` (the runner always passes
    -exclude-severity unknown), whose id or path has characters outside a strict set, or whose
    id appears twice.

PyYAML is needed here only, in the image's fetch stage; it never reaches the runtime image.
"""

from __future__ import annotations

import json
import os
import re
import sys

UNSAFE_TAGS = ("intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force")
EXCLUDED_DIRS = {
    "code": "code templates need -code, which the runner never passes",
    "headless": "headless templates need -headless, which the runner never passes",
    "workflows": "workflows load further templates by reference",
    "dast": "DAST templates need -dast and fuzz by nature",
    "file": "file templates read the scanner's own disk, not a target",
}
EXCLUDED_PROTOCOLS = {"code": "code", "headless": "headless", "workflow": "workflows",
                      "file": "file"}
# Repository folders that hold YAML that is not a template.
NOT_TEMPLATES = {".github", ".git", "helpers", "profiles"}
PROTOCOL_KEYS = {"http": "http", "requests": "http", "tcp": "network", "network": "network",
                 "dns": "dns", "ssl": "ssl", "file": "file", "headless": "headless",
                 "code": "code", "javascript": "javascript", "websocket": "websocket",
                 "whois": "whois", "workflows": "workflow"}
SEVERITIES = ("info", "low", "medium", "high", "critical")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*\.ya?ml$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._:+-]{0,99}$")
INDEX_NAME = ".auditrail-index.json"
DESCRIPTION_MAX = 300


def _tags(raw) -> list[str]:
    items = raw.split(",") if isinstance(raw, str) else raw if isinstance(raw, list) else []
    out = []
    for x in items:
        tag = str(x).strip().lower()
        if tag and TAG_RE.match(tag) and tag not in out:
            out.append(tag)
    return out


def category_of(rel: str) -> str:
    """`http/cves/2021/x.yaml` → `http/cves`; `ssl/x.yaml` → `ssl`."""
    parts = rel.split("/")
    return "/".join(parts[:2]) if len(parts) > 2 else parts[0]


def entry_for(rel: str, doc) -> dict | None:
    """One index entry, or None when the YAML is not a template at all."""
    if not isinstance(doc, dict) or "id" not in doc or not isinstance(doc.get("info"), dict):
        return None
    info = doc["info"]
    tid = str(doc.get("id") or "").strip()
    severity = str(info.get("severity") or "").strip().lower()
    tags = _tags(info.get("tags"))
    protocols = sorted({PROTOCOL_KEYS[k] for k in doc if k in PROTOCOL_KEYS})
    description = " ".join(str(info.get("description") or "").split())[:DESCRIPTION_MAX]
    top = rel.split("/", 1)[0]
    excluded = None
    unsafe = [t for t in tags if t in UNSAFE_TAGS]
    if not ID_RE.match(tid):
        excluded = "the template id has characters the runner does not accept"
    elif not PATH_RE.match(rel) or ".." in rel.split("/"):
        excluded = "the template path has characters the runner does not accept"
    elif top in EXCLUDED_DIRS:
        excluded = EXCLUDED_DIRS[top]
    elif any(p in EXCLUDED_PROTOCOLS for p in protocols):
        excluded = EXCLUDED_DIRS[EXCLUDED_PROTOCOLS[next(p for p in protocols if p in EXCLUDED_PROTOCOLS)]]
    elif unsafe:
        excluded = f"tagged {', '.join(unsafe)}"
    elif severity not in SEVERITIES:
        excluded = "no known severity (the runner always excludes severity unknown)"
    return {"id": tid, "name": " ".join(str(info.get("name") or tid).split())[:200],
            "severity": severity or "unknown", "tags": tags, "category": category_of(rel),
            "protocols": protocols, "path": rel, "description": description,
            "excluded": excluded}


def build(root: str) -> dict:
    import yaml

    entries, skipped = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(d for d in dirnames if not (rel_dir == "." and d in NOT_TEMPLATES)
                             and not d.startswith("."))
        for name in sorted(filenames):
            if not name.endswith((".yaml", ".yml")):
                continue
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                with open(full, encoding="utf-8") as fh:
                    doc = yaml.safe_load(fh)
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                skipped += 1
                continue
            e = entry_for(rel, doc)
            if e is not None:
                entries.append(e)
    seen: dict[str, int] = {}
    for e in entries:
        seen[e["id"]] = seen.get(e["id"], 0) + 1
    for e in entries:
        if seen[e["id"]] > 1 and e["excluded"] is None:
            e["excluded"] = "the same template id appears more than once"
    entries.sort(key=lambda e: (e["id"], e["path"]))
    try:
        with open(os.path.join(root, ".version")) as fh:
            version = fh.read().strip()
    except OSError:
        version = ""
    return {"format": 1, "version": version, "count": len(entries),
            "safe": sum(1 for e in entries if e["excluded"] is None),
            "unparsed_files": skipped, "unsafe_tags": list(UNSAFE_TAGS), "templates": entries}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: build_index.py <nuclei-templates dir>", file=sys.stderr)
        return 2
    root = argv[1]
    index = build(root)
    if not index["version"]:
        print("build_index: <dir>/.version is missing; write it before indexing", file=sys.stderr)
        return 1
    if not index["safe"]:
        print("build_index: no selectable template found; is this a nuclei-templates tree?",
              file=sys.stderr)
        return 1
    tmp = os.path.join(root, INDEX_NAME + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(index, fh, separators=(",", ":"), sort_keys=True)
    os.replace(tmp, os.path.join(root, INDEX_NAME))
    print(f"build_index: {index['count']} templates indexed, {index['safe']} selectable for "
          f"CUSTOM scans, {index['unparsed_files']} files unreadable (version {index['version']})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
