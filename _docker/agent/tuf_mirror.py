#!/usr/bin/env python3
"""Offline orbit/osqueryd for `fleetctl package` (#56).

`fleetctl package` always pulls orbit and osqueryd through a TUF client. Pointing it at a
verbatim copy of updates.fleetdm.com stops working about two weeks after the copy is taken,
because the upstream timestamp.json expires, and an air-gapped builder cannot refresh it. Signing
a repository of our own with `fleetctl updates` needs a Fleet EE licence. So this file does it in
two halves:

  fetch   (image build time, WITH internet) downloads the pinned targets from the upstream repo
          and verifies them through the upstream TUF chain: root signatures, then timestamp →
          snapshot → targets by hash, then every target by length and SHA-512.
  serve   (builder runtime, no internet) signs a small repository of its own over exactly
          those files, with long expiries and ed25519 keys kept in the builder's volume, and
          serves it on 127.0.0.1 only. `fleetctl package --update-url/--update-roots` reads it.

The packages are built with `--disable-updates`, so the update URL baked into them is never
contacted by an installed agent; this repository exists only for the build.

Standard library plus `cryptography` (python3-cryptography in the builder image).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import sys
import threading
import urllib.request
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

#: What each package type needs. amd64 only: the API never passes `--arch`.
TARGETS = {
    "linux":   [("orbit", "linux", "orbit"), ("osqueryd", "linux", "osqueryd")],
    "windows": [("orbit", "windows", "orbit.exe"), ("osqueryd", "windows", "osqueryd.exe")],
    "macos":   [("orbit", "macos", "orbit"), ("osqueryd", "macos-app", "osqueryd.app.tar.gz")],
}
REPO_YEARS = 10
#: Re-sign when anything expires sooner than this.
RESIGN_MARGIN_DAYS = 60


def cjson(obj) -> bytes:
    # TUF's canonical JSON (what go-tuf verifies): sorted keys, no whitespace. The metadata
    # written here holds only ASCII strings and integers, where this and OLPC cjson agree.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _iso(d: dt.datetime) -> str:
    return d.astimezone(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts: str) -> dt.datetime:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ── fetch: image build time ────────────────────────────────────────────────────────────

def _get(url: str) -> bytes:
    # The CDN refuses Python's default User-Agent.
    req = urllib.request.Request(url, headers={"User-Agent": "tuf-mirror/1.0"})
    with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310 — a fixed https source
        return r.read()


def _verify(signed_doc: dict, keys: dict, role: dict, what: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    msg = cjson(signed_doc["signed"])
    good = set()
    for sig in signed_doc.get("signatures", []):
        kid = sig.get("keyid")
        if kid not in role["keyids"] or kid not in keys or keys[kid]["keytype"] != "ed25519":
            continue
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[kid]["keyval"]["public"]))
        try:
            pub.verify(bytes.fromhex(sig["sig"]), msg)
            good.add(kid)
        except InvalidSignature:
            pass
    if len(good) < role["threshold"]:
        raise SystemExit(f"{what}: {len(good)} valid signature(s), {role['threshold']} required")


def _meta_ok(raw: bytes, meta: dict, what: str) -> None:
    if "length" in meta and len(raw) != meta["length"]:
        raise SystemExit(f"{what}: length {len(raw)} != {meta['length']}")
    for algo, want in (meta.get("hashes") or {}).items():
        if hashlib.new(algo, raw).hexdigest() != want:
            raise SystemExit(f"{what}: {algo} mismatch")


def fetch(source: str, out: Path, channel: str, platforms: list[str]) -> None:
    source = source.rstrip("/")
    out.mkdir(parents=True, exist_ok=True)
    root = json.loads(_get(f"{source}/root.json"))
    _verify(root, root["signed"]["keys"], root["signed"]["roles"]["root"], "root.json")
    keys, roles = root["signed"]["keys"], root["signed"]["roles"]
    ts_raw = _get(f"{source}/timestamp.json")
    ts = json.loads(ts_raw)
    _verify(ts, keys, roles["timestamp"], "timestamp.json")
    snap_raw = _get(f"{source}/snapshot.json")
    _meta_ok(snap_raw, ts["signed"]["meta"]["snapshot.json"], "snapshot.json")
    snap = json.loads(snap_raw)
    _verify(snap, keys, roles["snapshot"], "snapshot.json")
    tg_raw = _get(f"{source}/targets.json")
    _meta_ok(tg_raw, snap["signed"]["meta"]["targets.json"], "targets.json")
    tg = json.loads(tg_raw)
    _verify(tg, keys, roles["targets"], "targets.json")
    now = dt.datetime.now(dt.timezone.utc)
    for name, doc in (("timestamp", ts), ("snapshot", snap), ("targets", tg)):
        if _parse(doc["signed"]["expires"]) < now:
            raise SystemExit(f"upstream {name}.json has expired")

    manifest = []
    for plat in platforms:
        for name, tuf_platform, filename in TARGETS[plat]:
            path = f"{name}/{tuf_platform}/{channel}/{filename}"
            meta = tg["signed"]["targets"].get(path)
            if meta is None:
                raise SystemExit(f"upstream has no target {path}")
            print(f"  fetching {path} ({meta['length'] // 1_000_000} MB)", flush=True)
            raw = _get(f"{source}/targets/{path}")
            _meta_ok(raw, meta, path)
            dest = out / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            manifest.append({"path": path, "name": name, "platform": tuf_platform,
                             "version": (meta.get("custom") or {}).get("version"),
                             "length": meta["length"], "hashes": meta["hashes"]})
    (out / "manifest.json").write_text(json.dumps({
        "source": source, "channel": channel, "fetched_at": _iso(now),
        "upstream_targets_version": tg["signed"]["version"], "targets": manifest}, indent=2))
    print(f"verified {len(manifest)} target(s) into {out}")


# ── serve: builder runtime ─────────────────────────────────────────────────────────────

class Repo:
    """A TUF repository of our own over the fetched targets, under `<state>/repository`."""

    ROLES = ("root", "targets", "snapshot", "timestamp")

    def __init__(self, targets_dir: Path, state_dir: Path):
        self.targets_dir = targets_dir
        self.state = state_dir
        self.repo = state_dir / "repository"
        self.keys_dir = state_dir / "keys"

    @property
    def manifest(self) -> dict:
        return json.loads((self.targets_dir / "manifest.json").read_text())

    def versions(self) -> dict:
        out = {}
        for t in self.manifest["targets"]:
            out.setdefault(t["name"], {})[t["platform"]] = t["version"]
        return out

    def roots(self) -> str:
        return (self.repo / "root.json").read_text()

    def ensure(self) -> None:
        """Sign the repository if it is missing, about to expire, or behind the image's
        targets (a newer builder image)."""
        if self._fresh():
            return
        tmp = self.state / "repository.new"
        shutil.rmtree(tmp, ignore_errors=True)
        self._sign(tmp)
        old = self.state / "repository.old"
        shutil.rmtree(old, ignore_errors=True)
        if self.repo.exists():
            self.repo.rename(old)
        tmp.rename(self.repo)
        shutil.rmtree(old, ignore_errors=True)

    def _fresh(self) -> bool:
        try:
            stamp = json.loads((self.repo / ".source").read_text())
            if stamp != self.manifest.get("fetched_at"):
                return False
            horizon = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=RESIGN_MARGIN_DAYS)
            for role in self.ROLES:
                doc = json.loads((self.repo / f"{role}.json").read_text())
                if _parse(doc["signed"]["expires"]) < horizon:
                    return False
            return True
        except (OSError, ValueError, KeyError):
            return False

    def _key(self, role: str):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.keys_dir, 0o700)
        f = self.keys_dir / f"{role}.ed25519"
        if f.exists():
            priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(f.read_text().strip()))
        else:
            priv = Ed25519PrivateKey.generate()
            raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
            f.write_text(raw.hex())
            os.chmod(f, 0o600)
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw).hex()
        key = {"keytype": "ed25519", "scheme": "ed25519",
               "keyid_hash_algorithms": ["sha256", "sha512"], "keyval": {"public": pub}}
        return priv, hashlib.sha256(cjson(key)).hexdigest(), key

    def _sign(self, dest: Path) -> None:
        dest.mkdir(parents=True)
        now = dt.datetime.now(dt.timezone.utc)
        expires = _iso(now + dt.timedelta(days=365 * REPO_YEARS))
        # A fresh version each time so a TUF client with older cached metadata never sees a
        # rollback; nothing here keeps a cache, but it costs nothing.
        version = int(now.timestamp())
        keys = {role: self._key(role) for role in self.ROLES}

        def doc(signed: dict, role: str) -> bytes:
            priv, kid, _ = keys[role]
            sig = priv.sign(cjson(signed)).hex()
            return json.dumps({"signed": signed, "signatures": [{"keyid": kid, "sig": sig}]},
                              indent=1).encode()

        root = {"_type": "root", "spec_version": "1.0", "version": 1, "expires": expires,
                "consistent_snapshot": False,
                "keys": {kid: key for _, kid, key in keys.values()},
                "roles": {role: {"keyids": [keys[role][1]], "threshold": 1} for role in self.ROLES}}
        (dest / "root.json").write_bytes(doc(root, "root"))

        targets = {}
        for t in self.manifest["targets"]:
            src = self.targets_dir / t["path"]
            link = dest / "targets" / t["path"]
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(src, link)
            targets[t["path"]] = {"length": t["length"], "hashes": t["hashes"],
                                  "custom": {"version": t["version"]}}
        tg_raw = doc({"_type": "targets", "spec_version": "1.0", "version": version,
                      "expires": expires, "targets": targets}, "targets")
        (dest / "targets.json").write_bytes(tg_raw)
        snap_raw = doc({"_type": "snapshot", "spec_version": "1.0", "version": version,
                        "expires": expires, "meta": {"targets.json": {
                            "length": len(tg_raw), "version": version,
                            "hashes": {"sha512": hashlib.sha512(tg_raw).hexdigest()}}}}, "snapshot")
        (dest / "snapshot.json").write_bytes(snap_raw)
        (dest / "timestamp.json").write_bytes(doc({
            "_type": "timestamp", "spec_version": "1.0", "version": version, "expires": expires,
            "meta": {"snapshot.json": {"length": len(snap_raw), "version": version,
                                       "hashes": {"sha512": hashlib.sha512(snap_raw).hexdigest()}}}},
            "timestamp"))
        (dest / ".source").write_text(json.dumps(self.manifest.get("fetched_at")))

    def serve(self, port: int) -> ThreadingHTTPServer:
        class Quiet(SimpleHTTPRequestHandler):
            def log_message(self, *a):  # noqa: D401 — fleetctl's own output is enough
                pass
        httpd = ThreadingHTTPServer(("127.0.0.1", port), partial(Quiet, directory=str(self.repo)))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download and verify the pinned targets (needs internet)")
    f.add_argument("--source", default="https://updates.fleetdm.com")
    f.add_argument("--channel", default="stable")
    f.add_argument("--platforms", default="linux,windows,macos")
    f.add_argument("--out", required=True, type=Path)
    s = sub.add_parser("sign", help="(re)sign the local repository")
    s.add_argument("--targets", required=True, type=Path)
    s.add_argument("--state", required=True, type=Path)
    a = p.parse_args(argv)
    if a.cmd == "fetch":
        fetch(a.source, a.out, a.channel, [x for x in a.platforms.split(",") if x])
    else:
        repo = Repo(a.targets, a.state)
        repo.ensure()
        print(repo.repo)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
