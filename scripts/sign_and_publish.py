#!/usr/bin/env python3
"""
Sign packed `.bobext` archives with the official Ed25519 private key, upload GitHub Releases,
and atomically regenerate `registry.json` preserving `revoked` entries.
"""

from __future__ import annotations
import argparse
import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "registry.json"
REPO_SLUG = "Boby-app/Extensions"


def sign_ed25519(data_path: Path, priv_b64: str) -> tuple[str, str]:
    """Returns (signature_base64, public_key_base64). Uses Python cryptography (Linux/macOS) or macOS CryptoKit."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        raw_priv = base64.b64decode(priv_b64.strip())
        key = Ed25519PrivateKey.from_private_bytes(raw_priv)
        sig = key.sign(data_path.read_bytes())
        pub = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return (base64.b64encode(sig).decode("ascii"), base64.b64encode(pub).decode("ascii"))
    except ImportError:
        swift_code = (
            'import Foundation; import CryptoKit; '
            'let args = CommandLine.arguments; '
            'let privData = Data(base64Encoded: ProcessInfo.processInfo.environment["BOB_PRIV_B64"]!.trimmingCharacters(in: .whitespacesAndNewlines))!; '
            'let key = try Curve25519.Signing.PrivateKey(rawRepresentation: privData); '
            'let payload = try Data(contentsOf: URL(fileURLWithPath: args[1])); '
            'let sig = try key.signature(for: payload); '
            'print(sig.base64EncodedString() + "|" + key.publicKey.rawRepresentation.base64EncodedString())'
        )
        env = dict(os.environ, BOB_PRIV_B64=priv_b64)
        out = subprocess.check_output(["swift", "-e", swift_code, str(data_path)], env=env, text=True).strip()
        sig_b64, pub_b64 = out.split("|", 1)
        return (sig_b64, pub_b64)


def ensure_release_and_upload(tag: str, title: str, notes: str, asset_path: Path) -> str:
    check = subprocess.run(["gh", "release", "view", tag, "--repo", REPO_SLUG], capture_output=True)
    if check.returncode == 0:
        subprocess.run(["gh", "release", "upload", tag, str(asset_path), "--repo", REPO_SLUG, "--clobber"], check=True)
    else:
        subprocess.run(
            ["gh", "release", "create", tag, str(asset_path), "--repo", REPO_SLUG, "--title", title, "--notes", notes],
            check=True,
        )
    return f"https://github.com/{REPO_SLUG}/releases/download/{tag}/{asset_path.name}"


def build_entry(sub: dict, archive_path: Path, download_url: str, sig_b64: str) -> dict:
    raw = archive_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    ext_id = sub["id"]
    with zipfile.ZipFile(archive_path, "r") as zf:
        mf = json.loads(zf.read(f"{ext_id}/manifest.json").decode("utf-8"))

    entry = {
        "id": ext_id,
        "latestVersion": mf["version"],
        "minHostVersion": mf.get("minHostVersion", "0.2.7"),
        "protocolVersion": mf.get("protocolVersion", 2),
        "icon": mf.get("icon", "puzzle-piece"),
        "titleZH": mf["titleZH"],
        "titleEN": mf["titleEN"],
        "summaryZH": mf["summaryZH"],
        "summaryEN": mf["summaryEN"],
        "changelogZH": mf.get("changelogZH", ""),
        "changelogEN": mf.get("changelogEN", ""),
        "author": mf.get("author", sub.get("owner", "Community")),
        "category": mf.get("category", "utility"),
        "lifecycle": mf.get("runtime", {}).get("lifecycle", "onDemand"),
        "permissions": mf.get("permissions", []),
        "downloadURL": download_url,
        "sha256": sha256,
        "ed25519Signature": sig_b64,
        "sizeBytes": len(raw),
        "trustTier": sub.get("trustTier", "community"),
        "sourceRepoURL": sub.get("sourceRepoURL"),
    }
    if sub.get("skinSwatch"):
        entry["skinSwatch"] = sub["skinSwatch"]
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist-dir", type=Path, required=True)
    ap.add_argument("--submissions", nargs="+", type=Path, required=True)
    ap.add_argument("--upload-releases", action="store_true")
    args = ap.parse_args()

    priv_b64 = os.environ.get("BOB_REGISTRY_ED25519_PRIVATE_KEY", "").strip()
    if not priv_b64:
        raise SystemExit("Missing BOB_REGISTRY_ED25519_PRIVATE_KEY environment variable")

    existing_doc = {}
    if REGISTRY_PATH.is_file():
        existing_doc = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    entries_by_id = {e["id"]: e for e in existing_doc.get("extensions", [])}
    pub_b64_out = existing_doc.get("publisherPublicKeyBase64")

    for sub_path in args.submissions:
        sub = json.loads(sub_path.read_text(encoding="utf-8"))
        ext_id = sub["id"]
        ver = sub["version"]
        archive = args.dist_dir / f"{ext_id}-{ver}.bobext"
        if not archive.is_file():
            raise SystemExit(f"Archive not found: {archive}")
        sig_b64, pub_b64 = sign_ed25519(archive, priv_b64)
        pub_b64_out = pub_b64
        tag = f"{ext_id}-v{ver}"
        if args.upload_releases:
            dl_url = ensure_release_and_upload(
                tag=tag,
                title=f"{ext_id} v{ver}",
                notes=f"Official signed Agent Bob extension package `{archive.name}`.\n\n- SHA-256: `{hashlib.sha256(archive.read_bytes()).hexdigest()}`\n- Ed25519 Signature verified by Agent Bob built-in official key.",
                asset_path=archive,
            )
        else:
            dl_url = f"https://github.com/{REPO_SLUG}/releases/download/{tag}/{archive.name}"
        entries_by_id[ext_id] = build_entry(sub, archive, dl_url, sig_b64)
        print(f"SIGNED {ext_id} v{ver} -> {dl_url}")

    new_doc = {
        "schemaVersion": 1,
        "updatedAt": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "publisherPublicKeyBase64": pub_b64_out,
        "mirrorURLs": [],
        "revoked": existing_doc.get("revoked", []),
        "extensions": sorted(entries_by_id.values(), key=lambda e: (0 if e.get("trustTier") == "official" else 1, e["id"])),
    }
    REGISTRY_PATH.write_text(json.dumps(new_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"UPDATED {REGISTRY_PATH} ({len(new_doc['extensions'])} extensions)")


if __name__ == "__main__":
    main()
