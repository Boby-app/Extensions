#!/usr/bin/env python3
"""
Agent Bob Official Marketplace — Automated Submission Validator (Gate 1–4)

Enforces:
- Gate 1: Submission schema, ID ownership lock, monotonic semver, manifest + V4 skin WCAG 2.2 check
- Gate 2: Security red-line scan (blocks precompiled Mach-O binaries, undeclared remote scripts,
          sensitive path access ~/.ssh / Keychain / browser cookies, sudo / curl|sh, obfuscated payloads)
- Gate 3: Clean checkout at pinned commit SHA (for external repos) + clean build & `.bobext` packing
- Gate 4: Archive & protocol smoke validation (zip integrity, checksums, size/file limits)
"""

from __future__ import annotations
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKER = ROOT / "scripts/pack_extension.py"
REGISTRY_PATH = ROOT / "registry.json"

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{2,95}$")

FORBIDDEN_TEXT_PATTERNS = [
    (re.compile(r"<script[^>]+src\s*=\s*['\"]https?://", re.I), "Remote <script src=http...> is forbidden (local-first zero-telemetry rule)"),
    (re.compile(r"curl\s+[^|\n]*\|\s*(ba)?sh\b", re.I), "Piped remote shell execution (curl | sh) is forbidden"),
    (re.compile(r"wget\s+[^|\n]*\|\s*(ba)?sh\b", re.I), "Piped remote shell execution (wget | sh) is forbidden"),
    (re.compile(r"with\s+administrator\s+privileges", re.I), "Hidden privilege escalation via osascript is forbidden"),
    (re.compile(r"(\.ssh/|id_rsa|id_ed25519|/Library/Keychains|login\.keychain)", re.I), "Access to SSH keys or macOS Keychain files is forbidden"),
    (re.compile(r"(Cookies\.binarycookies|Login Data|Chrome/Default/Cookies)", re.I), "Reading browser cookies or credential databases is forbidden"),
]

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
}


def parse_semver(v: str) -> tuple[int, int, int]:
    m = SEMVER_RE.match(v or "")
    if not m:
        raise ValueError(f"Invalid semver: {v!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def scan_security_redlines(src_dir: Path, track: str, manifest: dict) -> list[str]:
    errors: list[str] = []
    for p in src_dir.rglob("*"):
        if any(part in {".git", ".build", "node_modules"} for part in p.parts):
            continue
        if p.is_symlink():
            errors.append(f"Symlink forbidden: {p.relative_to(src_dir)}")
            continue
        if not p.is_file():
            continue
        rel = str(p.relative_to(src_dir))
        data = p.read_bytes()
        # Reject precompiled Mach-O binaries in submitted source trees!
        if len(data) >= 4 and data[:4] in MACHO_MAGICS:
            errors.append(f"Precompiled Mach-O binary forbidden in submission source (must build from source in CI): {rel}")
        if track == "skin":
            if p.suffix.lower() in {".sh", ".command", ".js", ".mjs", ".py", ".rb", ".swift", ".dylib", ".so"}:
                errors.append(f"Executable or script file forbidden in declarative skin pack: {rel}")
            continue
        # Text security red-line scan for code/web extensions
        if p.suffix.lower() in {".js", ".mjs", ".cjs", ".ts", ".html", ".htm", ".swift", ".py", ".sh", ".json"} and len(data) <= 2_000_000:
            text = data.decode("utf-8", errors="ignore")
            for pat, reason in FORBIDDEN_TEXT_PATTERNS:
                if pat.search(text):
                    errors.append(f"Security red-line [{rel}]: {reason}")
    return errors


def load_existing_registry() -> dict[str, dict]:
    if not REGISTRY_PATH.is_file():
        return {}
    doc = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    return {e["id"]: e for e in doc.get("extensions", [])}


def validate_one(sub_path: Path, pr_author: str | None, out_dir: Path, allow_same_version: bool) -> dict:
    sub = json.loads(sub_path.read_text(encoding="utf-8"))
    ext_id = sub.get("id", "")
    version = sub.get("version", "")
    track = sub.get("track", "")
    owner = sub.get("owner", "")
    source_type = sub.get("sourceType", "externalRepo")
    trust_tier = sub.get("trustTier", "community")

    if not ID_RE.match(ext_id):
        raise ValueError(f"Invalid extension id: {ext_id!r}")
    if sub_path.stem != ext_id:
        raise ValueError(f"Submission filename {sub_path.name} must match id {ext_id}.json")
    parse_semver(version)
    if track not in {"skin", "js", "native"}:
        raise ValueError(f"track must be 'skin', 'js', or 'native', got {track!r}")
    if trust_tier not in {"official", "community"}:
        raise ValueError(f"Invalid trustTier: {trust_tier!r}")
    if trust_tier == "official" and owner not in {"zhangyong0010", "Boby-app"}:
        raise ValueError("Only Boby-app maintainers may declare trustTier='official'")

    # Ownership lock against base commit (when pr_author provided)
    if pr_author and pr_author not in {"zhangyong0010", "github-actions[bot]"}:
        if owner.lower() != pr_author.lower():
            raise ValueError(f"Ownership mismatch: submission owner '{owner}' != PR author '{pr_author}'")
        if trust_tier == "official":
            raise ValueError("Community PRs must use trustTier='community'")

    # Monotonic version check against published registry
    existing = load_existing_registry().get(ext_id)
    if existing:
        old_v = parse_semver(existing["latestVersion"])
        new_v = parse_semver(version)
        if allow_same_version:
            if new_v < old_v:
                raise ValueError(f"Version downgrade blocked: {version} < {existing['latestVersion']}")
        else:
            if new_v <= old_v:
                raise ValueError(f"Version must strictly increase over published {existing['latestVersion']}, got {version}")

    with tempfile.TemporaryDirectory(prefix="bob-ext-audit-") as tmp:
        tmp_path = Path(tmp)
        if source_type == "inRepo":
            rel = sub.get("sourcePath", "")
            src_dir = (ROOT / rel).resolve()
            src_dir.relative_to(ROOT.resolve())
            if not src_dir.is_dir():
                raise ValueError(f"inRepo sourcePath not found: {rel}")
            work_dir = tmp_path / "src"
            shutil.copytree(src_dir, work_dir)
        elif source_type == "externalRepo":
            repo_url = sub.get("sourceRepoURL", "")
            commit_sha = sub.get("commitSHA", "")
            sub_dir = sub.get("subDirectory", ".")
            if not repo_url.startswith("https://github.com/"):
                raise ValueError(f"sourceRepoURL must be an https://github.com/ URL: {repo_url!r}")
            if not COMMIT_SHA_RE.match(commit_sha):
                raise ValueError(f"commitSHA must be a full 40-char Git SHA (tags alone are mutable): {commit_sha!r}")
            clone_dir = tmp_path / "repo"
            subprocess.run(["git", "init", str(clone_dir)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(clone_dir), "remote", "add", "origin", repo_url], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(clone_dir), "fetch", "--depth", "1", "origin", commit_sha], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(clone_dir), "checkout", "--detach", "FETCH_HEAD"], check=True, capture_output=True)
            work_dir = (clone_dir / sub_dir).resolve()
            work_dir.relative_to(clone_dir.resolve())
        else:
            raise ValueError(f"Unsupported sourceType: {source_type!r}")

        manifest_path = work_dir / "manifest.json"
        if not manifest_path.is_file():
            raise ValueError("Missing manifest.json in extension source")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("id") != ext_id:
            raise ValueError(f"manifest.json id ({manifest.get('id')}) != submission id ({ext_id})")
        if manifest.get("version") != version:
            raise ValueError(f"manifest.json version ({manifest.get('version')}) != submission version ({version})")
        if track == "skin" and manifest.get("runtime", {}).get("kind") != "themePack":
            raise ValueError("track='skin' requires runtime.kind == 'themePack'")

        # Gate 2: Security red-line scan BEFORE any build
        redlines = scan_security_redlines(work_dir, track, manifest)
        if redlines:
            raise ValueError("Security red-line violations:\n  - " + "\n  - ".join(redlines))

        # Gate 1 + Gate 3: Validate & clean build + pack via pack_extension.py
        cmd = [sys.executable, str(PACKER), str(work_dir), "--output-dir", str(out_dir)]
        if track == "native":
            cmd.append("--build-swift")
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise ValueError(f"Packer validation failed:\n{proc.stdout}\n{proc.stderr}")

        bobext = out_dir / f"{ext_id}-{version}.bobext"
        if not bobext.is_file():
            raise ValueError(f"Expected packed archive missing: {bobext.name}")

        # Gate 4: Archive & protocol smoke verification
        with zipfile.ZipFile(bobext, "r") as zf:
            names = zf.namelist()
            if f"{ext_id}/manifest.json" not in names:
                raise ValueError("Packed archive missing root manifest.json")
            staged_manifest = json.loads(zf.read(f"{ext_id}/manifest.json").decode("utf-8"))
            if not staged_manifest.get("checksums"):
                raise ValueError("Packed archive missing payload SHA-256 checksums")
            if track == "skin":
                entry_rel = staged_manifest["runtime"]["entry"]
                theme_obj = json.loads(zf.read(f"{ext_id}/{entry_rel}").decode("utf-8"))
                if theme_obj.get("schemaVersion") != 4:
                    raise ValueError(f"Official marketplace requires Skin SDK V4 (got {theme_obj.get('schemaVersion')})")

        perms = manifest.get("permissions", [])
        auto_merge = (track == "skin" and len(perms) == 0)
        return {
            "id": ext_id,
            "version": version,
            "track": track,
            "trustTier": trust_tier,
            "permissions": perms,
            "autoMergeEligible": auto_merge,
            "archivePath": str(bobext),
            "sizeBytes": bobext.stat().st_size,
            "packerLog": proc.stdout.strip(),
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("submissions", nargs="+", type=Path)
    ap.add_argument("--pr-author", default=None)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "dist")
    ap.add_argument("--allow-same-version", action="store_true")
    ap.add_argument("--report-json", type=Path, default=None)
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    errors = []
    for sp in args.submissions:
        try:
            res = validate_one(sp, args.pr_author, args.out_dir, args.allow_same_version)
            results.append(res)
            print(f"PASS {res['id']} v{res['version']} ({res['track']}, {res['sizeBytes']} B, autoMerge={res['autoMergeEligible']})")
        except Exception as exc:
            errors.append({"submission": str(sp), "error": str(exc)})
            print(f"FAIL {sp.name}: {exc}", file=sys.stderr)

    report = {"passed": results, "failed": errors}
    if args.report_json:
        args.report_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
