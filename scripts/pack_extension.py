#!/usr/bin/env python3
"""
Pack an Agent Bob standalone extension directory into a `.bobext` archive.

Features:
- Validates manifest.json schema (id, version, protocolVersion=2, runtime.entry)
- Rejects symlinks and excludes build/SCM clutter (.git, .build, Sources, Package.*, .DS_Store)
- Computes SHA-256 checksums for every packaged payload file and writes them into staged manifest.json
- Produces `<output-dir>/<id>-<version>.bobext` (standard ZIP)
- Prints archive SHA-256, byte size, and an optional Phase 2 `registry.json` entry snippet
"""

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PROTECTED_SKIN_ICON_STEMS = {
    "bob-menubar",
    "bob-sentinel",
    "shield-warning",
    "shield-alert",
    "lock",
    "trash",
    "warning",
    "exclamation",
}

RESERVED_MAIN_MODULE_ICONS = {
    "home",          # Overview
    "broom",         # Smart Cleanup
    "squares-four",  # Applications
    "shield-check",  # Privacy Guard
    "puzzle-piece",  # Extensions
    "scroll-text",   # Activity
    "gear-six",      # Settings
}

ALLOWED_VARIANT_KEYS = {
    "canvas", "sidebar", "card", "elevatedCard",
    "textPrimary", "textSecondary", "textMuted",
    "accent", "accentTop", "accentMid", "accentBottom", "onAccentInk", "accentInk",
    "selectionFill", "selectionInk", "heroGlow",
    "warning", "critical", "success",
    "chartPrimary", "chartSecondary", "chartPalette",
    "subtleFill", "subtleBorder", "cardBorder",
    "windowWashOpacity", "cardCornerRadius", "controlCornerRadius",
    "cardMaterial", "cardOpacity", "buttonStyle", "surfaceGrain",
    "backgroundImage", "backgroundImageMode", "backgroundOpacity", "backgroundBlur",
    "backgroundGradient", "backgroundGradientAngle", "backgroundRadialGlow",
    # Skin SDK v3 rich visual layers (legacy-only in v4)
    "fontPersonality", "cardBorderWidth", "cardShadowStyle", "cardShadowColor",
    "progressStyle", "backgroundScrimColor", "backgroundScrimOpacity", "backgroundVignette",
    "backgroundPattern", "sidebarPattern", "sidebarImage", "sidebarImageOpacity",
    "sidebarTextOverride", "cornerArt", "windowTopAccentBar",
    "ambientEffect", "ambientColor", "ambientOpacity",
    "stageBackdrop", "stageBackdropColors", "timeOfDayBackgrounds", "stateReactions",
    # Skin SDK v4 controlled geometry, sidebar material, roles, safe-zone artLayers & motion
    "shapeFamily", "sidebarMaterial", "roles", "artLayers", "motion",
}

V4_RETIRED_VARIANT_KEYS = {
    "cornerArt", "windowTopAccentBar", "stageBackdrop", "stageBackdropColors",
    "sidebarImage", "sidebarImageOpacity", "sidebarTextOverride",
    "ambientEffect", "ambientColor", "ambientOpacity", "stateReactions",
    "cardCornerRadius", "controlCornerRadius",
}

ALLOWED_ROLE_NAMES = {
    "canvas", "hero", "card", "nested", "notice",
    "sidebar", "sidebarSelected",
    "primaryButton", "secondaryButton", "segment", "search", "toggle",
    "status", "warning", "critical", "success", "chart",
}

ALLOWED_ROLE_KEYS = {"fill", "text", "secondary", "muted", "icon", "border", "indicator", "focus"}
OPAQUE_ONLY_VARIANT_COLOR_KEYS = {
    "canvas", "sidebar", "card", "elevatedCard",
    "textPrimary", "textSecondary", "textMuted",
    "onAccentInk", "accentInk", "selectionInk",
}

COLOR_HEX_RE = re.compile(r"^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$")
COLOR_REF_RE = re.compile(r"^\$([A-Za-z][A-Za-z0-9_-]*)(?:/([0-9]{1,3})%)?$")


def inspect_image_header(path: Path) -> tuple:
    """Validate real static image magic bytes (PNG/JPEG/WebP), reject APNG/animated WebP, and extract pixel dimensions."""
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"Image file too small or corrupted: {path.name}")
    # PNG (also reject APNG with acTL chunk before IDAT)
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        w, h = struct.unpack(">II", data[16:24])
        off = 8
        while off + 8 <= len(data):
            clen = struct.unpack(">I", data[off : off + 4])[0]
            ctype = data[off + 4 : off + 8]
            if ctype == b"acTL":
                raise ValueError(f"Animated PNG (APNG) is forbidden in static skin assets: {path.name}")
            if ctype == b"IDAT":
                break
            off += 12 + clen
        return ("png", w, h)
    # JPEG
    if data[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            i += 2
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack(">HH", data[i + 3 : i + 7])
                return ("jpeg", w, h)
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > len(data):
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2:
                break
            i += seg_len
        raise ValueError(f"Could not read JPEG SOF dimensions: {path.name}")
    # WebP (RIFF....WEBP; reject VP8X animation flag 0x02 or ANIM chunk)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8X" and len(data) >= 30:
            if (data[20] & 0x02) != 0:
                raise ValueError(f"Animated WebP is forbidden in static skin assets: {path.name}")
            off = 12
            while off + 8 <= len(data):
                if data[off : off + 4] == b"ANIM":
                    raise ValueError(f"Animated WebP (ANIM) is forbidden in static skin assets: {path.name}")
                csize = struct.unpack("<I", data[off + 4 : off + 8])[0]
                off += 8 + csize + (csize & 1)
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return ("webp", w, h)
        if chunk == b"VP8L" and len(data) >= 25:
            bits = int.from_bytes(data[21:25], "little")
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return ("webp", w, h)
        if chunk == b"VP8 " and len(data) >= 30:
            if (data[20] & 0x01) != 0 or data[23:26] != b"\x9d\x01\x2a":
                raise ValueError(f"Invalid VP8 keyframe header in WebP: {path.name}")
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            if w <= 0 or h <= 0:
                raise ValueError(f"Non-positive VP8 WebP dimensions {w}x{h}: {path.name}")
            return ("webp", w, h)
        raise ValueError(f"Unsupported or truncated WebP chunk ({chunk!r}): {path.name}")
    raise ValueError(f"Unsupported or invalid image magic bytes: {path.name}")


def _parse_json_no_duplicates(text: str):
    def _reject_dup(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key '{k}'")
            obj[k] = v
        return obj

    def _reject_nonfinite(tok):
        raise ValueError(f"Non-finite JSON number constant '{tok}'")

    return json.loads(text, object_pairs_hook=_reject_dup, parse_constant=_reject_nonfinite)


def validate_color_token(val: object, palette: dict[str, str], field: str, errors: list[str]) -> None:
    if not isinstance(val, str):
        errors.append(f"{field}: expected color string, got {type(val).__name__}")
        return
    if COLOR_HEX_RE.match(val):
        return
    m = COLOR_REF_RE.match(val)
    if m:
        token_name = m.group(1)
        alpha_pct = m.group(2)
        if token_name not in palette:
            errors.append(f"{field}: references undefined $palette token '${token_name}'")
        if alpha_pct is not None and int(alpha_pct) > 100:
            errors.append(f"{field}: opacity '{alpha_pct}%' must be between 0% and 100%")
        return
    errors.append(f"{field}: invalid color token '{val}' (expected #RRGGBB or $palette[/NN%])")


def validate_skin_asset(src_dir: Path, rel_path: str, allowed_exts: set[str], max_bytes: int, is_image: bool, field: str, errors: list[str]) -> None:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith(("/", "~")) or ".." in Path(rel_path).parts:
        errors.append(f"{field}: unsafe asset path '{rel_path}'")
        return
    candidate = (src_dir / rel_path).resolve()
    try:
        candidate.relative_to(src_dir.resolve())
    except ValueError:
        errors.append(f"{field}: asset escapes skin root '{rel_path}'")
        return
    if not candidate.is_file() or candidate.is_symlink():
        errors.append(f"{field}: asset file missing or symlink '{rel_path}'")
        return
    if candidate.suffix.lower().lstrip(".") not in allowed_exts:
        errors.append(f"{field}: disallowed extension '{candidate.suffix}' for '{rel_path}'")
        return
    size = candidate.stat().st_size
    if size <= 0 or size > max_bytes:
        errors.append(f"{field}: asset size {size} bytes out of limit (max {max_bytes} bytes)")
        return
    if is_image:
        try:
            _, w, h = inspect_image_header(candidate)
            if w <= 0 or h <= 0 or w > 4096 or h > 4096:
                errors.append(f"{field}: image dimensions {w}x{h} out of valid range (1..4096)")
        except ValueError as exc:
            errors.append(f"{field}: {exc}")


def validate_theme_pack(src_dir: Path, entry_rel: str, manifest: dict) -> None:
    errors: list[str] = []
    if manifest.get("permissions"):
        errors.append("themePack must declare empty permissions: [] (declarative skins require zero system permissions)")

    entry_file = src_dir / entry_rel
    try:
        theme = _parse_json_no_duplicates(entry_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid theme JSON ({entry_rel}): {exc}") from exc

    if not isinstance(theme, dict):
        raise ValueError(f"{entry_rel} root must be a JSON object")

    schema_version = theme.get("schemaVersion")
    if schema_version not in (1, 2, 3, 4):
        errors.append(f"schemaVersion must be 1, 2, 3, or 4, got {schema_version!r}")

    is_v4 = schema_version == 4

    if schema_version in (2, 3, 4) and "companion" in theme:
        errors.append("Immutable Host IP violation: Skin SDK v2+ forbids 'companion' overrides (Overview Live 2D Bob, Menu Bar, Sentinel & Dock icons are protected host identity)")

    allowed_root = {"$schema", "schemaVersion", "extends", "supportedAppearances", "defaultPresetID", "palette", "light", "dark", "presets", "icons", "sounds"}
    if schema_version == 1:
        allowed_root.add("companion")
    unknown_root = sorted(set(theme.keys()) - allowed_root)
    if unknown_root:
        errors.append(f"Unknown top-level keys in {entry_rel}: {', '.join(unknown_root)}")

    palette: dict[str, str] = {}
    raw_palette = theme.get("palette")
    if raw_palette is not None:
        if not isinstance(raw_palette, dict):
            errors.append("palette must be an object mapping token names to #hex colors")
        else:
            for k, v in raw_palette.items():
                if not isinstance(v, str) or not COLOR_HEX_RE.match(v):
                    errors.append(f"palette.{k}: invalid hex color {v!r}")
                else:
                    palette[k] = v

    def check_variant(vobj: object, prefix: str) -> None:
        if vobj is None:
            return
        if not isinstance(vobj, dict):
            errors.append(f"{prefix}: must be a JSON object")
            return
        unknown = sorted(set(vobj.keys()) - ALLOWED_VARIANT_KEYS)
        if unknown:
            errors.append(f"{prefix}: unknown keys {', '.join(unknown)}")
        if is_v4:
            retired_present = sorted(set(vobj.keys()) & V4_RETIRED_VARIANT_KEYS)
            for rk in retired_present:
                errors.append(f"{prefix}.{rk}: retired in Skin SDK V4 (use shapeFamily/roles/artLayers/motion)")
            if vobj.get("cardShadowStyle") == "hardOffset":
                errors.append(f"{prefix}.cardShadowStyle: 'hardOffset' is retired in Skin SDK V4 (use 'soft' or 'none')")
        color_fields = {
            "canvas", "sidebar", "card", "elevatedCard",
            "textPrimary", "textSecondary", "textMuted",
            "accent", "accentTop", "accentMid", "accentBottom", "onAccentInk", "accentInk",
            "selectionFill", "selectionInk", "heroGlow",
            "warning", "critical", "success",
            "chartPrimary", "chartSecondary", "subtleFill", "subtleBorder", "cardBorder",
            "cardShadowColor", "backgroundScrimColor", "sidebarTextOverride", "ambientColor",
        }
        for k in color_fields:
            if k in vobj and vobj[k] is not None:
                validate_color_token(vobj[k], palette, f"{prefix}.{k}", errors)
                if is_v4 and k in OPAQUE_ONLY_VARIANT_COLOR_KEYS and isinstance(vobj[k], str):
                    if "/" in vobj[k] or (vobj[k].startswith("#") and len(vobj[k]) == 9):
                        errors.append(f"{prefix}.{k}: alpha channel not allowed on opaque base/text color in V4")
        if "shapeFamily" in vobj and vobj["shapeFamily"] not in (None, "crisp", "standard", "soft"):
            errors.append(f"{prefix}.shapeFamily: must be crisp | standard | soft")
        if "sidebarMaterial" in vobj and vobj["sidebarMaterial"] not in (None, "solid", "frost", "glass"):
            errors.append(f"{prefix}.sidebarMaterial: must be solid | frost | glass")
        if "roles" in vobj and vobj["roles"] is not None:
            robj = vobj["roles"]
            if not isinstance(robj, dict):
                errors.append(f"{prefix}.roles: must be an object")
            else:
                for rname, rspec in robj.items():
                    if rname not in ALLOWED_ROLE_NAMES:
                        errors.append(f"{prefix}.roles.{rname}: unknown role name")
                        continue
                    if not isinstance(rspec, dict):
                        errors.append(f"{prefix}.roles.{rname}: must be an object")
                        continue
                    bad_rk = sorted(set(rspec.keys()) - ALLOWED_ROLE_KEYS)
                    if bad_rk:
                        errors.append(f"{prefix}.roles.{rname}: unknown keys {', '.join(bad_rk)}")
                    for rk, rval in rspec.items():
                        if rval is not None and rk in ALLOWED_ROLE_KEYS:
                            validate_color_token(rval, palette, f"{prefix}.roles.{rname}.{rk}", errors)
                            if is_v4 and rk in ("text", "secondary", "muted") and isinstance(rval, str):
                                if "/" in rval or (rval.startswith("#") and len(rval) == 9):
                                    errors.append(f"{prefix}.roles.{rname}.{rk}: alpha not allowed on text ink in V4")
        if "artLayers" in vobj and vobj["artLayers"] is not None:
            layers = vobj["artLayers"]
            if not isinstance(layers, list) or len(layers) > 3:
                errors.append(f"{prefix}.artLayers: expected array of at most 3 items")
            else:
                allowed_layer_keys = {"slot", "scenes", "image", "compactImage", "focusRect", "minSize", "opacity", "fallback"}
                for idx, layer in enumerate(layers):
                    if not isinstance(layer, dict):
                        errors.append(f"{prefix}.artLayers[{idx}]: must be an object")
                        continue
                    bad_lk = sorted(set(layer.keys()) - allowed_layer_keys)
                    if bad_lk:
                        errors.append(f"{prefix}.artLayers[{idx}]: unknown keys {', '.join(bad_lk)}")
                    if layer.get("slot") not in ("canvasMargin", "heroFarEdge", "sidebarGap", "emptyIllustration"):
                        errors.append(f"{prefix}.artLayers[{idx}].slot: invalid slot")
                    validate_skin_asset(src_dir, layer.get("image"), {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.artLayers[{idx}].image", errors)
                    if layer.get("compactImage"):
                        validate_skin_asset(src_dir, layer["compactImage"], {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.artLayers[{idx}].compactImage", errors)
                    if "scenes" in layer and layer["scenes"] is not None:
                        sc = layer["scenes"]
                        if not isinstance(sc, list) or not sc or len(set(sc)) != len(sc) or any(s not in ("overview", "workspace", "empty") for s in sc):
                            errors.append(f"{prefix}.artLayers[{idx}].scenes: expected non-empty unique subset of overview|workspace|empty")
                    if "focusRect" in layer and layer["focusRect"] is not None:
                        fr = layer["focusRect"]
                        if (not isinstance(fr, list) or len(fr) != 4 or any(not isinstance(n, (int, float)) or not math.isfinite(n) for n in fr)
                                or fr[0] < 0 or fr[1] < 0 or fr[2] <= 0 or fr[3] <= 0 or fr[0] + fr[2] > 1.0001 or fr[1] + fr[3] > 1.0001):
                            errors.append(f"{prefix}.artLayers[{idx}].focusRect: invalid normalized rect [x,y,w,h]")
                    if "minSize" in layer and layer["minSize"] is not None:
                        ms = layer["minSize"]
                        if (not isinstance(ms, list) or len(ms) != 2 or any(not isinstance(n, (int, float)) or not math.isfinite(n) for n in ms)
                                or not (48 <= ms[0] <= 480) or not (32 <= ms[1] <= 240)):
                            errors.append(f"{prefix}.artLayers[{idx}].minSize: expected [48..480, 32..240]")
                    if "opacity" in layer and layer["opacity"] is not None:
                        op = layer["opacity"]
                        if not isinstance(op, (int, float)) or not math.isfinite(op) or not (0.0 <= op <= 1.0):
                            errors.append(f"{prefix}.artLayers[{idx}].opacity: must be in 0..1")
                    if "fallback" in layer and layer["fallback"] not in (None, "toneOnly", "hidden"):
                        errors.append(f"{prefix}.artLayers[{idx}].fallback: must be toneOnly | hidden")
        if "motion" in vobj and vobj["motion"] is not None:
            mot = vobj["motion"]
            if not isinstance(mot, dict):
                errors.append(f"{prefix}.motion: must be an object")
            else:
                bad_mk = sorted(set(mot.keys()) - {"effect", "slot", "color", "opacity", "periodSeconds", "reactions"})
                if bad_mk:
                    errors.append(f"{prefix}.motion: unknown keys {', '.join(bad_mk)}")
                if mot.get("effect") not in ("none", "snow", "petals", "bokeh", "stars", "drift"):
                    errors.append(f"{prefix}.motion.effect: invalid effect")
                if mot.get("slot") not in (None, "canvasMargin", "heroFarEdge", "sidebarGap", "emptyIllustration"):
                    errors.append(f"{prefix}.motion.slot: invalid slot")
                if mot.get("color") is not None:
                    validate_color_token(mot["color"], palette, f"{prefix}.motion.color", errors)
                if mot.get("opacity") is not None:
                    op = mot["opacity"]
                    if not isinstance(op, (int, float)) or not math.isfinite(op) or not (0.0 <= op <= 0.18):
                        errors.append(f"{prefix}.motion.opacity: must be in 0..0.18")
                if mot.get("periodSeconds") is not None:
                    ps = mot["periodSeconds"]
                    if not isinstance(ps, (int, float)) or not math.isfinite(ps) or not (12.0 <= ps <= 60.0):
                        errors.append(f"{prefix}.motion.periodSeconds: must be in 12..60")
                if mot.get("reactions") is not None:
                    rx = mot["reactions"]
                    if not isinstance(rx, dict):
                        errors.append(f"{prefix}.motion.reactions: must be an object")
                    else:
                        if rx.get("durationMs") is not None and not (0 <= rx["durationMs"] <= 600):
                            errors.append(f"{prefix}.motion.reactions.durationMs: must be in 0..600")
                        if rx.get("cooldownSeconds") is not None and rx["cooldownSeconds"] < 10:
                            errors.append(f"{prefix}.motion.reactions.cooldownSeconds: must be >= 10")
        if is_v4:
            for num_k, lo, hi in (
                ("cardBorderWidth", 0.0, 1.0),
                ("surfaceGrain", 0.0, 0.025),
                ("backgroundVignette", 0.0, 0.10),
                ("backgroundScrimOpacity", 0.0, 0.40),
                ("backgroundBlur", 0.0, 24.0),
            ):
                if num_k in vobj and vobj[num_k] is not None:
                    val = vobj[num_k]
                    if not isinstance(val, (int, float)) or not math.isfinite(val) or not (lo <= val <= hi):
                        errors.append(f"{prefix}.{num_k}: must be in {lo}..{hi} in Skin SDK V4")
            for pat_k, pat_max in (("backgroundPattern", 0.08), ("sidebarPattern", 0.04)):
                pat_v = vobj.get(pat_k)
                if isinstance(pat_v, dict) and pat_v.get("opacity") is not None:
                    op = pat_v["opacity"]
                    if not isinstance(op, (int, float)) or not math.isfinite(op) or not (0.0 <= op <= pat_max):
                        errors.append(f"{prefix}.{pat_k}.opacity: must be in 0..{pat_max} in Skin SDK V4")
        for arr_key, max_items in (("backgroundGradient", 4), ("chartPalette", 6), ("stageBackdropColors", 4)):
            if arr_key in vobj and vobj[arr_key] is not None:
                arr = vobj[arr_key]
                if not isinstance(arr, list) or len(arr) < 2 or len(arr) > max_items:
                    errors.append(f"{prefix}.{arr_key}: expected array of 2..{max_items} color tokens")
                else:
                    for idx, item in enumerate(arr):
                        validate_color_token(item, palette, f"{prefix}.{arr_key}[{idx}]", errors)
        if "backgroundRadialGlow" in vobj and vobj["backgroundRadialGlow"] is not None:
            rg = vobj["backgroundRadialGlow"]
            if not isinstance(rg, dict) or "color" not in rg:
                errors.append(f"{prefix}.backgroundRadialGlow: must be an object with 'color'")
            else:
                validate_color_token(rg["color"], palette, f"{prefix}.backgroundRadialGlow.color", errors)
        if "cardMaterial" in vobj and vobj["cardMaterial"] not in (None, "solid", "frost", "glass"):
            errors.append(f"{prefix}.cardMaterial: must be solid | frost | glass")
        if "buttonStyle" in vobj and vobj["buttonStyle"] not in (None, "glossy", "flat", "soft"):
            errors.append(f"{prefix}.buttonStyle: must be glossy | flat | soft")
        if "backgroundImageMode" in vobj and vobj["backgroundImageMode"] not in (None, "fill", "fit", "tile"):
            errors.append(f"{prefix}.backgroundImageMode: must be fill | fit | tile")
        if "fontPersonality" in vobj and vobj["fontPersonality"] not in (None, "system", "rounded", "geometric", "editorialSerif", "monoTech"):
            errors.append(f"{prefix}.fontPersonality: invalid enum value")
        if "cardShadowStyle" in vobj and vobj["cardShadowStyle"] not in (None, "soft", "hardOffset", "none"):
            errors.append(f"{prefix}.cardShadowStyle: must be soft | hardOffset | none")
        if "progressStyle" in vobj and vobj["progressStyle"] not in (None, "solid", "gradient", "striped", "segmented"):
            errors.append(f"{prefix}.progressStyle: must be solid | gradient | striped | segmented")
        if "ambientEffect" in vobj and vobj["ambientEffect"] not in (None, "none", "snow", "petals", "bokeh", "stars", "drift"):
            errors.append(f"{prefix}.ambientEffect: invalid enum value")
        if "stageBackdrop" in vobj and vobj["stageBackdrop"] not in (None, "none", "halo", "bauhaus", "wreath", "anamorphicFlare"):
            errors.append(f"{prefix}.stageBackdrop: invalid enum value")
        for pat_key in ("backgroundPattern", "sidebarPattern"):
            if pat_key in vobj and vobj[pat_key] is not None:
                pat = vobj[pat_key]
                if not isinstance(pat, dict) or pat.get("kind") not in ("none", "bauhausGrid", "dots", "diagonalStripes", "plaid", "halftone", "blueprint"):
                    errors.append(f"{prefix}.{pat_key}: invalid pattern spec")
                else:
                    if pat.get("color"):
                        validate_color_token(pat["color"], palette, f"{prefix}.{pat_key}.color", errors)
                    if pat.get("secondaryColor"):
                        validate_color_token(pat["secondaryColor"], palette, f"{prefix}.{pat_key}.secondaryColor", errors)
        if "windowTopAccentBar" in vobj and vobj["windowTopAccentBar"] is not None:
            bar = vobj["windowTopAccentBar"]
            cols = bar.get("colors") if isinstance(bar, dict) else None
            if not isinstance(cols, list) or len(cols) < 2 or len(cols) > 6:
                errors.append(f"{prefix}.windowTopAccentBar.colors: expected array of 2..6 color tokens")
            else:
                for idx, item in enumerate(cols):
                    validate_color_token(item, palette, f"{prefix}.windowTopAccentBar.colors[{idx}]", errors)
        if "backgroundImage" in vobj and vobj["backgroundImage"]:
            validate_skin_asset(src_dir, vobj["backgroundImage"], {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.backgroundImage", errors)
        if "sidebarImage" in vobj and vobj["sidebarImage"]:
            validate_skin_asset(src_dir, vobj["sidebarImage"], {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.sidebarImage", errors)
        if "timeOfDayBackgrounds" in vobj and vobj["timeOfDayBackgrounds"] is not None:
            tod = vobj["timeOfDayBackgrounds"]
            if not isinstance(tod, dict):
                errors.append(f"{prefix}.timeOfDayBackgrounds: must be an object")
            else:
                for slot in ("day", "dusk", "night"):
                    if tod.get(slot):
                        validate_skin_asset(src_dir, tod[slot], {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.timeOfDayBackgrounds.{slot}", errors)
        if "cornerArt" in vobj and vobj["cornerArt"] is not None:
            arts = vobj["cornerArt"]
            if not isinstance(arts, list) or len(arts) > 3:
                errors.append(f"{prefix}.cornerArt: expected array of at most 3 items")
            else:
                for idx, art in enumerate(arts):
                    if not isinstance(art, dict) or art.get("anchor") not in ("topLeading", "topTrailing", "bottomLeading", "bottomTrailing", "sidebarBottom"):
                        errors.append(f"{prefix}.cornerArt[{idx}]: invalid anchor")
                    else:
                        validate_skin_asset(src_dir, art.get("image"), {"png", "jpg", "jpeg", "webp"}, 8 * 1024 * 1024, True, f"{prefix}.cornerArt[{idx}].image", errors)

    check_variant(theme.get("light"), "light")
    check_variant(theme.get("dark"), "dark")

    presets = theme.get("presets")
    if presets is not None:
        if not isinstance(presets, list) or len(presets) > 8:
            errors.append("presets must be an array of at most 8 items")
        else:
            seen_ids: set[str] = set()
            for idx, preset in enumerate(presets):
                if not isinstance(preset, dict):
                    errors.append(f"presets[{idx}] must be an object")
                    continue
                pid = preset.get("id", "")
                if not pid or pid in seen_ids:
                    errors.append(f"presets[{idx}].id must be non-empty and unique")
                seen_ids.add(pid)
                if not isinstance(preset.get("titleZH"), str) or not preset.get("titleZH", "").strip():
                    errors.append(f"presets[{idx}].titleZH must be a non-empty string")
                if not isinstance(preset.get("titleEN"), str) or not preset.get("titleEN", "").strip():
                    errors.append(f"presets[{idx}].titleEN must be a non-empty string")
                check_variant(preset.get("light"), f"presets[{idx}].light")
                check_variant(preset.get("dark"), f"presets[{idx}].dark")

    supported_apps = theme.get("supportedAppearances")
    if supported_apps is not None:
        if not isinstance(supported_apps, list) or not supported_apps or any(a not in ("light", "dark") for a in supported_apps):
            errors.append("supportedAppearances must be a non-empty subset of ['light', 'dark']")

    icons = theme.get("icons")
    if isinstance(icons, dict):
        for stem, rel in icons.items():
            if stem.lower() in PROTECTED_SKIN_ICON_STEMS:
                errors.append(f"icons.{stem}: protected brand/safety icon cannot be overridden by skins")
            else:
                validate_skin_asset(src_dir, rel, {"png", "jpg", "jpeg", "webp"}, 512 * 1024, True, f"icons.{stem}", errors)

    sounds = theme.get("sounds")
    if isinstance(sounds, dict):
        for cue, rel in sounds.items():
            validate_skin_asset(src_dir, rel, {"caf", "wav", "aiff", "aif", "m4a"}, 200 * 1024, False, f"sounds.{cue}", errors)

    total_bytes = sum(p.stat().st_size for p in src_dir.rglob("*") if p.is_file() and not p.name.startswith("."))
    if total_bytes > 20 * 1024 * 1024:
        errors.append(f"Total skin package size {total_bytes} bytes exceeds 20 MiB safety ceiling")

    if errors:
        raise ValueError("Skin SDK v2/v3 static validation failed:\n  - " + "\n  - ".join(errors))

    # WCAG 2.2 full-matrix contrast audit across supportedAppearances x (default + presets)
    # Blocking in Skin SDK V4; informational in legacy v1-v3 so untouched 3.0.0 packs remain testable.
    def _resolve_rgba(raw_tok: object):
        if not isinstance(raw_tok, str):
            return None
        s = raw_tok.strip()
        alpha = 1.0
        m = COLOR_REF_RE.match(s)
        if m:
            s = palette.get(m.group(1), "")
            if m.group(2) is not None:
                alpha = max(0.0, min(1.0, int(m.group(2)) / 100.0))
        if s.startswith("#"):
            s = s[1:]
        if len(s) == 3:
            s = "".join(c * 2 for c in s)
        if len(s) not in (6, 8):
            return None
        try:
            r = int(s[0:2], 16) / 255.0
            g = int(s[2:4], 16) / 255.0
            b = int(s[4:6], 16) / 255.0
            if len(s) == 8:
                alpha = int(s[6:8], 16) / 255.0
            return (r, g, b, alpha)
        except ValueError:
            return None

    def _resolve_rgb(raw_tok: object):
        rgba = _resolve_rgba(raw_tok)
        return (rgba[0], rgba[1], rgba[2]) if rgba else None

    def _composite(fg, bg):
        a = max(0.0, min(1.0, fg[3]))
        return (fg[0] * a + bg[0] * (1.0 - a), fg[1] * a + bg[1] * (1.0 - a), fg[2] * a + bg[2] * (1.0 - a))

    def _blend(a, b, t: float):
        return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)

    def _lum(rgb) -> float:
        def lin(c: float) -> float:
            c = max(0.0, min(1.0, c))
            return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2])

    def _ratio(a, b) -> float:
        la, lb = _lum(a), _lum(b)
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)

    def _merge_variant(base_v, ov_v):
        merged = dict(base_v or {})
        if isinstance(ov_v, dict):
            for k, v in ov_v.items():
                if k == "roles" and isinstance(v, dict) and isinstance(merged.get("roles"), dict):
                    rm = dict(merged["roles"])
                    for rk, rv in v.items():
                        rm[rk] = {**(rm.get(rk) or {}), **rv} if isinstance(rv, dict) else rv
                    merged["roles"] = rm
                else:
                    merged[k] = v
        return merged

    v4_blocking_wcag: list[str] = []
    supported_list = theme.get("supportedAppearances") or ["light", "dark"]
    preset_entries = [(p["id"], p) for p in (presets or []) if isinstance(p, dict) and p.get("id")]
    if not preset_entries:
        preset_entries = [("default", {})]

    for vname in supported_list:
        is_dark = (vname == "dark")
        base_v = theme.get(vname) or theme.get("dark" if not is_dark else "light")
        if not isinstance(base_v, dict):
            continue
        default_canvas = (0.067, 0.071, 0.086) if is_dark else (0.961, 0.965, 0.973)
        default_card = (0.098, 0.106, 0.129) if is_dark else (1.0, 1.0, 1.0)
        default_sidebar = (0.094, 0.098, 0.118) if is_dark else (0.985, 0.988, 0.992)

        for pid, p_obj in preset_entries:
            ov = p_obj.get(vname) or p_obj.get("dark" if not is_dark else "light")
            vobj = _merge_variant(base_v, ov)
            roles_obj = vobj.get("roles") if isinstance(vobj.get("roles"), dict) else {}
            canvas = _resolve_rgb((roles_obj.get("canvas") or {}).get("fill") or vobj.get("canvas")) or default_canvas
            card = _resolve_rgb((roles_obj.get("card") or {}).get("fill") or vobj.get("card")) or default_card
            sidebar = _resolve_rgb((roles_obj.get("sidebar") or {}).get("fill") or vobj.get("sidebar")) or default_sidebar
            sb_mat = vobj.get("sidebarMaterial") or ("solid" if (vobj.get("sidebarTextOverride") or (roles_obj.get("sidebar") or {}).get("text")) else "frost")
            eff_sidebar = sidebar if sb_mat == "solid" else _composite((sidebar[0], sidebar[1], sidebar[2], 0.88 if is_dark else 0.90), canvas)

            notes: list[str] = []
            # 1. Primary button full 11-stop gradient curve
            acc = _resolve_rgb((roles_obj.get("primaryButton") or {}).get("fill") or vobj.get("accent"))
            on_acc = _resolve_rgb((roles_obj.get("primaryButton") or {}).get("text") or vobj.get("onAccentInk"))
            if acc and on_acc:
                bstyle = vobj.get("buttonStyle") or "glossy"
                if bstyle == "glossy":
                    atop = _resolve_rgb(vobj.get("accentTop")) or _blend(acc, (1.0, 1.0, 1.0), 0.12)
                    amid = _resolve_rgb(vobj.get("accentMid")) or acc
                    abot = _resolve_rgb(vobj.get("accentBottom")) or _blend(acc, (0.0, 0.0, 0.0), 0.10)
                    stops = [_blend(atop, amid, (i / 5.0)) if i <= 5 else _blend(amid, abot, ((i - 5) / 5.0)) for i in range(11)]
                elif bstyle == "soft":
                    stops = [_composite((acc[0], acc[1], acc[2], 0.22 if is_dark else 0.14), card)]
                else:
                    stops = [acc]
                cr = min(_ratio(on_acc, st) for st in stops)
                notes.append(f"CTA={cr:.2f}:1({'OK' if cr >= 4.5 else 'FAIL'})")
                if is_v4 and cr < 4.5:
                    v4_blocking_wcag.append(f"INK_NO_SOLUTION {pid}/{vname} primaryButton: worst contrast {cr:.2f} < 4.50")

            # 2. Card primary text
            txt = _resolve_rgb((roles_obj.get("card") or {}).get("text") or vobj.get("textPrimary"))
            if txt:
                cr = _ratio(card, txt)
                notes.append(f"Text={cr:.2f}:1({'OK' if cr >= 4.5 else 'FAIL'})")
                if is_v4 and cr < 4.5:
                    v4_blocking_wcag.append(f"CONTRAST_BELOW_AA {pid}/{vname} card.text: {cr:.2f} < 4.50")

            # 3. Sidebar text & selected pill
            sb_txt = _resolve_rgb((roles_obj.get("sidebar") or {}).get("text") or vobj.get("sidebarTextOverride"))
            if sb_txt:
                cr = _ratio(eff_sidebar, sb_txt)
                notes.append(f"Sidebar={cr:.2f}:1({'OK' if cr >= 4.5 else 'FAIL'})")
                if is_v4 and cr < 4.5:
                    v4_blocking_wcag.append(f"CONTRAST_BELOW_AA {pid}/{vname} sidebar.text: {cr:.2f} < 4.50")

            sel_fill_rgba = _resolve_rgba((roles_obj.get("sidebarSelected") or {}).get("fill") or vobj.get("selectionFill"))
            sel_ink = _resolve_rgb((roles_obj.get("sidebarSelected") or {}).get("text") or vobj.get("selectionInk"))
            if sel_fill_rgba and sel_ink:
                comp_sel = _composite(sel_fill_rgba, eff_sidebar)
                cr = _ratio(comp_sel, sel_ink)
                notes.append(f"Select={cr:.2f}:1({'OK' if cr >= 4.5 else 'FAIL'})")
                if is_v4 and cr < 4.5:
                    v4_blocking_wcag.append(f"CONTRAST_BELOW_AA {pid}/{vname} sidebarSelected.text: {cr:.2f} < 4.50")

            # 4. Bob Hero visibility guard (R4)
            hero = _resolve_rgb((roles_obj.get("hero") or {}).get("fill")) or card
            hat_c = _ratio((0.949, 0.682, 0.180), hero)
            if is_v4 and hat_c < 1.38 and _lum(hero) > 0.30:
                v4_blocking_wcag.append(f"BOB_LOW_CONTRAST {pid}/{vname} hero.fill: amber hat contrast {hat_c:.2f} melts into bright warm Hero surface")

            if notes:
                print(f"SKIN WCAG 2.2 AUDIT [{pid}/{vname}]: " + ", ".join(notes))

    if v4_blocking_wcag:
        raise ValueError("Skin SDK V4 WCAG blocking audit failed:\n  - " + "\n  - ".join(v4_blocking_wcag))

EXCLUDE_NAMES = {
    ".DS_Store",
    ".git",
    ".gitignore",
    ".build",
    ".swiftpm",
    "__pycache__",
    "Package.swift",
    "Package.resolved",
    "Sources",
    "Tests",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_payload(src_root: Path, dst_root: Path) -> list[str]:
    packaged_rel_paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src_root):
        rel_dir = Path(dirpath).relative_to(src_root)
        # Filter out excluded directories in-place
        dirnames[:] = [d for d in sorted(dirnames) if d not in EXCLUDE_NAMES and not d.startswith(".")]
        for fname in sorted(filenames):
            if fname in EXCLUDE_NAMES or fname.startswith("."):
                continue
            src_file = Path(dirpath) / fname
            if src_file.is_symlink():
                raise ValueError(f"Symlink is forbidden inside .bobext package: {src_file}")
            rel_file = (rel_dir / fname) if str(rel_dir) != "." else Path(fname)
            dst_file = dst_root / rel_file
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            if rel_file.as_posix() != "manifest.json":
                packaged_rel_paths.append(rel_file.as_posix())
    return packaged_rel_paths


def build_swift_native_binary(src_dir: Path, entry_rel: str) -> Path:
    package_swift = src_dir / "Package.swift"
    if not package_swift.is_file():
        raise FileNotFoundError(f"Package.swift not found in {src_dir}")

    product_name = Path(entry_rel).name
    build_cmd = [
        "swift",
        "build",
        "-c",
        "release",
        "--arch",
        "arm64",
        "-Xswiftc",
        "-Osize",
        "-Xlinker",
        "-dead_strip",
    ]
    print(f"BUILDING SWIFT NATIVE BINARY: {' '.join(build_cmd)}")
    res = subprocess.run(build_cmd, cwd=str(src_dir), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"swift build failed:\n{res.stdout}\n{res.stderr}")

    bin_path_res = subprocess.run(
        ["swift", "build", "-c", "release", "--arch", "arm64", "--show-bin-path"],
        cwd=str(src_dir),
        capture_output=True,
        text=True,
    )
    if bin_path_res.returncode != 0:
        raise RuntimeError(f"swift build --show-bin-path failed:\n{bin_path_res.stderr}")

    built_bin = Path(bin_path_res.stdout.strip()) / product_name
    if not built_bin.is_file():
        raise FileNotFoundError(f"Built Swift binary not found: {built_bin}")

    dst_bin = src_dir / entry_rel
    dst_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_bin, dst_bin)
    os.chmod(dst_bin, 0o755)
    subprocess.run(["/usr/bin/strip", "-x", str(dst_bin)], capture_output=True)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(dst_bin)], capture_output=True)
    return dst_bin


def main() -> int:
    parser = argparse.ArgumentParser(description="Package an Agent Bob .bobext extension")
    parser.add_argument("source_dir", type=Path, help="Extension directory containing manifest.json")
    parser.add_argument(
        "--build-swift",
        action="store_true",
        help="Compile Swift Package (arm64 release, -Osize, -dead_strip) into runtime.entry before packing",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("build/extensions"),
        help="Output directory for .bobext archive (default: build/extensions)",
    )
    parser.add_argument(
        "--download-url",
        default="",
        help="Optional HTTPS downloadURL for generating a Phase 2 registry.json entry",
    )
    parser.add_argument(
        "--emit-registry-entry",
        type=Path,
        default=None,
        help="Optional path to write a Phase 2 registry entry JSON file",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Run static validation checks without writing a .bobext archive",
    )
    args = parser.parse_args()

    src_dir = args.source_dir.resolve()
    manifest_path = src_dir / "manifest.json"
    if not manifest_path.is_file():
        print(f"ERROR: manifest.json not found in {src_dir}", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ext_id = manifest.get("id", "")
    version = manifest.get("version", "")
    runtime = manifest.get("runtime", {})
    entry_rel = runtime.get("entry", "")
    if not ext_id or not version or not entry_rel:
        print("ERROR: manifest.json must include id, version, and runtime.entry", file=sys.stderr)
        return 1

    allowed_categories = {"hardware", "productivity", "developer", "utility", "theme"}
    cat = str(manifest.get("category", "")).strip()
    if cat not in allowed_categories:
        print(f"ERROR: manifest.category '{cat}' is invalid; must be one of {sorted(allowed_categories)}", file=sys.stderr)
        return 1
    if runtime.get("kind") == "themePack" and cat != "theme":
        print(f"ERROR: themePack manifest.category must be 'theme', got '{cat}'", file=sys.stderr)
        return 1

    icon_name = str(manifest.get("icon", "")).strip().lower()
    if icon_name in RESERVED_MAIN_MODULE_ICONS:
        print(
            f"ERROR: manifest.icon '{icon_name}' collides with a reserved host main-module icon {sorted(RESERVED_MAIN_MODULE_ICONS)}; choose a distinct Lucide icon.",
            file=sys.stderr,
        )
        return 1
    for cmd in manifest.get("commands") or []:
        if isinstance(cmd, dict):
            cmd_icon = str(cmd.get("icon", "")).strip().lower()
            if cmd_icon in RESERVED_MAIN_MODULE_ICONS:
                print(
                    f"ERROR: command '{cmd.get('id')}' icon '{cmd_icon}' collides with a reserved host main-module icon {sorted(RESERVED_MAIN_MODULE_ICONS)}.",
                    file=sys.stderr,
                )
                return 1

    if args.build_swift:
        if runtime.get("kind") != "nativeBinary":
            print("ERROR: --build-swift requires runtime.kind == 'nativeBinary'", file=sys.stderr)
            return 1
        try:
            built = build_swift_native_binary(src_dir, entry_rel)
            print(f"BUILT:   {built} ({built.stat().st_size / 1024:.1f} KiB)")
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    entry_file = src_dir / entry_rel
    if not entry_file.is_file():
        print(f"ERROR: runtime.entry not found: {entry_file}", file=sys.stderr)
        return 1

    if runtime.get("kind") == "themePack":
        try:
            validate_theme_pack(src_dir, entry_rel, manifest)
            print("SKIN VALIDATION PASSED (SDK v2/v3 static checks)")
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    if args.validate_only:
        return 0

    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive_name = f"{ext_id}-{version}.bobext"
    archive_path = (args.output_dir / archive_name).resolve()

    with tempfile.TemporaryDirectory(prefix="bobext-pack-") as tmp:
        stage_root = Path(tmp) / ext_id
        stage_root.mkdir(parents=True, exist_ok=True)

        rel_files = copy_payload(src_dir, stage_root)

        # Ensure executable permission on nativeBinary / shell entrypoints
        staged_entry = stage_root / entry_rel
        if runtime.get("kind") in {"nativeBinary", "shell"}:
            os.chmod(staged_entry, 0o755)

        checksums = {}
        for rel in sorted(rel_files):
            checksums[rel] = sha256_file(stage_root / rel)

        manifest["checksums"] = checksums
        (stage_root / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        if archive_path.exists():
            archive_path.unlink()

        res = subprocess.run(
            ["/usr/bin/ditto", "-c", "-k", "--norsrc", "--keepParent", str(stage_root), str(archive_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print(f"ERROR: ditto failed: {res.stderr}", file=sys.stderr)
            return 1

    archive_sha = sha256_file(archive_path)
    archive_size = archive_path.stat().st_size

    print(f"PACKED: {archive_path}")
    print(f"ID:      {ext_id}")
    print(f"VERSION: {version}")
    print(f"FILES:   {len(checksums)} payload files + manifest.json")
    print(f"SIZE:    {archive_size} bytes ({archive_size / 1024:.1f} KiB)")
    print(f"SHA256:  {archive_sha}")

    registry_entry = {
        "id": ext_id,
        "latestVersion": version,
        "minHostVersion": manifest.get("minHostVersion", "0.1.3"),
        "protocolVersion": manifest.get("protocolVersion", 2),
        "icon": manifest.get("icon", "puzzle-piece"),
        "titleZH": manifest.get("titleZH", ext_id),
        "titleEN": manifest.get("titleEN", ext_id),
        "summaryZH": manifest.get("summaryZH", ""),
        "summaryEN": manifest.get("summaryEN", ""),
        "changelogZH": manifest.get("changelogZH", ""),
        "changelogEN": manifest.get("changelogEN", ""),
        "author": manifest.get("author", "Agent Bob"),
        "category": manifest.get("category", "utility"),
        "lifecycle": runtime.get("lifecycle", "onDemand"),
        "permissions": manifest.get("permissions", []),
        "downloadURL": args.download_url or f"https://github.com/OWNER/agent-bob-extensions/releases/download/{ext_id}-v{version}/{archive_name}",
        "sha256": archive_sha,
        "ed25519Signature": None,
        "sizeBytes": archive_size,
    }

    if args.emit_registry_entry:
        args.emit_registry_entry.parent.mkdir(parents=True, exist_ok=True)
        args.emit_registry_entry.write_text(
            json.dumps(registry_entry, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"REGISTRY ENTRY: {args.emit_registry_entry}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
