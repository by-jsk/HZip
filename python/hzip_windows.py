#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HZip - Hierarchical Lossless File Compressor for Windows (GUI + CLI)

100% Bit-exact lossless archiver using only the Python standard library.
Features:
  - 3-mode adaptive compression (STORE / LZMA2 / HIER+LZMA2)
  - 3-layer hierarchical preprocessing for UTF-8 structured text/logs:
      Layer 1: Template Dictionary (literal string segments)
      Layer 2: Line-by-line Template ID Delta (ZigZag + LEB128 Varint)
      Layer 3: Per-template, Per-column Integer Delta (ZigZag + LEB128 Varint)
  - Solid compression (groups similar files by extension into shared LZMA2 blocks)
  - Content-based SHA-256 deduplication (stores identical files once)
  - Level 9 PRESET_EXTREME for maximum compression
  - SHA-256 integrity verification & Zip Slip path traversal defense
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import hashlib
import json
import lzma
import os
import queue
import re
import struct
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Callable, Optional

# =============================================================================
# Constants & Format Definitions
# =============================================================================

MAGIC = b"HZIP"
FORMAT_VERSION = 2  # v2 adds solid_blocks & dedup (backward-compatible with v1)
HEADER_STRUCT = struct.Struct("<4sHHI")  # magic(4), version(2), flags(2), manifest_len(4)

MODE_STORE = 0
MODE_LZMA2 = 1
MODE_HIERARCHICAL_LZMA2 = 2

MODE_NAMES = {
    MODE_STORE: "STORE",
    MODE_LZMA2: "LZMA2",
    MODE_HIERARCHICAL_LZMA2: "HIER+LZMA2",
}

# Known already-compressed formats: skip wasting CPU and avoid polluting solid dict
_PRECOMPRESSED_EXTS = frozenset(
    {
        ".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".avif",
        ".mp4", ".mkv", ".avi", ".mov", ".webm", ".m4v",
        ".mp3", ".aac", ".m4a", ".ogg", ".opus", ".flac", ".wma",
        ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".lz4", ".hzip",
        ".whl", ".jar", ".apk", ".ipa", ".dmg", ".cab", ".deb", ".rpm",
        ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".pdf",
        ".woff", ".woff2", ".br",
    }
)

# Match non-negative integers WITHOUT leading zeros (0 or [1-9][0-9]{0,17}),
# not adjacent to other ASCII digits. Guarantees str(int(tok)) == tok bit-exactly.
_INT_RE = re.compile(r"(?<![0-9])(0|[1-9][0-9]{0,17})(?![0-9])")

ProgressCallback = Callable[[int, int, str], None]
LogCallback = Callable[[str], None]


class HZipError(Exception):
    """Base exception for HZip errors."""


class HZipIntegrityError(HZipError):
    """Raised when SHA-256 verification fails."""


class HZipSecurityError(HZipError):
    """Raised when a path traversal (Zip Slip) attempt is detected."""


# =============================================================================
# ZigZag & LEB128 Varint Encoding / Decoding
# =============================================================================

def zigzag_encode(n: int) -> int:
    return (n << 1) if n >= 0 else ((-n << 1) - 1)


def zigzag_decode(z: int) -> int:
    return (z >> 1) ^ -(z & 1)


def encode_uvarint(n: int, out: bytearray) -> None:
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def decode_uvarint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    buf_len = len(buf)
    while True:
        if pos >= buf_len:
            raise HZipError("Unexpected EOF while decoding varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


# =============================================================================
# Layer 1 / 2 / 3 Hierarchical Preprocessor (100% Bit-Exact)
# =============================================================================

def hierarchical_encode(data: bytes) -> Optional[bytes]:
    """
    Attempt 3-layer hierarchical encoding on UTF-8 text data.
    Returns encoded bytes if applicable, or None if not suitable (e.g. non-UTF-8).
    """
    if len(data) < 64:
        return None
    if b"\x00" in data[:4096]:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None

    lines = text.splitlines(keepends=True)
    if len(lines) < 2:
        return None

    template_map: dict[tuple[str, ...], int] = {}
    templates: list[tuple[str, ...]] = []
    line_tids: list[int] = []
    template_cols: list[list[list[int]]] = []

    split_int = _INT_RE.split
    for line in lines:
        parts = split_int(line)
        segments = tuple(parts[0::2])
        tid = template_map.get(segments)
        if tid is None:
            tid = len(templates)
            template_map[segments] = tid
            templates.append(segments)
            num_cols = len(segments) - 1
            template_cols.append([[] for _ in range(num_cols)])
        line_tids.append(tid)
        if len(parts) > 1:
            cols = template_cols[tid]
            for c_idx, num_str in enumerate(parts[1::2]):
                cols[c_idx].append(int(num_str))

    out = bytearray()

    # --- Layer 1: Template Dictionary ---
    encode_uvarint(len(templates), out)
    for segments in templates:
        encode_uvarint(len(segments), out)
        for seg in segments:
            seg_bytes = seg.encode("utf-8")
            encode_uvarint(len(seg_bytes), out)
            out.extend(seg_bytes)

    # --- Layer 2: Line-by-line Template ID Delta (ZigZag + LEB128) ---
    encode_uvarint(len(line_tids), out)
    prev_tid = 0
    for tid in line_tids:
        encode_uvarint(zigzag_encode(tid - prev_tid), out)
        prev_tid = tid

    # --- Layer 3: Per-template, Per-column Integer Delta (ZigZag + LEB128) ---
    for cols in template_cols:
        for col_vals in cols:
            prev_val = 0
            for val in col_vals:
                encode_uvarint(zigzag_encode(val - prev_val), out)
                prev_val = val

    return bytes(out)


def hierarchical_decode(buf: bytes) -> bytes:
    """
    Invert 3-layer hierarchical encoding back to the exact original UTF-8 bytes.
    """
    mv = memoryview(buf)
    pos = 0

    # --- Layer 1: Template Dictionary ---
    num_templates, pos = decode_uvarint(mv, pos)
    templates: list[tuple[str, ...]] = []
    for _ in range(num_templates):
        num_segs, pos = decode_uvarint(mv, pos)
        segs: list[str] = []
        for _ in range(num_segs):
            seg_len, pos = decode_uvarint(mv, pos)
            seg_bytes = bytes(mv[pos : pos + seg_len])
            pos += seg_len
            segs.append(seg_bytes.decode("utf-8"))
        templates.append(tuple(segs))

    # --- Layer 2: Line-by-line Template ID Delta ---
    num_lines, pos = decode_uvarint(mv, pos)
    line_tids: list[int] = [0] * num_lines
    template_counts: list[int] = [0] * num_templates
    prev_tid = 0
    for i in range(num_lines):
        z, pos = decode_uvarint(mv, pos)
        tid = prev_tid + zigzag_decode(z)
        prev_tid = tid
        line_tids[i] = tid
        template_counts[tid] += 1

    # --- Layer 3: Per-template, Per-column Integer Delta ---
    template_cols: list[list[list[int]]] = []
    for tid in range(num_templates):
        count = template_counts[tid]
        num_cols = len(templates[tid]) - 1
        cols: list[list[int]] = []
        for _ in range(num_cols):
            col_vals: list[int] = [0] * count
            prev_val = 0
            for r in range(count):
                z, pos = decode_uvarint(mv, pos)
                val = prev_val + zigzag_decode(z)
                prev_val = val
                col_vals[r] = val
            cols.append(col_vals)
        template_cols.append(cols)

    if pos != len(mv):
        raise HZipError(f"Trailing bytes in hierarchical stream: {len(mv) - pos}")

    # --- Reconstruct Exact Lines ---
    template_row_cursors: list[int] = [0] * num_templates
    reconstructed_parts: list[str] = []
    append_part = reconstructed_parts.append

    for tid in line_tids:
        segs = templates[tid]
        row_idx = template_row_cursors[tid]
        template_row_cursors[tid] = row_idx + 1
        cols = template_cols[tid]
        append_part(segs[0])
        for c_idx in range(len(cols)):
            append_part(str(cols[c_idx][row_idx]))
            append_part(segs[c_idx + 1])

    return "".join(reconstructed_parts).encode("utf-8")


# =============================================================================
# Core LZMA2 & Adaptive Compression Helpers
# =============================================================================

def _lzma2_preset(level: int) -> int:
    lvl = max(1, min(9, int(level)))
    if lvl >= 9:
        return 9 | lzma.PRESET_EXTREME
    return lvl


def _solid_block_limit(level: int) -> int:
    """Solid block uncompressed size limit scaled to LZMA2 dictionary size."""
    lvl = max(1, min(9, int(level)))
    if lvl <= 3:
        return 8 * 1024 * 1024    # 8 MB
    if lvl <= 6:
        return 32 * 1024 * 1024   # 32 MB
    return 64 * 1024 * 1024       # 64 MB


def _lzma2_compress(data: bytes, level: int) -> bytes:
    return lzma.compress(
        data,
        format=lzma.FORMAT_XZ,
        check=lzma.CHECK_NONE,
        preset=_lzma2_preset(level),
    )


def _lzma2_decompress(data: bytes) -> bytes:
    return lzma.decompress(data, format=lzma.FORMAT_XZ)


def _looks_incompressible(data: bytes, ext: str) -> bool:
    """
    Fast heuristic to detect already-compressed / high-entropy data so it goes
    directly to STORE without wasting CPU or polluting solid LZMA2 dictionaries.
    """
    if len(data) == 0:
        return True
    if ext.lower() in _PRECOMPRESSED_EXTS:
        return True
    # For medium/large files, probe compressibility with fast zlib level 1 on a 32 KB sample
    if len(data) >= 16384:
        sample = data[:32768]
        probe = zlib.compress(sample, level=1)
        if len(probe) >= len(sample) * 0.995:
            return True
    return False


def compress_blob(data: bytes, level: int = 6, ext: str = "") -> tuple[int, bytes]:
    """
    Compress a single file's bytes by selecting the smallest result among:
      - STORE
      - LZMA2
      - HIERARCHICAL_LZMA2
    Returns (mode, compressed_bytes).
    """
    best_mode = MODE_STORE
    best_payload = data

    if len(data) == 0 or _looks_incompressible(data, ext):
        return best_mode, best_payload

    # Candidate 1: Standard LZMA2
    lzma_payload = _lzma2_compress(data, level)
    if len(lzma_payload) < len(best_payload):
        best_mode = MODE_LZMA2
        best_payload = lzma_payload

    # Candidate 2: Hierarchical preprocessing + LZMA2
    hier_pre = hierarchical_encode(data)
    if hier_pre is not None:
        hier_payload = _lzma2_compress(hier_pre, level)
        if len(hier_payload) < len(best_payload):
            best_mode = MODE_HIERARCHICAL_LZMA2
            best_payload = hier_payload

    return best_mode, best_payload


def decompress_blob(mode: int, payload: bytes) -> bytes:
    if mode == MODE_STORE:
        return payload
    if mode == MODE_LZMA2:
        return _lzma2_decompress(payload)
    if mode == MODE_HIERARCHICAL_LZMA2:
        hier_pre = _lzma2_decompress(payload)
        return hierarchical_decode(hier_pre)
    raise HZipError(f"Unsupported compression mode: {mode}")


# =============================================================================
# Path Safety (Zip Slip Defense)
# =============================================================================

def _sanitize_archive_relpath(relpath: str) -> str:
    norm = relpath.replace("\\", "/").strip("/")
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise HZipSecurityError(f"Invalid archive path: {relpath!r}")
    return "/".join(parts)


def _safe_extract_path(dest_dir: Path, archive_path: str) -> Path:
    """Validate archive entry path against Zip Slip path traversal attacks."""
    if not archive_path or archive_path.startswith(("/", "\\")):
        raise HZipSecurityError(f"Absolute path forbidden in archive: {archive_path!r}")
    if ":" in archive_path.split("/")[0]:
        raise HZipSecurityError(f"Drive letter forbidden in archive: {archive_path!r}")

    normalized = archive_path.replace("\\", "/")
    parts = normalized.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise HZipSecurityError(f"Path traversal segment detected: {archive_path!r}")

    dest_root = os.path.realpath(str(dest_dir))
    target = os.path.realpath(os.path.join(dest_root, *parts))
    try:
        common = os.path.commonpath([dest_root, target])
    except ValueError as exc:
        raise HZipSecurityError(f"Path escapes destination root: {archive_path!r}") from exc

    if common != dest_root or target == dest_root:
        raise HZipSecurityError(f"Zip Slip detected: {archive_path!r}")

    return Path(target)


# =============================================================================
# Archive Creation (v2: Solid Compression + SHA-256 Deduplication + Extreme)
# =============================================================================

def compress_path(
    input_path: str | Path,
    output_path: str | Path,
    level: int = 6,
    progress_cb: Optional[ProgressCallback] = None,
    log_cb: Optional[LogCallback] = None,
) -> dict:
    """
    Compress a file or directory into a .hzip v2 archive using:
      - SHA-256 content deduplication
      - Extension-grouped Solid LZMA2 blocks (for folders with multiple compressible files)
      - Hierarchical preprocessing + LZMA2 for structured UTF-8 text/logs
      - STORE fast-path for incompressible / pre-compressed files
    """
    t0 = time.perf_counter()
    src = Path(input_path).resolve()
    dst = Path(output_path).resolve()
    level = max(1, min(9, int(level)))

    if not src.exists():
        raise FileNotFoundError(f"Input path not found: {src}")

    # Collect items: (archive_relpath, fs_path, is_dir)
    items: list[tuple[str, Path, bool]] = []
    if src.is_file():
        items.append((_sanitize_archive_relpath(src.name), src, False))
    elif src.is_dir():
        for root, dirs, files in os.walk(src):
            dirs.sort()
            files.sort()
            root_path = Path(root)
            rel_root = root_path.relative_to(src)
            if rel_root != Path(".") and not dirs and not files:
                items.append((_sanitize_archive_relpath(rel_root.as_posix()), root_path, True))
            for fname in files:
                fpath = root_path / fname
                rel = fpath.relative_to(src).as_posix()
                items.append((_sanitize_archive_relpath(rel), fpath, False))
    else:
        raise HZipError(f"Unsupported input path type: {src}")

    file_count = sum(1 for _, _, is_dir in items if not is_dir)
    use_solid = file_count > 1
    solid_limit = _solid_block_limit(level)

    if log_cb:
        mode_desc = f"솔리드(블록 {solid_limit // (1024 * 1024)}MB) + 중복제거" if use_solid else "단일파일"
        ext_tag = " + Extreme" if level >= 9 else ""
        log_cb(f"[압축 시작] {src} -> {dst} (강도: {level}{ext_tag}, {mode_desc}, 항목: {len(items)}개)")

    entries: list[dict] = []
    solid_blocks: list[dict] = []
    payload_chunks: list[bytes] = []
    current_offset = 0
    total_orig = 0
    dedup_count = 0
    dedup_saved_bytes = 0
    mode_counts = {MODE_STORE: 0, MODE_LZMA2: 0, MODE_HIERARCHICAL_LZMA2: 0}

    # --- Phase 1: Scan files, compute SHA-256, deduplicate, and classify ---
    # seen_hash[(size, sha256)] -> index in `entries` of canonical entry
    seen_hash: dict[tuple[int, str], int] = {}
    # Solid queues: list of (entry_index, ext_lower, filename_lower, fs_path, is_hier)
    solid_queue: list[tuple[int, str, str, Path, bool]] = []
    # Deduplicated entries waiting to copy storage metadata from canonical entry
    dedup_links: list[tuple[int, int]] = []  # (dup_entry_idx, canonical_entry_idx)

    total_steps = max(1, len(items) * 2)
    step = 0

    for arc_path, fs_path, is_dir in items:
        step += 1
        if is_dir:
            entries.append(
                {
                    "path": arc_path,
                    "is_dir": True,
                    "size": 0,
                    "compressed_size": 0,
                    "offset": 0,
                    "mode": MODE_STORE,
                    "sha256": "",
                    "solid_block": -1,
                }
            )
            continue

        raw_data = fs_path.read_bytes()
        orig_size = len(raw_data)
        sha256_hex = hashlib.sha256(raw_data).hexdigest()
        total_orig += orig_size
        ext = fs_path.suffix.lower()

        entry_idx = len(entries)
        key = (orig_size, sha256_hex)

        # Check SHA-256 deduplication (for non-empty files)
        if orig_size > 0 and key in seen_hash:
            canon_idx = seen_hash[key]
            entries.append(
                {
                    "path": arc_path,
                    "is_dir": False,
                    "size": orig_size,
                    "compressed_size": 0,
                    "offset": 0,
                    "mode": MODE_STORE,
                    "sha256": sha256_hex,
                    "solid_block": -1,
                    "dedup": True,
                }
            )
            dedup_links.append((entry_idx, canon_idx))
            dedup_count += 1
            dedup_saved_bytes += orig_size
            if log_cb:
                log_cb(f"  [DEDUP     ] {arc_path} ({orig_size:,} B -> 0 B, 중복 생략)")
            if progress_cb:
                progress_cb(step, total_steps, f"분석 중 ({step}/{len(items)}): {arc_path}")
            continue

        if orig_size > 0:
            seen_hash[key] = entry_idx

        # Single-file archive OR incompressible file -> handle directly
        if not use_solid or _looks_incompressible(raw_data, ext):
            mode, comp_data = compress_blob(raw_data, level=level, ext=ext)
            comp_size = len(comp_data)
            mode_counts[mode] += 1
            entries.append(
                {
                    "path": arc_path,
                    "is_dir": False,
                    "size": orig_size,
                    "compressed_size": comp_size,
                    "offset": current_offset,
                    "mode": mode,
                    "sha256": sha256_hex,
                    "solid_block": -1,
                }
            )
            payload_chunks.append(comp_data)
            current_offset += comp_size
            if log_cb:
                ratio = (comp_size / orig_size * 100.0) if orig_size > 0 else 100.0
                log_cb(f"  [{MODE_NAMES[mode]:10s}] {arc_path} ({orig_size:,} B -> {comp_size:,} B, {ratio:.2f}%)")
        else:
            # Eligible for solid compression: check if hierarchical preprocessing shrinks it well
            hier_pre = hierarchical_encode(raw_data)
            use_hier = hier_pre is not None and len(hier_pre) < orig_size * 0.85
            entries.append(
                {
                    "path": arc_path,
                    "is_dir": False,
                    "size": orig_size,
                    "compressed_size": 0,
                    "offset": 0,
                    "mode": MODE_HIERARCHICAL_LZMA2 if use_hier else MODE_LZMA2,
                    "sha256": sha256_hex,
                    "solid_block": -1,
                }
            )
            solid_queue.append((entry_idx, ext, fs_path.name.lower(), fs_path, use_hier))

        if progress_cb:
            progress_cb(step, total_steps, f"분석 중 ({step}/{len(items)}): {arc_path}")

    # --- Phase 2: Sort & Compress Solid Blocks ---
    # Group by (is_hier, ext, filename) so similar files share the LZMA2 dictionary!
    solid_queue.sort(key=lambda x: (x[4], x[1], x[2]))

    def flush_solid_batch(batch: list[tuple[int, bytes, bool]]) -> None:
        nonlocal current_offset
        if not batch:
            return
        raw_concat = bytearray()
        slices: list[tuple[int, int, int, bool]] = []  # (entry_idx, solid_offset, solid_len, is_hier)
        for e_idx, data_bytes, is_hier in batch:
            s_off = len(raw_concat)
            raw_concat.extend(data_bytes)
            slices.append((e_idx, s_off, len(data_bytes), is_hier))

        uncomp_bytes = bytes(raw_concat)
        comp_block = _lzma2_compress(uncomp_bytes, level)

        # Safety check: if LZMA2 didn't shrink the block, store individual raw files instead
        if len(comp_block) >= len(uncomp_bytes):
            for e_idx, _s_off, _s_len, is_hier in slices:
                orig_bytes = (
                    hierarchical_decode(uncomp_bytes[_s_off : _s_off + _s_len])
                    if is_hier
                    else uncomp_bytes[_s_off : _s_off + _s_len]
                )
                entries[e_idx]["mode"] = MODE_STORE
                entries[e_idx]["solid_block"] = -1
                entries[e_idx]["offset"] = current_offset
                entries[e_idx]["compressed_size"] = len(orig_bytes)
                payload_chunks.append(orig_bytes)
                current_offset += len(orig_bytes)
                mode_counts[MODE_STORE] += 1
            return

        block_id = len(solid_blocks)
        solid_blocks.append(
            {
                "id": block_id,
                "offset": current_offset,
                "compressed_size": len(comp_block),
                "uncompressed_size": len(uncomp_bytes),
            }
        )
        payload_chunks.append(comp_block)
        current_offset += len(comp_block)

        for e_idx, s_off, s_len, is_hier in slices:
            m = MODE_HIERARCHICAL_LZMA2 if is_hier else MODE_LZMA2
            entries[e_idx]["mode"] = m
            entries[e_idx]["solid_block"] = block_id
            entries[e_idx]["solid_offset"] = s_off
            entries[e_idx]["solid_length"] = s_len
            mode_counts[m] += 1

        if log_cb:
            ratio = len(comp_block) / len(uncomp_bytes) * 100.0
            log_cb(
                f"  [SOLID #{block_id:02d} ] {len(batch)}개 파일 "
                f"({len(uncomp_bytes):,} B -> {len(comp_block):,} B, {ratio:.2f}%)"
            )

    current_batch: list[tuple[int, bytes, bool]] = []
    current_batch_size = 0
    processed_solid = 0
    total_solid = max(1, len(solid_queue))

    for e_idx, _ext, _fname, fs_path, use_hier in solid_queue:
        raw_data = fs_path.read_bytes()
        data_for_solid = hierarchical_encode(raw_data) if use_hier else raw_data
        if data_for_solid is None:
            data_for_solid = raw_data
            use_hier = False

        if current_batch and (current_batch_size + len(data_for_solid) > solid_limit):
            flush_solid_batch(current_batch)
            current_batch = []
            current_batch_size = 0

        current_batch.append((e_idx, data_for_solid, use_hier))
        current_batch_size += len(data_for_solid)
        processed_solid += 1
        if progress_cb:
            cur_step = len(items) + int(processed_solid / total_solid * len(items))
            progress_cb(cur_step, total_steps, f"솔리드 압축 중 ({processed_solid}/{len(solid_queue)})")

    flush_solid_batch(current_batch)

    # --- Phase 3: Wire up deduplicated entries to their canonical storage ---
    for dup_idx, canon_idx in dedup_links:
        canon = entries[canon_idx]
        dup = entries[dup_idx]
        dup["mode"] = canon["mode"]
        dup["solid_block"] = canon["solid_block"]
        if canon["solid_block"] >= 0:
            dup["solid_offset"] = canon["solid_offset"]
            dup["solid_length"] = canon["solid_length"]
        else:
            dup["offset"] = canon["offset"]
            dup["compressed_size"] = canon["compressed_size"]

    # --- Phase 4: Write Archive ---
    manifest = {
        "version": FORMAT_VERSION,
        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "level": level,
        "solid_blocks": solid_blocks,
        "entries": entries,
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    manifest_zlib = zlib.compress(manifest_bytes, level=9)
    header = HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, 0, len(manifest_zlib))

    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(dst, "wb") as f:
        f.write(header)
        f.write(manifest_zlib)
        for chunk in payload_chunks:
            f.write(chunk)

    archive_size = dst.stat().st_size
    elapsed = time.perf_counter() - t0
    overall_ratio = (archive_size / total_orig * 100.0) if total_orig > 0 else 100.0

    if log_cb:
        dedup_note = f", 중복 제거 {dedup_count}개({dedup_saved_bytes:,} B)" if dedup_count > 0 else ""
        log_cb(
            f"[압축 완료] 원본: {total_orig:,} B -> 아카이브: {archive_size:,} B "
            f"({overall_ratio:.2f}%{dedup_note}), 소요: {elapsed:.2f}초"
        )
    if progress_cb:
        progress_cb(total_steps, total_steps, "압축 완료")

    return {
        "input": str(src),
        "output": str(dst),
        "files": file_count,
        "original_size": total_orig,
        "archive_size": archive_size,
        "ratio_pct": overall_ratio,
        "mode_counts": mode_counts,
        "solid_blocks": len(solid_blocks),
        "dedup_count": dedup_count,
        "dedup_saved_bytes": dedup_saved_bytes,
        "elapsed_sec": elapsed,
    }


# =============================================================================
# Archive Extraction & Verification (Supports v1 & v2)
# =============================================================================

def extract_archive(
    archive_path: str | Path,
    output_dir: str | Path,
    progress_cb: Optional[ProgressCallback] = None,
    log_cb: Optional[LogCallback] = None,
) -> dict:
    """
    Extract and verify a .hzip archive (v1 or v2) with SHA-256 integrity checks
    and Zip Slip path traversal defense.
    """
    t0 = time.perf_counter()
    arc = Path(archive_path).resolve()
    out_dir = Path(output_dir).resolve()

    if not arc.is_file():
        raise FileNotFoundError(f"Archive not found: {arc}")

    out_dir.mkdir(parents=True, exist_ok=True)

    with open(arc, "rb") as f:
        header_raw = f.read(HEADER_STRUCT.size)
        if len(header_raw) != HEADER_STRUCT.size:
            raise HZipError("Invalid HZip archive: truncated header")

        magic, version, _flags, manifest_len = HEADER_STRUCT.unpack(header_raw)
        if magic != MAGIC:
            raise HZipError(f"Invalid HZip magic header: {magic!r}")
        if version not in (1, 2):
            raise HZipError(f"Unsupported HZip format version: {version}")

        manifest_zlib = f.read(manifest_len)
        if len(manifest_zlib) != manifest_len:
            raise HZipError("Invalid HZip archive: truncated manifest")

        try:
            manifest = json.loads(zlib.decompress(manifest_zlib).decode("utf-8"))
        except Exception as exc:
            raise HZipError(f"Failed to decode manifest: {exc}") from exc

        payload_base = HEADER_STRUCT.size + manifest_len
        entries = manifest.get("entries", [])
        solid_blocks_list = manifest.get("solid_blocks", [])
        solid_blocks_map = {int(b["id"]): b for b in solid_blocks_list}

        total_items = max(1, len(entries))
        verified_files = 0
        total_bytes = 0

        if log_cb:
            log_cb(f"[해제 시작] 아카이브: {arc} -> {out_dir} (항목: {len(entries)}개, v{version})")

        # Validate all paths first (fail fast on Zip Slip)
        validated_entries: list[tuple[dict, Path]] = []
        for entry in entries:
            target_path = _safe_extract_path(out_dir, entry["path"])
            validated_entries.append((entry, target_path))

        # Sort by solid_block id so each solid block is decompressed at most once!
        validated_entries.sort(key=lambda pair: int(pair[0].get("solid_block", -1)))

        cached_block_id: Optional[int] = None
        cached_block_data: bytes = b""

        for idx, (entry, target_path) in enumerate(validated_entries, start=1):
            arc_path = entry["path"]
            if entry.get("is_dir", False):
                target_path.mkdir(parents=True, exist_ok=True)
                if progress_cb:
                    progress_cb(idx, total_items, f"폴더 생성: {arc_path}")
                continue

            expected_size = int(entry["size"])
            mode = int(entry["mode"])
            expected_sha = str(entry["sha256"])
            s_block_id = int(entry.get("solid_block", -1))

            if s_block_id >= 0:
                if cached_block_id != s_block_id:
                    blk = solid_blocks_map.get(s_block_id)
                    if blk is None:
                        raise HZipError(f"Missing solid block #{s_block_id} for {arc_path}")
                    f.seek(payload_base + int(blk["offset"]))
                    comp_blk = f.read(int(blk["compressed_size"]))
                    if len(comp_blk) != int(blk["compressed_size"]):
                        raise HZipError(f"Truncated solid block #{s_block_id}")
                    cached_block_data = _lzma2_decompress(comp_blk)
                    cached_block_id = s_block_id

                s_off = int(entry["solid_offset"])
                s_len = int(entry["solid_length"])
                slice_bytes = cached_block_data[s_off : s_off + s_len]
                raw_data = hierarchical_decode(slice_bytes) if mode == MODE_HIERARCHICAL_LZMA2 else slice_bytes
            else:
                offset = int(entry["offset"])
                comp_size = int(entry["compressed_size"])
                f.seek(payload_base + offset)
                comp_data = f.read(comp_size)
                if len(comp_data) != comp_size:
                    raise HZipError(f"Truncated payload for entry: {arc_path}")
                raw_data = decompress_blob(mode, comp_data)

            if len(raw_data) != expected_size:
                raise HZipIntegrityError(
                    f"Size mismatch for {arc_path}: expected {expected_size}, got {len(raw_data)}"
                )

            actual_sha = hashlib.sha256(raw_data).hexdigest()
            if actual_sha != expected_sha:
                raise HZipIntegrityError(
                    f"SHA-256 mismatch for {arc_path}: expected {expected_sha}, got {actual_sha}"
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(raw_data)

            verified_files += 1
            total_bytes += len(raw_data)

            if log_cb and (len(entries) <= 100 or idx % 50 == 0 or idx == len(entries)):
                tag = "SOLID+" + MODE_NAMES.get(mode, "?") if s_block_id >= 0 else MODE_NAMES.get(mode, "?")
                log_cb(f"  [검증 OK / {tag:14s}] {arc_path} ({len(raw_data):,} B)")
            if progress_cb:
                progress_cb(idx, total_items, f"해제 및 검증 중 ({idx}/{len(entries)}): {arc_path}")

    elapsed = time.perf_counter() - t0
    if log_cb:
        log_cb(
            f"[해제 완료] {verified_files}개 파일 ({total_bytes:,} B) SHA-256 무결성 검증 통과, "
            f"소요: {elapsed:.2f}초"
        )
    if progress_cb:
        progress_cb(total_items, total_items, "해제 및 검증 완료")

    return {
        "archive": str(arc),
        "output_dir": str(out_dir),
        "files": verified_files,
        "total_bytes": total_bytes,
        "elapsed_sec": elapsed,
    }


# =============================================================================
# Windows Console Attachment Helper (for --windowed PyInstaller CLI usage)
# =============================================================================

def _attach_windows_console_if_needed() -> None:
    if sys.platform != "win32":
        return
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        kernel32 = ctypes.windll.kernel32
        if kernel32.AttachConsole(-1):  # ATTACH_PARENT_PROCESS
            if sys.stdout is None:
                sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
            if sys.stderr is None:
                sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
    except Exception:
        pass


def _safe_print(msg: str, err: bool = False) -> None:
    stream = sys.stderr if err else sys.stdout
    if stream is None:
        return
    try:
        print(msg, file=stream, flush=True)
    except Exception:
        pass


# =============================================================================
# CLI Interface
# =============================================================================

def run_cli(argv: list[str]) -> int:
    _attach_windows_console_if_needed()

    parser = argparse.ArgumentParser(
        prog="HZip",
        description="HZip - 계층적 무손실 파일 압축 프로그램 (100% Bit-Exact)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_comp = sub.add_parser("c", help="파일 또는 폴더 압축")
    p_comp.add_argument("input_path", help="압축할 파일 또는 폴더 경로")
    p_comp.add_argument("output_archive", help="출력 .hzip 파일 경로")
    p_comp.add_argument(
        "-l",
        "--level",
        type=int,
        default=6,
        choices=range(1, 10),
        metavar="1~9",
        help="압축 강도 (1~9, 기본값: 6)",
    )

    p_ext = sub.add_parser("x", help="아카이브 압축 해제 및 SHA-256 검증")
    p_ext.add_argument("archive_path", help="해제할 .hzip 파일 경로")
    p_ext.add_argument("output_dir", help="출력 폴더 경로")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        if args.command == "c":
            compress_path(
                args.input_path,
                args.output_archive,
                level=args.level,
                log_cb=lambda m: _safe_print(m),
            )
        elif args.command == "x":
            extract_archive(
                args.archive_path,
                args.output_dir,
                log_cb=lambda m: _safe_print(m),
            )
        return 0
    except Exception as exc:
        _safe_print(f"[오류] {exc}", err=True)
        return 1


# =============================================================================
# Windows GUI Interface (tkinter - Simple & User-Friendly)
# =============================================================================

def run_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    class HZipApp:
        BG_MAIN = "#F5F7FA"
        BG_CARD = "#FFFFFF"
        ACCENT = "#2563EB"
        ACCENT_HOVER = "#1D4ED8"
        GREEN = "#059669"
        GREEN_HOVER = "#047857"
        TEXT_DARK = "#1E293B"
        TEXT_MUTED = "#64748B"
        BORDER = "#E2E8F0"

        def __init__(self, root: tk.Tk) -> None:
            self.root = root
            self.root.title("HZip - 간편 무손실 압축기")
            self.root.configure(bg=self.BG_MAIN)
            self.root.resizable(True, True)
            self._compact_height = 430
            self._expanded_height = 640
            self.root.geometry(f"540x{self._compact_height}")
            self.root.minsize(500, 410)

            self._msg_queue: queue.Queue[tuple[str, object]] = queue.Queue()
            self._worker: Optional[threading.Thread] = None
            self._is_busy = False
            self._log_visible = False
            self._last_output_dir: Optional[str] = None

            self._setup_style()
            self._build_ui()
            self._poll_queue()

        def _setup_style(self) -> None:
            style = ttk.Style()
            available = style.theme_names()
            for preferred in ("vista", "xpnative", "clam"):
                if preferred in available:
                    style.theme_use(preferred)
                    break
            style.configure("HZip.Horizontal.TProgressbar", thickness=14)

        def _make_big_button(
            self,
            parent: tk.Widget,
            icon: str,
            title: str,
            subtitle: str,
            bg: str,
            hover_bg: str,
            command: Callable[[], None],
        ) -> tk.Button:
            btn = tk.Button(
                parent,
                text=f"{icon}  {title}\n{subtitle}",
                font=("Malgun Gothic", 10, "bold"),
                bg=bg,
                fg="#FFFFFF",
                activebackground=hover_bg,
                activeforeground="#FFFFFF",
                relief=tk.FLAT,
                bd=0,
                cursor="hand2",
                pady=12,
                padx=8,
                justify=tk.CENTER,
                command=command,
            )
            btn.bind("<Enter>", lambda _e: btn.config(bg=hover_bg) if btn["state"] == tk.NORMAL else None)
            btn.bind("<Leave>", lambda _e: btn.config(bg=bg) if btn["state"] == tk.NORMAL else None)
            return btn

        def _build_ui(self) -> None:
            outer = tk.Frame(self.root, bg=self.BG_MAIN, padx=20, pady=18)
            outer.pack(fill=tk.BOTH, expand=True)

            # --- Header ---
            header = tk.Frame(outer, bg=self.BG_MAIN)
            header.pack(fill=tk.X, pady=(0, 14))
            tk.Label(
                header,
                text="HZip",
                font=("Malgun Gothic", 18, "bold"),
                bg=self.BG_MAIN,
                fg=self.ACCENT,
            ).pack(side=tk.LEFT)
            tk.Label(
                header,
                text="  솔리드 압축 · 중복 제거 · 원본 100% 보존",
                font=("Malgun Gothic", 10),
                bg=self.BG_MAIN,
                fg=self.TEXT_MUTED,
            ).pack(side=tk.LEFT, pady=(6, 0))

            # --- Main Action Card ---
            card = tk.Frame(
                outer,
                bg=self.BG_CARD,
                highlightbackground=self.BORDER,
                highlightthickness=1,
                padx=16,
                pady=16,
            )
            card.pack(fill=tk.X, pady=(0, 12))

            tk.Label(
                card,
                text="원하는 작업을 눌러 시작하세요",
                font=("Malgun Gothic", 10, "bold"),
                bg=self.BG_CARD,
                fg=self.TEXT_DARK,
            ).pack(anchor=tk.W, pady=(0, 12))

            btn_row = tk.Frame(card, bg=self.BG_CARD)
            btn_row.pack(fill=tk.X)
            btn_row.columnconfigure(0, weight=1, uniform="act")
            btn_row.columnconfigure(1, weight=1, uniform="act")
            btn_row.columnconfigure(2, weight=1, uniform="act")

            self.btn_comp_file = self._make_big_button(
                btn_row,
                icon="📄",
                title="파일 압축",
                subtitle="파일 1개 압축",
                bg=self.ACCENT,
                hover_bg=self.ACCENT_HOVER,
                command=self._on_compress_file,
            )
            self.btn_comp_file.grid(row=0, column=0, sticky="ew", padx=(0, 8))

            self.btn_comp_dir = self._make_big_button(
                btn_row,
                icon="📁",
                title="폴더 압축",
                subtitle="솔리드+중복제거",
                bg=self.ACCENT,
                hover_bg=self.ACCENT_HOVER,
                command=self._on_compress_folder,
            )
            self.btn_comp_dir.grid(row=0, column=1, sticky="ew", padx=4)

            self.btn_extract = self._make_big_button(
                btn_row,
                icon="📂",
                title="압축 풀기",
                subtitle=".hzip 해제·검증",
                bg=self.GREEN,
                hover_bg=self.GREEN_HOVER,
                command=self._on_extract,
            )
            self.btn_extract.grid(row=0, column=2, sticky="ew", padx=(8, 0))

            # --- Simple 3-Step Preset Selector ---
            preset_row = tk.Frame(card, bg=self.BG_CARD)
            preset_row.pack(fill=tk.X, pady=(14, 0))

            tk.Label(
                preset_row,
                text="압축 강도:",
                font=("Malgun Gothic", 9, "bold"),
                bg=self.BG_CARD,
                fg=self.TEXT_DARK,
            ).pack(side=tk.LEFT, padx=(0, 10))

            self.level_var = tk.IntVar(value=6)
            self.preset_radios: list[tk.Radiobutton] = []
            presets = [
                ("빠르게 (3)", 3),
                ("보통 · 추천 (6)", 6),
                ("최대 · Extreme (9)", 9),
            ]
            for label, val in presets:
                rb = tk.Radiobutton(
                    preset_row,
                    text=label,
                    variable=self.level_var,
                    value=val,
                    font=("Malgun Gothic", 9),
                    bg=self.BG_CARD,
                    fg=self.TEXT_DARK,
                    activebackground=self.BG_CARD,
                    selectcolor=self.BG_CARD,
                    cursor="hand2",
                )
                rb.pack(side=tk.LEFT, padx=(0, 10))
                self.preset_radios.append(rb)

            # --- Status & Progress Card ---
            status_card = tk.Frame(
                outer,
                bg=self.BG_CARD,
                highlightbackground=self.BORDER,
                highlightthickness=1,
                padx=16,
                pady=14,
            )
            status_card.pack(fill=tk.X, pady=(0, 10))

            top_status = tk.Frame(status_card, bg=self.BG_CARD)
            top_status.pack(fill=tk.X, pady=(0, 8))

            self.status_var = tk.StringVar(value="준비 완료 — 위 버튼을 눌러 파일이나 폴더를 선택하세요.")
            tk.Label(
                top_status,
                textvariable=self.status_var,
                font=("Malgun Gothic", 9),
                bg=self.BG_CARD,
                fg=self.TEXT_DARK,
                anchor=tk.W,
            ).pack(side=tk.LEFT, fill=tk.X, expand=True)

            self.btn_open_folder = tk.Button(
                top_status,
                text="📂 폴더 열기",
                font=("Malgun Gothic", 8, "bold"),
                bg="#E2E8F0",
                fg=self.TEXT_DARK,
                relief=tk.FLAT,
                cursor="hand2",
                padx=8,
                pady=2,
                command=self._open_last_folder,
            )

            self.progress_var = tk.DoubleVar(value=0.0)
            self.progress_bar = ttk.Progressbar(
                status_card,
                variable=self.progress_var,
                maximum=100.0,
                mode="determinate",
                style="HZip.Horizontal.TProgressbar",
            )
            self.progress_bar.pack(fill=tk.X)

            # --- Collapsible Detail Log ---
            toggle_row = tk.Frame(outer, bg=self.BG_MAIN)
            toggle_row.pack(fill=tk.X)

            self.btn_toggle_log = tk.Button(
                toggle_row,
                text="▼ 자세한 로그 보기",
                font=("Malgun Gothic", 9),
                bg=self.BG_MAIN,
                fg=self.TEXT_MUTED,
                activebackground=self.BG_MAIN,
                relief=tk.FLAT,
                bd=0,
                cursor="hand2",
                command=self._toggle_log,
            )
            self.btn_toggle_log.pack(side=tk.LEFT)

            self.log_container = tk.Frame(
                outer,
                bg=self.BG_CARD,
                highlightbackground=self.BORDER,
                highlightthickness=1,
                padx=6,
                pady=6,
            )
            self.log_text = scrolledtext.ScrolledText(
                self.log_container,
                state=tk.DISABLED,
                font=("Consolas", 9),
                wrap=tk.WORD,
                height=10,
                relief=tk.FLAT,
            )
            self.log_text.pack(fill=tk.BOTH, expand=True)

            self._append_log("HZip 준비 완료 (v2: 솔리드 압축 + 중복 제거 + Extreme 지원).")

        def _toggle_log(self) -> None:
            self._log_visible = not self._log_visible
            if self._log_visible:
                self.btn_toggle_log.config(text="▲ 자세한 로그 숨기기")
                self.log_container.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
                self.root.geometry(f"{max(540, self.root.winfo_width())}x{self._expanded_height}")
            else:
                self.btn_toggle_log.config(text="▼ 자세한 로그 보기")
                self.log_container.pack_forget()
                self.root.geometry(f"{max(540, self.root.winfo_width())}x{self._compact_height}")

        def _open_last_folder(self) -> None:
            if self._last_output_dir and os.path.isdir(self._last_output_dir):
                try:
                    os.startfile(self._last_output_dir)  # type: ignore[attr-defined]
                except Exception:
                    pass

        def _append_log(self, message: str) -> None:
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self.log_text.config(state=tk.NORMAL)
            self.log_text.insert(tk.END, f"[{ts}] {message}\n")
            self.log_text.see(tk.END)
            self.log_text.config(state=tk.DISABLED)

        def _set_busy(self, busy: bool) -> None:
            self._is_busy = busy
            state = tk.DISABLED if busy else tk.NORMAL
            self.btn_comp_file.config(state=state)
            self.btn_comp_dir.config(state=state)
            self.btn_extract.config(state=state)
            for rb in self.preset_radios:
                rb.config(state=state)
            if busy:
                self.btn_open_folder.pack_forget()

        def _start_worker(self, target_fn: Callable[[], None]) -> None:
            if self._is_busy:
                return
            self._set_busy(True)
            self.progress_var.set(0.0)
            self._worker = threading.Thread(target=target_fn, daemon=True)
            self._worker.start()

        def _on_compress_file(self) -> None:
            src = filedialog.askopenfilename(title="압축할 파일을 선택하세요")
            if not src:
                return
            src_path = Path(src)
            dst = filedialog.asksaveasfilename(
                title="압축 파일을 어디에 저장할까요?",
                initialdir=str(src_path.parent),
                initialfile=src_path.name + ".hzip",
                defaultextension=".hzip",
                filetypes=[("HZip 압축 파일", "*.hzip"), ("모든 파일", "*.*")],
            )
            if not dst:
                return
            level = self.level_var.get()
            self._start_worker(lambda: self._run_compress(src, dst, level))

        def _on_compress_folder(self) -> None:
            src = filedialog.askdirectory(title="압축할 폴더를 선택하세요")
            if not src:
                return
            src_path = Path(src)
            dst = filedialog.asksaveasfilename(
                title="압축 파일을 어디에 저장할까요?",
                initialdir=str(src_path.parent),
                initialfile=src_path.name + ".hzip",
                defaultextension=".hzip",
                filetypes=[("HZip 압축 파일", "*.hzip"), ("모든 파일", "*.*")],
            )
            if not dst:
                return
            level = self.level_var.get()
            self._start_worker(lambda: self._run_compress(src, dst, level))

        def _on_extract(self) -> None:
            arc = filedialog.askopenfilename(
                title="압축을 풀 .hzip 파일을 선택하세요",
                filetypes=[("HZip 압축 파일", "*.hzip"), ("모든 파일", "*.*")],
            )
            if not arc:
                return
            arc_path = Path(arc)
            out_dir = filedialog.askdirectory(
                title="압축을 풀 폴더를 선택하세요",
                initialdir=str(arc_path.parent),
            )
            if not out_dir:
                return
            self._start_worker(lambda: self._run_extract(arc, out_dir))

        def _run_compress(self, src: str, dst: str, level: int) -> None:
            try:
                stats = compress_path(
                    src,
                    dst,
                    level=level,
                    progress_cb=lambda cur, tot, msg: self._msg_queue.put(("progress", (cur, tot, msg))),
                    log_cb=lambda m: self._msg_queue.put(("log", m)),
                )
                saved = max(0.0, 100.0 - stats["ratio_pct"])
                summary = f"압축 완료! ({stats['files']}개 파일, {saved:.1f}% 용량 절감)"
                dedup_line = (
                    f"• 중복 파일 제거: {stats['dedup_count']}개 ({stats['dedup_saved_bytes']:,} B 절약)\n"
                    if stats.get("dedup_count", 0) > 0
                    else ""
                )
                detail = (
                    f"압축이 완료되었습니다!\n\n"
                    f"• 파일 수: {stats['files']}개 (솔리드 블록 {stats.get('solid_blocks', 0)}개)\n"
                    f"{dedup_line}"
                    f"• 원본 크기: {stats['original_size']:,} B\n"
                    f"• 압축 후: {stats['archive_size']:,} B ({stats['ratio_pct']:.2f}%)\n"
                    f"• 소요 시간: {stats['elapsed_sec']:.2f}초\n"
                    f"• 저장 위치: {dst}"
                )
                self._msg_queue.put(("done", (summary, detail, str(Path(dst).parent))))
            except Exception as exc:
                self._msg_queue.put(("error", str(exc)))

        def _run_extract(self, arc: str, out_dir: str) -> None:
            try:
                stats = extract_archive(
                    arc,
                    out_dir,
                    progress_cb=lambda cur, tot, msg: self._msg_queue.put(("progress", (cur, tot, msg))),
                    log_cb=lambda m: self._msg_queue.put(("log", m)),
                )
                summary = f"압축 풀기 완료! ({stats['files']}개 파일 무결성 확인됨)"
                detail = (
                    f"압축 풀기 및 원본 무결성(SHA-256) 검증을 완료했습니다!\n\n"
                    f"• 복원 파일: {stats['files']}개 ({stats['total_bytes']:,} B)\n"
                    f"• 소요 시간: {stats['elapsed_sec']:.2f}초\n"
                    f"• 저장 폴더: {out_dir}"
                )
                self._msg_queue.put(("done", (summary, detail, out_dir)))
            except Exception as exc:
                self._msg_queue.put(("error", str(exc)))

        def _poll_queue(self) -> None:
            try:
                while True:
                    kind, payload = self._msg_queue.get_nowait()
                    if kind == "log":
                        self._append_log(str(payload))
                    elif kind == "progress":
                        cur, tot, msg = payload  # type: ignore[misc]
                        pct = (cur / tot * 100.0) if tot > 0 else 100.0
                        self.progress_var.set(pct)
                        self.status_var.set(f"{msg} ({pct:.0f}%)")
                    elif kind == "done":
                        summary, detail, out_folder = payload  # type: ignore[misc]
                        self._set_busy(False)
                        self.progress_var.set(100.0)
                        self.status_var.set(summary)
                        self._last_output_dir = out_folder
                        self.btn_open_folder.pack(side=tk.RIGHT, padx=(8, 0))
                        messagebox.showinfo("HZip 완료", detail)
                    elif kind == "error":
                        self._set_busy(False)
                        self.status_var.set("오류가 발생했습니다.")
                        self._append_log(f"[오류] {payload}")
                        messagebox.showerror("HZip 오류", str(payload))
            except queue.Empty:
                pass
            finally:
                self.root.after(50, self._poll_queue)

    root = tk.Tk()
    HZipApp(root)
    root.mainloop()


# =============================================================================
# Entry Point
# =============================================================================

def main() -> int:
    if len(sys.argv) > 1:
        return run_cli(sys.argv[1:])
    run_gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
