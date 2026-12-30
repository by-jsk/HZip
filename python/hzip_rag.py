#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HZip RAG SDK (Cross-Platform: Linux, macOS, Windows — Zero External Dependencies)

Allows any Python RAG pipeline (Gemini API, LangChain, LlamaIndex, FastAPI, etc.)
to mount a compressed `.hzip` (v1/v2/v3) archive as an ultra-compact, verifiable
knowledge base and perform:
  1. Zero-extraction BM25 keyword search directly over the embedded RAG index
  2. On-demand single-document / FastCDC chunk decompression with SHA-256 verification
  3. Overlapping RAG chunk generation ready for LLM context injection or embedding

Example:
    from hzip_rag import HZipRAG

    with HZipRAG("knowledge.hzip") as kb:
        hits = kb.search("SHA-256 무결성 검증", top_k=5)
        chunks = kb.retrieve_chunks("계층적 압축", top_k=5, chunk_size=800, overlap=100)
"""

from __future__ import annotations

import hashlib
import json
import lzma
import math
import re
import struct
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Optional

MAGIC = b"HZIP"
HEADER_STRUCT = struct.Struct("<4sHHI")

MODE_STORE = 0
MODE_LZMA2 = 1
MODE_HIERARCHICAL_LZMA2 = 2
MODE_FASTCDC = 3

_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


def tokenize(text: str) -> list[str]:
    """Unicode-aware tokenizer matching Rust `rag::tokenize`."""
    out: list[str] = []
    for m in _TOKEN_RE.finditer(text.lower()):
        tok = m.group(0)
        if 2 <= len(tok) <= 40:
            out.append(tok)
    return out


def _zigzag_decode(z: int) -> int:
    return (z >> 1) ^ -(z & 1)


def _decode_uvarint(buf: memoryview, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _hierarchical_decode(buf: bytes) -> bytes:
    mv = memoryview(buf)
    pos = 0
    num_templates, pos = _decode_uvarint(mv, pos)
    templates: list[tuple[str, ...]] = []
    for _ in range(num_templates):
        num_segs, pos = _decode_uvarint(mv, pos)
        segs: list[str] = []
        for _ in range(num_segs):
            seg_len, pos = _decode_uvarint(mv, pos)
            segs.append(bytes(mv[pos : pos + seg_len]).decode("utf-8"))
            pos += seg_len
        templates.append(tuple(segs))

    num_lines, pos = _decode_uvarint(mv, pos)
    line_tids: list[int] = [0] * num_lines
    template_counts: list[int] = [0] * num_templates
    prev_tid = 0
    for i in range(num_lines):
        z, pos = _decode_uvarint(mv, pos)
        tid = prev_tid + _zigzag_decode(z)
        prev_tid = tid
        line_tids[i] = tid
        template_counts[tid] += 1

    template_cols: list[list[list[int]]] = []
    for tid in range(num_templates):
        count = template_counts[tid]
        num_cols = len(templates[tid]) - 1
        cols: list[list[int]] = []
        for _ in range(num_cols):
            col_vals: list[int] = [0] * count
            prev_val = 0
            for r in range(count):
                z, pos = _decode_uvarint(mv, pos)
                val = prev_val + _zigzag_decode(z)
                prev_val = val
                col_vals[r] = val
            cols.append(col_vals)
        template_cols.append(cols)

    cursors = [0] * num_templates
    parts: list[str] = []
    for tid in line_tids:
        segs = templates[tid]
        r_idx = cursors[tid]
        cursors[tid] = r_idx + 1
        cols = template_cols[tid]
        parts.append(segs[0])
        for c_idx in range(len(cols)):
            parts.append(str(cols[c_idx][r_idx]))
            parts.append(segs[c_idx + 1])
    return "".join(parts).encode("utf-8")


def _make_snippet(text: str, query: str, max_chars: int = 160) -> str:
    lower = text.lower()
    idx = 0
    for q in tokenize(query):
        pos = lower.find(q)
        if pos >= 0:
            idx = pos
            break
    start = max(0, idx - 40)
    end = min(len(text), start + max_chars)
    return re.sub(r"[\r\n\t]+", " ", text[start:end]).strip()


def _chunk_text(text: str, chunk_size: int = 800, overlap: int = 100) -> list[str]:
    if not text:
        return []
    step = max(1, chunk_size - overlap)
    chunks: list[str] = []
    for i in range(0, len(text), step):
        seg = text[i : i + chunk_size].strip()
        if seg:
            chunks.append(seg)
        if i + chunk_size >= len(text):
            break
    return chunks


class HZipRAG:
    """
    Zero-extraction RAG Knowledge Base backed directly by a compressed `.hzip` (v1/v2/v3) file.
    Works identically on Linux, macOS, and Windows with zero third-party dependencies.
    """

    def __init__(self, archive_path: str | Path, max_cached_blocks: int = 4) -> None:
        self.archive_path = Path(archive_path)
        self._max_cached_blocks = max(1, max_cached_blocks)
        self._fp: Optional[BinaryIO] = None
        self._block_cache: dict[int, bytes] = {}
        self._block_lru: list[int] = []

        self._fp = open(self.archive_path, "rb")
        header_raw = self._fp.read(HEADER_STRUCT.size)
        if len(header_raw) != HEADER_STRUCT.size:
            raise ValueError("Invalid HZip archive: truncated header")
        magic, version, _flags, manifest_len = HEADER_STRUCT.unpack(header_raw)
        if magic != MAGIC:
            raise ValueError(f"Invalid HZip magic: {magic!r}")
        if version not in (1, 2, 3):
            raise ValueError(f"Unsupported HZip version: v{version}")

        self.version = version
        self._payload_base = HEADER_STRUCT.size + manifest_len
        m_zlib = self._fp.read(manifest_len)
        self.manifest: dict[str, Any] = json.loads(zlib.decompress(m_zlib).decode("utf-8"))
        self.entries: list[dict[str, Any]] = self.manifest.get("entries", [])
        self._solid_map: dict[int, dict[str, Any]] = {
            int(b["id"]): b for b in self.manifest.get("solid_blocks", [])
        }
        self._chunk_map: dict[int, dict[str, Any]] = {
            int(c["id"]): c for c in self.manifest.get("chunks", [])
        }
        self.rag_index: Optional[dict[str, Any]] = self.manifest.get("rag_index")

    def close(self) -> None:
        if self._fp is not None:
            self._fp.close()
            self._fp = None
        self._block_cache.clear()
        self._block_lru.clear()

    def __enter__(self) -> "HZipRAG":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _get_solid_block(self, block_id: int) -> bytes:
        if block_id in self._block_cache:
            return self._block_cache[block_id]
        assert self._fp is not None
        blk = self._solid_map[block_id]
        self._fp.seek(self._payload_base + int(blk["offset"]))
        comp = self._fp.read(int(blk["compressed_size"]))
        data = lzma.decompress(comp, format=lzma.FORMAT_XZ)
        self._block_cache[block_id] = data
        self._block_lru.append(block_id)
        if len(self._block_lru) > self._max_cached_blocks:
            evict = self._block_lru.pop(0)
            self._block_cache.pop(evict, None)
        return data

    def read_bytes(self, entry_index: int, verify_sha256: bool = True) -> bytes:
        """Read and SHA-256 verify a single file directly from the compressed `.hzip`."""
        assert self._fp is not None
        entry = self.entries[entry_index]
        mode = int(entry["mode"])

        if mode == MODE_FASTCDC and entry.get("chunk_ids"):
            parts = []
            for cid in entry["chunk_ids"]:
                cm = self._chunk_map[int(cid)]
                blk = self._get_solid_block(int(cm["solid_block"]))
                s = int(cm["solid_offset"])
                e = s + int(cm["solid_length"])
                parts.append(blk[s:e])
            raw = b"".join(parts)
        elif int(entry.get("solid_block", -1)) >= 0:
            blk = self._get_solid_block(int(entry["solid_block"]))
            s = int(entry["solid_offset"])
            e = s + int(entry["solid_length"])
            sl = blk[s:e]
            raw = _hierarchical_decode(sl) if mode == MODE_HIERARCHICAL_LZMA2 else sl
        else:
            self._fp.seek(self._payload_base + int(entry["offset"]))
            comp = self._fp.read(int(entry["compressed_size"]))
            if mode == MODE_STORE:
                raw = comp
            elif mode == MODE_LZMA2:
                raw = lzma.decompress(comp, format=lzma.FORMAT_XZ)
            elif mode == MODE_HIERARCHICAL_LZMA2:
                raw = _hierarchical_decode(lzma.decompress(comp, format=lzma.FORMAT_XZ))
            else:
                raise ValueError(f"Unsupported mode: {mode}")

        if verify_sha256:
            if len(raw) != int(entry["size"]):
                raise ValueError(f"Size mismatch on {entry['path']}")
            if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError(f"SHA-256 mismatch on {entry['path']}")
        return raw

    def read_text(self, entry_index: int) -> str:
        return self.read_bytes(entry_index).decode("utf-8", errors="replace")

    def list_files(self) -> list[str]:
        return [e["path"] for e in self.entries if not e.get("is_dir", False)]

    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        """
        BM25 search over the embedded RAG index without extracting the archive to disk.
        Returns list of {"entry_index", "path", "score", "size", "snippet"}.
        """
        if not self.rag_index or not self.rag_index.get("doc_count"):
            raise ValueError("Archive does not contain an embedded RAG index (create with HZip v3).")

        q_tokens = tokenize(query)
        if not q_tokens:
            return []

        k1 = 1.5
        b = 0.75
        n = float(self.rag_index["doc_count"])
        avgdl = max(1.0, float(self.rag_index.get("avg_doc_len", 1.0)))
        doc_lens: dict[str, int] = self.rag_index.get("doc_lens", {})
        postings: dict[str, list[list[int]]] = self.rag_index.get("postings", {})

        scores: dict[int, float] = {}
        for q in q_tokens:
            plist = postings.get(q)
            if not plist:
                continue
            df = float(len(plist))
            idf = math.log((n - df + 0.5) / (df + 0.5) + 1.0)
            for doc_id, tf in plist:
                dl = float(doc_lens.get(str(doc_id), doc_lens.get(doc_id, 1)))
                tf_f = float(tf)
                score = idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * dl / avgdl))
                scores[doc_id] = scores.get(doc_id, 0.0) + score

        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
        results: list[dict[str, Any]] = []
        for entry_idx, score in ranked:
            entry = self.entries[entry_idx]
            text = self.read_text(entry_idx)
            results.append(
                {
                    "entry_index": entry_idx,
                    "path": entry["path"],
                    "score": round(score, 4),
                    "size": int(entry["size"]),
                    "snippet": _make_snippet(text, query),
                }
            )
        return results

    def retrieve_chunks(
        self,
        query: str,
        top_k: int = 5,
        chunk_size: int = 800,
        overlap: int = 100,
    ) -> list[dict[str, Any]]:
        """
        Retrieve overlapping text chunks from top-K matching documents, ready for LLM / RAG prompts.
        Returns list of {"source", "chunk_index", "score", "text", "metadata"}.
        """
        hits = self.search(query, top_k=top_k)
        chunks: list[dict[str, Any]] = []
        for hit in hits:
            text = self.read_text(hit["entry_index"])
            for c_idx, c_text in enumerate(_chunk_text(text, chunk_size, overlap)):
                chunks.append(
                    {
                        "source": hit["path"],
                        "chunk_index": c_idx,
                        "score": hit["score"],
                        "text": c_text,
                        "metadata": {
                            "archive": str(self.archive_path.name),
                            "path": hit["path"],
                            "sha256": self.entries[hit["entry_index"]]["sha256"],
                        },
                    }
                )
        return chunks

    def build_llm_context(self, query: str, top_k: int = 4, max_chars: int = 6000) -> str:
        """One-liner helper to build a formatted RAG context block for Gemini / OpenAI / Claude."""
        chunks = self.retrieve_chunks(query, top_k=top_k)
        parts: list[str] = []
        used = 0
        for c in chunks:
            block = f"[출처: {c['source']} #{c['chunk_index']}]\n{c['text']}\n"
            if used + len(block) > max_chars:
                break
            parts.append(block)
            used += len(block)
        return "\n".join(parts)
