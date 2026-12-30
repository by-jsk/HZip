#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HZip v3 Automated Verification:
  - FastCDC chunk-level partial deduplication (10 modified doc versions, 0 whole-file duplicates)
  - 100% Bit-Exact extraction & SHA-256 verification
  - Rust CLI zero-extraction BM25 RAG search (`HZip.exe search ... --json`)
  - Cross-platform Python HZipRAG SDK (`hzip_rag.py`) reading Rust-created v3 archive
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hzip_rag import HZipRAG


def main() -> None:
    rust_exe = r"C:\Users\NG-JSK\.gemini\antigravity\scratch\HZip-Rust\target\release\HZip.exe"

    with tempfile.TemporaryDirectory(prefix="hzip_v3_test_") as td:
        tmp = Path(td)
        src = tmp / "rag_kb"
        src.mkdir()

        # 1. Create 10 modified versions of a ~110KB technical spec (0 whole-file duplicates -> tests FastCDC!)
        rng = random.Random(777)
        base_blocks = [
            f"## 섹션 {i}: 분산 스토리지 및 FastCDC 청크 중복 제거 아키텍처 설명 "
            + "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789 ", k=1800))
            + "\n"
            for i in range(60)
        ]
        for v in range(1, 11):
            blocks = list(base_blocks)
            blocks[v * 4] = (
                f"## 버전 v{v} 변경사항: FastCDC 롤링 해시 최적화 및 SHA-256 무결성 검증 패치 #{v}\n"
                + blocks[v * 4]
            )
            (src / f"spec_v{v:02d}.md").write_bytes("".join(blocks).encode("utf-8"))

        # 2. Distinct Korean/English RAG docs
        (src / "security_guide.md").write_bytes(
            "# 보안 가이드\nZip Slip 경로 탈출 방어와 SHA-256 해시 무결성 검증은 모든 아카이브 해제 시 자동으로 수행됩니다.\n".encode(
                "utf-8"
            )
        )
        (src / "hierarchical_design.md").write_bytes(
            "# 계층적 3계층 압축 설계\n1계층 템플릿 사전, 2계층 템플릿 ID 델타, 3계층 컬럼별 ZigZag LEB128 정수 델타를 사용합니다.\n".encode(
                "utf-8"
            )
        )

        orig_bytes = sum(p.stat().st_size for p in src.rglob("*") if p.is_file())

        zip_path = tmp / "kb.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for p in sorted(src.iterdir()):
                zf.write(p, arcname=p.name)

        hzip_path = tmp / "kb.hzip"
        t0 = time.perf_counter()
        r = subprocess.run([rust_exe, "c", str(src), str(hzip_path), "-l", "6"])
        t_comp = time.perf_counter() - t0
        assert r.returncode == 0, "HZip v3 compress failed!"

        ext_dir = tmp / "ext"
        r = subprocess.run([rust_exe, "x", str(hzip_path), str(ext_dir)])
        assert r.returncode == 0, "HZip v3 extract failed!"
        for p in src.iterdir():
            assert (ext_dir / p.name).read_bytes() == p.read_bytes(), f"Mismatch on {p.name}!"

        r = subprocess.run(
            [rust_exe, "search", str(hzip_path), "Zip Slip 무결성", "-k", "3", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert r.returncode == 0, f"Rust search failed: {r.stderr}"
        rust_hits = json.loads(r.stdout)
        assert len(rust_hits) >= 1 and rust_hits[0]["path"] == "security_guide.md", f"Unexpected hits: {rust_hits}"

        t0 = time.perf_counter()
        with HZipRAG(hzip_path) as kb:
            py_hits = kb.search("계층적 3계층 델타", top_k=3)
            assert len(py_hits) >= 1 and py_hits[0]["path"] == "hierarchical_design.md", f"Unexpected py hits: {py_hits}"
            chunks = kb.retrieve_chunks("FastCDC 버전", top_k=2, chunk_size=400, overlap=50)
            assert len(chunks) >= 1
            ctx = kb.build_llm_context("Zip Slip", top_k=2, max_chars=1000)
            assert "security_guide.md" in ctx
        t_rag = (time.perf_counter() - t0) * 1000.0

        print("=== HZip v3 (FastCDC + RAG) 종합 검증 결과 ===")
        print(f"  원본 크기 (중복파일 0개): {orig_bytes:,} B")
        print(f"  표준 ZIP (lvl 9)        : {zip_path.stat().st_size:,} B ({zip_path.stat().st_size / orig_bytes * 100:.2f}%)")
        print(f"  HZip v3  (lvl 6)        : {hzip_path.stat().st_size:,} B ({hzip_path.stat().st_size / orig_bytes * 100:.2f}%) | {t_comp:.2f}s")
        print(f"  ZIP 대비 절감률         : {(1 - hzip_path.stat().st_size / zip_path.stat().st_size) * 100:.1f}% 더 작음!")
        print("  100% Bit-Exact 복원     : PASS")
        print(f"  Rust CLI RAG 검색       : PASS (1위={rust_hits[0]['path']}, BM25={rust_hits[0]['score']:.2f})")
        print(f"  Python HZipRAG SDK 검색 : PASS (1위={py_hits[0]['path']}, BM25={py_hits[0]['score']:.2f}, {t_rag:.1f}ms, 무해제)")


if __name__ == "__main__":
    main()
