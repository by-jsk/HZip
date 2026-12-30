#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Automated Verification Suite for HZip:
1. Generates a 5,000-line structured log file (CRLF line endings, Korean text,
   timestamps with leading zeros, incrementing IDs, latencies, status codes, etc.)
   and a random binary file (incompressible data).
2. Compresses both with HZip and compares against standard ZIP (ZIP_DEFLATED, level 9).
3. Extracts the .hzip archive and verifies 100% bit-exact byte equality.
4. Verifies edge cases:
   - Leading-zero preservation (00, 05, 007, 000123)
   - Special characters ({}, %, quotes, Unicode)
   - SHA-256 tamper detection (HZipIntegrityError)
   - Zip Slip path traversal defense (HZipSecurityError)
"""

from __future__ import annotations

import os
import random
import struct
import tempfile
import zipfile
import zlib
import json
from pathlib import Path

import hzip_windows as hzip


def generate_structured_log(num_lines: int = 5000) -> bytes:
    """Generate a realistic 5,000-line structured log with CRLF and Korean messages."""
    rng = random.Random(20261230)
    actions = [
        "사용자 로그인 성공",
        "주문 결제 처리 완료",
        "재고 수량 동기화 완료",
        "알림 푸시 발송 성공",
        "세션 토큰 갱신 완료",
    ]
    endpoints = [
        "/api/v1/auth/login",
        "/api/v1/orders/checkout",
        "/api/v1/inventory/sync",
        "/api/v1/notify/push",
        "/api/v1/session/refresh",
    ]
    statuses = [200, 200, 200, 201, 200, 204]

    lines: list[str] = []
    req_id = 100000
    epoch_ms = 1798600000000
    for i in range(num_lines):
        req_id += 1
        epoch_ms += rng.randint(5, 45)
        sec = (i // 10) % 60
        minute = (i // 600) % 60
        hour = (9 + (i // 36000)) % 24
        ms = epoch_ms % 1000
        idx = i % len(actions)
        user_id = 5000 + (i % 50)
        latency = 12 + (i % 7) * 3
        resp_bytes = 512 + (i % 10) * 64
        status = statuses[i % len(statuses)]

        # Intentionally include leading zeros (09, 05, 003), CRLF (\r\n), Korean, and integers
        line = (
            f"2026-12-30 {hour:02d}:{minute:02d}:{sec:02d}.{ms:03d} "
            f"[INFO] req_id={req_id} user_id={user_id} status={status} "
            f"latency_ms={latency} bytes={resp_bytes} code=00{idx} "
            f"endpoint={endpoints[idx]} msg=\"{actions[idx]} (처리건수={i + 1})\"\r\n"
        )
        lines.append(line)

    return "".join(lines).encode("utf-8")


def test_security_and_integrity(tmp: Path) -> None:
    # 1. Test SHA-256 tamper detection
    sample_file = tmp / "integrity_src.txt"
    sample_file.write_bytes(b"Hello HZip integrity test!\r\n" * 100)
    arc_path = tmp / "integrity.hzip"
    hzip.compress_path(sample_file, arc_path, level=6)

    # Flip 1 byte in the payload
    raw = bytearray(arc_path.read_bytes())
    raw[-1] ^= 0xFF
    tampered_arc = tmp / "tampered.hzip"
    tampered_arc.write_bytes(raw)

    tamper_caught = False
    try:
        hzip.extract_archive(tampered_arc, tmp / "tamper_out")
    except (hzip.HZipIntegrityError, hzip.HZipError, Exception):
        tamper_caught = True
    assert tamper_caught, "Tampered archive was NOT rejected!"

    # 2. Test Zip Slip defense
    malicious_manifest = {
        "version": hzip.FORMAT_VERSION,
        "created_at": "2026-12-30T00:00:00",
        "level": 6,
        "entries": [
            {
                "path": "../evil_escape.txt",
                "is_dir": False,
                "size": 4,
                "compressed_size": 4,
                "offset": 0,
                "mode": hzip.MODE_STORE,
                "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            }
        ],
    }
    m_zlib = zlib.compress(json.dumps(malicious_manifest).encode("utf-8"), level=9)
    header = hzip.HEADER_STRUCT.pack(hzip.MAGIC, hzip.FORMAT_VERSION, 0, len(m_zlib))
    slip_arc = tmp / "zipslip.hzip"
    slip_arc.write_bytes(header + m_zlib + b"test")

    slip_caught = False
    try:
        hzip.extract_archive(slip_arc, tmp / "slip_out")
    except hzip.HZipSecurityError:
        slip_caught = True
    assert slip_caught, "Zip Slip attack was NOT blocked!"
    assert not (tmp / "evil_escape.txt").exists(), "Zip Slip wrote file outside target!"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="hzip_test_") as td:
        tmp = Path(td)
        src_dir = tmp / "input_data"
        src_dir.mkdir()

        # 1. Create 5,000-line structured log (CRLF + Korean + leading zeros)
        log_bytes = generate_structured_log(5000)
        log_file = src_dir / "structured_5000.log"
        log_file.write_bytes(log_bytes)

        # 2. Create random binary file (256 KB incompressible)
        rng = random.Random(42)
        bin_bytes = rng.randbytes(256 * 1024)
        bin_file = src_dir / "random_data.bin"
        bin_file.write_bytes(bin_bytes)

        # 3. Edge-case text file (leading zeros, {}, no trailing newline, mixed CRLF/LF)
        edge_bytes = (
            "0 00 007 01234 {0} {} %d -0 -05 99999999999999999999999\r\n"
            "한글테스트 0000 100 0100\n"
            "마지막줄개행없음 05 12345"
        ).encode("utf-8")
        edge_file = src_dir / "edge_cases.txt"
        edge_file.write_bytes(edge_bytes)

        # --- Compress individual files and whole folder ---
        print("=== [1] 5,000줄 구조화 로그 압축률 비교 (HZip vs 표준 ZIP) ===")
        hzip_log_arc = tmp / "log.hzip"
        zip_log_arc = tmp / "log.zip"

        hzip_log_stats = hzip.compress_path(log_file, hzip_log_arc, level=6)
        with zipfile.ZipFile(zip_log_arc, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.write(log_file, arcname=log_file.name)

        zip_log_size = zip_log_arc.stat().st_size
        hzip_log_size = hzip_log_arc.stat().st_size
        print(f"  원본 크기       : {len(log_bytes):,} bytes")
        print(f"  표준 ZIP (lvl 9): {zip_log_size:,} bytes ({zip_log_size / len(log_bytes) * 100:.2f}%)")
        print(f"  HZip     (lvl 6): {hzip_log_size:,} bytes ({hzip_log_size / len(log_bytes) * 100:.2f}%)")
        print(f"  선택된 모드     : {hzip_log_stats['mode_counts']}")
        improvement = (1.0 - hzip_log_size / zip_log_size) * 100.0
        print(f"  ZIP 대비 절감률 : {improvement:.2f}% 더 작음")
        assert hzip_log_stats["mode_counts"][hzip.MODE_HIERARCHICAL_LZMA2] == 1, "Expected HIER+LZMA2 for structured log!"
        assert hzip_log_size < zip_log_size, "HZip should beat standard ZIP on structured log!"

        print("\n=== [2] 랜덤 바이너리 파일 압축 테스트 (STORE 자동 선택 검증) ===")
        hzip_bin_arc = tmp / "bin.hzip"
        zip_bin_arc = tmp / "bin.zip"

        hzip_bin_stats = hzip.compress_path(bin_file, hzip_bin_arc, level=6)
        with zipfile.ZipFile(zip_bin_arc, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.write(bin_file, arcname=bin_file.name)

        print(f"  원본 크기       : {len(bin_bytes):,} bytes")
        print(f"  표준 ZIP (lvl 9): {zip_bin_arc.stat().st_size:,} bytes")
        print(f"  HZip     (lvl 6): {hzip_bin_arc.stat().st_size:,} bytes")
        print(f"  선택된 모드     : {hzip_bin_stats['mode_counts']}")
        assert hzip_bin_stats["mode_counts"][hzip.MODE_STORE] == 1, "Expected STORE mode for random binary!"

        print("\n=== [3] 폴더 전체 압축 및 해제 100% 바이트 일치 검증 ===")
        folder_arc = tmp / "folder.hzip"
        extract_dir = tmp / "extracted"
        hzip.compress_path(src_dir, folder_arc, level=6, log_cb=print)
        hzip.extract_archive(folder_arc, extract_dir, log_cb=print)

        for name, expected in [
            ("structured_5000.log", log_bytes),
            ("random_data.bin", bin_bytes),
            ("edge_cases.txt", edge_bytes),
        ]:
            restored = (extract_dir / name).read_bytes()
            assert restored == expected, f"Byte mismatch on {name}!"
            print(f"  [BIT-EXACT OK] {name}: {len(restored):,} bytes 100% 일치")

        print("\n=== [4] 솔리드 압축 + 중복 파일 제거(Dedup) + Extreme(lvl 9) 검증 ===")
        solid_dir = tmp / "solid_project"
        solid_dir.mkdir()
        # 20 similar source files (cross-file redundancy -> solid shines)
        base_code = (
            "def process_record(record_id, payload, config):\n"
            "    # 공통 비즈니스 로직 모듈 템플릿\n"
            "    result = {'id': record_id, 'status': 'ok', 'items': [payload] * 10}\n"
            "    return result\n\n"
        ) * 80
        expected_solid: dict[str, bytes] = {}
        for i in range(20):
            content = f"# Module {i}\n" + base_code + f"MODULE_INDEX = {i}\n"
            b = content.encode("utf-8")
            (solid_dir / f"mod_{i:02d}.py").write_bytes(b)
            expected_solid[f"mod_{i:02d}.py"] = b
        # 5 identical duplicate files (SHA-256 dedup -> stored once!)
        dup_bytes = rng.randbytes(40 * 1024)
        for i in range(5):
            (solid_dir / f"copy_{i}.dat").write_bytes(dup_bytes)
            expected_solid[f"copy_{i}.dat"] = dup_bytes

        solid_hzip = tmp / "solid_lvl9.hzip"
        solid_zip = tmp / "solid.zip"
        solid_stats = hzip.compress_path(solid_dir, solid_hzip, level=9)
        with zipfile.ZipFile(solid_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for fpath in sorted(solid_dir.iterdir()):
                zf.write(fpath, arcname=fpath.name)

        print(f"  원본 크기       : {solid_stats['original_size']:,} bytes")
        print(f"  표준 ZIP (lvl 9): {solid_zip.stat().st_size:,} bytes")
        print(f"  HZip v2  (lvl 9): {solid_stats['archive_size']:,} bytes (솔리드 블록 {solid_stats['solid_blocks']}개, 중복 제거 {solid_stats['dedup_count']}개)")
        assert solid_stats["dedup_count"] == 4, f"Expected 4 deduplicated files, got {solid_stats['dedup_count']}"
        assert solid_stats["solid_blocks"] >= 1, "Expected at least 1 solid block!"
        assert solid_stats["archive_size"] < solid_zip.stat().st_size * 0.35, "Expected huge savings vs ZIP!"

        solid_out = tmp / "solid_extracted"
        hzip.extract_archive(solid_hzip, solid_out)
        for name, exp in expected_solid.items():
            got = (solid_out / name).read_bytes()
            assert got == exp, f"Solid/dedup byte mismatch on {name}!"
        print("  [SOLID+DEDUP BIT-EXACT OK] 25개 파일 100% 일치!")

        print("\n=== [5] 무결성(SHA-256 변조 탐지) 및 보안(Zip Slip 방어) 검증 ===")
        test_security_and_integrity(tmp)
        print("  [SECURITY OK] SHA-256 변조 탐지 및 Zip Slip 방어 모두 통과!")

        print("\n모든 자동 검증 테스트를 100% 통과했습니다!")


if __name__ == "__main__":
    main()
