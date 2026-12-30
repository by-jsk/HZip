# HZip 아키텍처 및 `.hzip` v2 포맷 명세서

## 1. 전체 압축 파이프라인

```text
[입력 파일/폴더]
      │
      ▼
(1) 병렬 스캔 & SHA-256 해싱 (rayon)
      │
      ├──► 동일 (size, sha256) 이미 존재 ──► [DEDUP] 메타데이터 링크만 기록 (0 B)
      │
      ├──► 사전 압축 확장자 / 고엔트로피 ──► [STORE] 원본 바이트 그대로 저장
      │
      └──► 압축 가능 고유 파일
            ├──► UTF-8 & 3계층 전처리 15% 이상 절감 ──► [HIER+LZMA2] 3계층 전처리 수행
            └──► 일반 텍스트/바이너리                ──► [LZMA2] 원본 그대로 투입
                        │
                        ▼
(2) 확장자별 정렬 후 솔리드 블록 분할 (lvl 3: 8MB / lvl 6: 32MB / lvl 9: 64MB)
                        │
                        ▼
(3) 멀티코어 병렬 LZMA2(XZ) 압축 (블록 크기가 원본 이상이면 자동 STORE 폴백)
                        │
                        ▼
(4) [.hzip 아카이브 출력: 12B 헤더 + zlib JSON 매니페스트 + 페이로드]
```

---

## 2. 3계층 계층적 전처리 알고리즘 (`HIER+LZMA2`)

UTF-8 텍스트 파일을 줄 단위로 분리(`splitlines(keepends=True)`)하여 CRLF(`\r\n`), LF(`\n`), CR(`\r`) 및 마지막 줄 개행 유무를 1바이트 오차 없이 보존합니다.

### 정수 토큰화 규칙 (100% Bit-Exact 보장)
- 정규식 등가 규칙: `(?<![0-9])(0|[1-9][0-9]{0,17})(?![0-9])`
- **선행 0이 있는 숫자**(`00`, `05`, `007`, `0012`)는 정수로 분리하지 않고 리터럴 템플릿에 그대로 남깁니다.
- 따라서 분리된 모든 정수 `x`는 `str(int(x)) == x`를 수학적으로 100% 만족합니다.
- 플레이스홀더 이스케이프 충돌을 원천 차단하기 위해 각 템플릿을 **리터럴 문자열 세그먼트 배열**(`segments[0..k]`)로 저장합니다.

### 3계층 바이너리 직렬화 구조
1. **Layer 1 — 템플릿 사전 (Template Dictionary)**
   - `uvarint(num_templates)`
   - 각 템플릿: `uvarint(num_segments)` + 각 세그먼트의 `uvarint(utf8_len)` + `utf8_bytes`
2. **Layer 2 — 라인별 템플릿 ID 델타**
   - `uvarint(num_lines)`
   - 이전 라인의 `tid`와의 차이(`delta = tid - prev_tid`)를 **ZigZag + unsigned LEB128 Varint**로 인코딩
3. **Layer 3 — 동일 템플릿 내 컬럼별 정수 델타 (Column-Major)**
   - 각 템플릿 `tid`의 각 컬럼 `col_idx`별로 해당 템플릿이 등장한 모든 행의 정수 값을 모아, 직전 값과의 차이(`delta = val - prev_val`)를 **ZigZag + unsigned LEB128 Varint**로 인코딩
   - 예: 타임스탬프·시퀀스 번호 컬럼은 `1, 1, 1, ...`의 1바이트 델타 스트림으로 변환되어 LZMA2 압축 효율이 극대화됩니다.

---

## 3. `.hzip` 바이너리 컨테이너 포맷 (v2)

| 오프셋 | 크기 | 필드 | 설명 |
|---:|---:|---|---|
| `0` | 4 B | `magic` | `"HZIP"` (`0x48 0x5A 0x49 0x50`) |
| `4` | 2 B | `version` | Little-Endian `u16` (`1` 또는 `2`) |
| `6` | 2 B | `flags` | Little-Endian `u16` (예약, `0`) |
| `8` | 4 B | `manifest_len` | Little-Endian `u32` (zlib 압축 매니페스트 길이) |
| `12` | `manifest_len` | `manifest_zlib` | UTF-8 JSON 매니페스트 (`zlib` level 9 압축) |
| `12 + manifest_len` | 가변 | `payload` | 개별 파일 및 솔리드 블록 페이로드 연속 배치 |

### 매니페스트 JSON 스키마
```json
{
  "version": 2,
  "created_at": "2026-12-30T15:00:00",
  "level": 6,
  "solid_blocks": [
    {
      "id": 0,
      "offset": 0,
      "compressed_size": 20680,
      "uncompressed_size": 243239
    }
  ],
  "entries": [
    {
      "path": "logs/server.log",
      "is_dir": false,
      "size": 941893,
      "compressed_size": 0,
      "offset": 0,
      "mode": 2,
      "sha256": "e3b0c442...",
      "solid_block": 0,
      "solid_offset": 0,
      "solid_length": 243119,
      "dedup": false
    }
  ]
}
```
- `mode`: `0 = STORE`, `1 = LZMA2`, `2 = HIER+LZMA2`
- `solid_block >= 0`: 해당 솔리드 블록 내부 `[solid_offset .. solid_offset + solid_length]` 참조
- `dedup: true`: 원본 파일과 동일한 `solid_block`/`offset`을 공유

---

## 4. 보안 및 무결성 설계

1. **Zip Slip 경로 탈출 방어**:
   - 해제 시작 전 모든 엔트리 경로를 사전 검증합니다(Fail-fast).
   - 절대 경로(`/`, `\`), 드라이브 문자(`C:`), `.` / `..` 세그먼트를 모두 거부하고 최종 정규화 경로가 출력 폴더 하위에 있는지 확인합니다.
2. **SHA-256 무결성 검증**:
   - 모든 파일은 복원 직후 `크기`와 `SHA-256` 해시를 매니페스트와 대조하며, 1비트라도 불일치하면 즉시 오류를 발생시키고 손상된 파일을 디스크에 쓰지 않습니다.
3. **비관리자 Windows 탐색기 연동**:
   - `HKEY_CURRENT_USER\Software\Classes` 하위에만 등록하므로 UAC 관리자 권한 없이 안전하게 등록/해제할 수 있습니다.
