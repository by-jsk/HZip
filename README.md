<p align="center">
  <img src="docs/hzip_icon.png" alt="HZip Icon" width="112" />
</p>

# HZip — 계층적 무손실 파일 압축 프로그램 (Rust Native & Python)

**HZip**은 구조화된 텍스트·로그·소스코드·개발 워크스페이스 환경에서 **100% Bit-Exact 무손실**을 보장하면서도 기존 ZIP 및 7-Zip을 크게 앞서는 압축률과 속도를 달성하기 위해 설계된 Windows용 차세대 파일 압축 프로그램입니다.

---

## 핵심 특징

- **FastCDC 청크 단위 부분 중복 제거 (v3)**: Gear 롤링 해시(4KB~64KB)로 파일 내부를 콘텐츠 경계로 분할해, **파일이 일부만 수정된 여러 버전 사이에서도 공통 블록을 1번만 저장**합니다.
- **내장 RAG BM25 검색 인덱스 & 무해제 검색 (v3)**: `.hzip` 아카이브를 디스크에 풀지 않고도 **수 밀리초(ms) 안에 문서 내용 BM25 검색 및 LLM용 텍스트 청크 즉시 추출**이 가능합니다.
- **크로스플랫폼 Python RAG SDK (`python/hzip_rag.py`)**: 외부 의존성 0개로 Linux/macOS/Windows의 Gemini·LangChain·LlamaIndex·FastAPI 파이프라인에 바로 연결할 수 있습니다.
- **3계층 계층적 전처리 (`HIER+LZMA2`)**: UTF-8 텍스트/로그에서 선행 0이 없는 정수만 분리하여
  1. **1계층**: 템플릿 사전 (리터럴 문자열 세그먼트)
  2. **2계층**: 라인별 템플릿 ID 델타 (`ZigZag + LEB128 Varint`)
  3. **3계층**: 동일 템플릿 내 컬럼별 정수 델타 (`ZigZag + LEB128 Varint`)
  로 변환한 뒤 LZMA2로 압축합니다.
- **3모드 자동 선택**: 파일별로 `HIER+LZMA2` / `LZMA2` / `STORE` 중 가장 작은 결과를 자동 선택하여 이미 압축된 파일(JPG, MP4, ZIP 등)이 커지는 현상을 방지합니다.
- **전역 SHA-256 중복 파일 제거 (Deduplication)**: 아카이브 전체에서 내용이 100% 동일한 파일은 **단 1번만 저장**합니다.
- **확장자별 멀티코어 솔리드 압축 (Solid LZMA2)**: 유사 확장자 파일끼리 묶어 8MB/32MB/64MB 솔리드 블록으로 병렬(`rayon`) 압축합니다.
- **보안 및 무결성**: 모든 파일에 **SHA-256 해시**를 기록해 해제 시 1바이트 오차 없이 검증하며, **Zip Slip 경로 탈출 공격**을 차단합니다.
- **Windows 친화 GUI + CLI**:
  - 드래그 앤 드롭 (파일/폴더 → 즉시 압축, `.hzip` → 미리보기)
  - 압축 파일 내부 미리보기 및 실시간 검색
  - 원클릭 Windows 탐색기 우클릭 메뉴 & `.hzip` 더블클릭 연결 (관리자 권한 불필요)
  - Rust 버전과 Python 버전 간 **`.hzip` 포맷 100% 양방향 호환**

---

## 벤치마크 결과

### 1. 실제 개발 워크스페이스 폴더 (원본: 572.09 MB / 11,708개 파일)
| 아카이브 | 최종 크기 | 원본 대비 | 7-Zip 대비 |
|---|---:|---:|---:|
| 표준 ZIP (`workspace.zip`) | 315.20 MB | 55.10% | +44.4% |
| 7-Zip (`workspace.7z`) | 218.33 MB | 38.16% | 기준 |
| **HZip v2 (`level 6`)** | **111.70 MB** | **19.52%** | **-48.8%** |
| **HZip v2 (`level 9`)** | **110.02 MB** | **19.23%** | **-49.6% (약 2배 효율)** |

### 2. 중복 파일 0개 순수 데이터셋 비교
| 데이터셋 (원본) | ZIP (lvl 9) | 순수 LZMA2 (7-Zip 최대급) | **HZip v2 (lvl 9)** | 7-Zip급 대비 추가 절감 |
|---|---:|---:|---:|---:|
| 5만 줄 서버 로그 (6.45 MB) | 819,955 B (12.12%) | 431,960 B (6.38%) | **201,870 B (2.98%)** | **-53.3% (2.14배)** |
| 5만 행 IoT 시계열 CSV (2.04 MB) | 573,164 B (26.84%) | 314,028 B (14.70%) | **107,812 B (5.05%)** | **-65.7% (2.91배)** |
| 100개 코드+JSON 폴더 (0.61 MB) | 82,726 B (12.89%) | 14,100 B (2.20%) | **9,208 B (1.44%)** | **-34.7% (1.53배)** |
| 10MB 이미압축/랜덤 폴더 | 10,489,982 B (0.24s) | — | **10,486,445 B (0.01s)** | **24배 빠름 (`STORE`)** |

---

## 프로젝트 구조

```text
HZip/
├── README.md                 # 프로젝트 개요 및 사용법
├── docs/
│   ├── PLANNING.md           # 기획 의도 및 상세 기획서
│   └── ARCHITECTURE.md       # .hzip v2 바이너리 포맷 및 엔진 설계서
├── rust/                     # Rust 네이티브 GUI + CLI (권장, 단일 5.2MB EXE)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs           # 진입점 (CLI / 탐색기 연동 / GUI)
│       ├── engine.rs         # HZip v2 코어 엔진 (계층적 전처리·솔리드·중복제거·보안)
│       ├── gui.rs            # egui/eframe GUI (드래그앤드롭·미리보기·연동 버튼)
│       └── shell.rs          # Windows 탐색기 우클릭 메뉴 및 .hzip 연결
└── python/                   # Python 표준 라이브러리 레퍼런스 구현 + 검증 스크립트
    ├── hzip_windows.py       # 외부 의존성 0개 단일 파일 구현 (tkinter + CLI)
    └── test_hzip.py          # 자동 검증 테스트 스위트
```

---

## 빌드 및 실행

### Rust 네이티브 빌드 (Windows)
```powershell
cd rust
cargo build --release
# 결과물: rust\target\release\HZip.exe
```

### CLI 사용법
```powershell
# GUI 실행 (인자 없이 실행)
HZip.exe

# 파일 또는 폴더 압축 (강도 1~9, 기본값 6)
HZip.exe c <입력경로> <출력.hzip> -l 6

# 압축 해제 및 SHA-256 무결성 검증
HZip.exe x <아카이브.hzip> <출력폴더>

# 아카이브 내부 목록 미리보기
HZip.exe l <아카이브.hzip>

# 압축 해제 없이 RAG BM25 전문 검색 (JSON 지원)
HZip.exe search <아카이브.hzip> "SHA-256 무결성" -k 5 --json

# LLM/RAG 파이프라인용 오버랩 텍스트 청크 JSON 추출
HZip.exe rag-chunks <아카이브.hzip> "계층적 압축" -k 5 --chunk-size 800 --overlap 100
```

### Python RAG 파이프라인 바로 붙이기 (Linux / macOS / Windows, 외부 의존성 0개)
```python
from hzip_rag import HZipRAG

# 압축을 풀지 않고 .hzip 지식베이스에서 바로 검색 및 LLM 컨텍스트 생성
with HZipRAG("knowledge.hzip") as kb:
    hits = kb.search("SHA-256 무결성 검증", top_k=5)
    chunks = kb.retrieve_chunks("FastCDC", top_k=5, chunk_size=800, overlap=100)
    context = kb.build_llm_context("계층적 압축 원리", top_k=4, max_chars=6000)
```

### Python 레퍼런스 실행 및 자동 테스트
```powershell
cd python
python test_hzip.py
python hzip_windows.py
```

---

## 상세 문서
- [기획 의도 및 상세 기획서 (docs/PLANNING.md)](docs/PLANNING.md)
- [아키텍처 및 .hzip 포맷 명세 (docs/ARCHITECTURE.md)](docs/ARCHITECTURE.md)
