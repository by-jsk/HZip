use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

pub const MAGIC: &[u8; 4] = b"HZIP";
pub const FORMAT_VERSION: u16 = 2;
pub const HEADER_SIZE: usize = 12;

pub const MODE_STORE: u8 = 0;
pub const MODE_LZMA2: u8 = 1;
pub const MODE_HIERARCHICAL_LZMA2: u8 = 2;

pub fn mode_name(mode: u8) -> &'static str {
    match mode {
        MODE_STORE => "STORE",
        MODE_LZMA2 => "LZMA2",
        MODE_HIERARCHICAL_LZMA2 => "HIER+LZMA2",
        _ => "UNKNOWN",
    }
}

fn is_precompressed_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".jpg" | ".jpeg" | ".png" | ".webp" | ".gif" | ".heic" | ".avif"
            | ".mp4" | ".mkv" | ".avi" | ".mov" | ".webm" | ".m4v"
            | ".mp3" | ".aac" | ".m4a" | ".ogg" | ".opus" | ".flac" | ".wma"
            | ".zip" | ".7z" | ".rar" | ".gz" | ".bz2" | ".xz" | ".zst" | ".lz4" | ".hzip"
            | ".whl" | ".jar" | ".apk" | ".ipa" | ".dmg" | ".cab" | ".deb" | ".rpm"
            | ".docx" | ".xlsx" | ".pptx" | ".odt" | ".ods" | ".odp" | ".epub" | ".pdf"
            | ".woff" | ".woff2" | ".br"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolidBlockMeta {
    pub id: i64,
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    #[serde(default)]
    pub is_dir: bool,
    pub size: u64,
    #[serde(default)]
    pub compressed_size: u64,
    #[serde(default)]
    pub offset: u64,
    pub mode: u8,
    #[serde(default)]
    pub sha256: String,
    #[serde(default = "default_neg_one")]
    pub solid_block: i64,
    #[serde(default)]
    pub solid_offset: u64,
    #[serde(default)]
    pub solid_length: u64,
    #[serde(default)]
    pub dedup: bool,
}

fn default_neg_one() -> i64 {
    -1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u16,
    #[serde(default)]
    pub created_at: String,
    #[serde(default = "default_level")]
    pub level: u32,
    #[serde(default)]
    pub solid_blocks: Vec<SolidBlockMeta>,
    #[serde(default)]
    pub entries: Vec<ManifestEntry>,
}

fn default_level() -> u32 {
    6
}

#[derive(Debug, Clone)]
pub struct CompressStats {
    pub input: PathBuf,
    pub output: PathBuf,
    pub files: usize,
    pub original_size: u64,
    pub archive_size: u64,
    pub ratio_pct: f64,
    pub solid_blocks: usize,
    pub dedup_count: usize,
    pub dedup_saved_bytes: u64,
    pub mode_counts: [usize; 3],
    pub elapsed_sec: f64,
}

#[derive(Debug, Clone)]
pub struct ExtractStats {
    pub archive: PathBuf,
    pub output_dir: PathBuf,
    pub files: usize,
    pub total_bytes: u64,
    pub elapsed_sec: f64,
}

#[derive(Debug, Clone)]
pub struct ArchivePreview {
    pub archive_path: PathBuf,
    pub archive_size: u64,
    pub version: u16,
    pub level: u32,
    pub created_at: String,
    pub total_files: usize,
    pub total_original_size: u64,
    pub dedup_count: usize,
    pub dedup_saved_bytes: u64,
    pub solid_blocks_count: usize,
    pub entries: Vec<ManifestEntry>,
}

// =============================================================================
// ZigZag & LEB128 Varint (128-bit safe for arbitrary 18-digit deltas)
// =============================================================================

#[inline]
fn zigzag_encode(n: i128) -> u128 {
    if n >= 0 {
        (n as u128) << 1
    } else {
        ((-n as u128) << 1) - 1
    }
}

#[inline]
fn zigzag_decode(z: u128) -> i128 {
    ((z >> 1) as i128) ^ -((z & 1) as i128)
}

#[inline]
fn encode_uvarint(mut n: u128, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(((n & 0x7F) as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

#[inline]
fn decode_uvarint(buf: &[u8], pos: &mut usize) -> Result<u128, String> {
    let mut result: u128 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() {
            return Err("Unexpected EOF while decoding varint".to_string());
        }
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u128) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 126 {
            return Err("Varint overflow".to_string());
        }
    }
}

// =============================================================================
// Fast Bit-Exact Line Splitter & Integer Tokenizer (Matches Python HZip 100%)
// =============================================================================

/// Exact equivalent of Python `str.splitlines(keepends=True)` for \r\n, \n, \r.
fn split_lines_keepends(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                lines.push(&text[start..=i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    lines.push(&text[start..=i + 1]);
                    i += 2;
                } else {
                    lines.push(&text[start..=i]);
                    i += 1;
                }
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Split a line into (literal_segments, parsed_integers) where integers are
/// ASCII runs matching `(?<![0-9])(0|[1-9][0-9]{0,17})(?![0-9])`.
/// Guarantees 100% bit-exact round-trip with zero leading-zero loss.
fn split_line_template<'a>(line: &'a str) -> (Vec<&'a str>, Vec<i128>) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut segments = Vec::new();
    let mut values = Vec::new();
    let mut last_end = 0;
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let dlen = i - start;
            // Valid if: "0" (dlen == 1) OR starts with '1'..='9' and dlen <= 18
            let valid = (dlen == 1) || (bytes[start] != b'0' && dlen <= 18);
            if valid {
                segments.push(&line[last_end..start]);
                let num_str = &line[start..i];
                let val: i128 = num_str.parse().unwrap();
                values.push(val);
                last_end = i;
            }
        } else {
            i += 1;
        }
    }
    segments.push(&line[last_end..]);
    (segments, values)
}

// =============================================================================
// Layer 1 / 2 / 3 Hierarchical Preprocessor (100% Bit-Exact)
// =============================================================================

pub fn hierarchical_encode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 64 {
        return None;
    }
    let sample_len = data.len().min(4096);
    if data[..sample_len].contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    let lines = split_lines_keepends(text);
    if lines.len() < 2 {
        return None;
    }

    let mut template_map: HashMap<Vec<&str>, usize> = HashMap::new();
    let mut templates: Vec<Vec<&str>> = Vec::new();
    let mut line_tids: Vec<usize> = Vec::with_capacity(lines.len());
    let mut template_cols: Vec<Vec<Vec<i128>>> = Vec::new();

    for line in lines {
        let (segments, values) = split_line_template(line);
        let tid = if let Some(&existing) = template_map.get(&segments) {
            existing
        } else {
            let new_id = templates.len();
            let num_cols = segments.len() - 1;
            template_map.insert(segments.clone(), new_id);
            templates.push(segments);
            template_cols.push(vec![Vec::new(); num_cols]);
            new_id
        };
        line_tids.push(tid);
        if !values.is_empty() {
            let cols = &mut template_cols[tid];
            for (c_idx, val) in values.into_iter().enumerate() {
                cols[c_idx].push(val);
            }
        }
    }

    let mut out = Vec::with_capacity(data.len() / 2);

    // Layer 1: Template Dictionary
    encode_uvarint(templates.len() as u128, &mut out);
    for segments in &templates {
        encode_uvarint(segments.len() as u128, &mut out);
        for seg in segments {
            let b = seg.as_bytes();
            encode_uvarint(b.len() as u128, &mut out);
            out.extend_from_slice(b);
        }
    }

    // Layer 2: Line-by-line Template ID Delta (ZigZag + LEB128)
    encode_uvarint(line_tids.len() as u128, &mut out);
    let mut prev_tid: i128 = 0;
    for tid in line_tids {
        let cur = tid as i128;
        encode_uvarint(zigzag_encode(cur - prev_tid), &mut out);
        prev_tid = cur;
    }

    // Layer 3: Per-template, Per-column Integer Delta (ZigZag + LEB128)
    for cols in &template_cols {
        for col_vals in cols {
            let mut prev_val: i128 = 0;
            for &val in col_vals {
                encode_uvarint(zigzag_encode(val - prev_val), &mut out);
                prev_val = val;
            }
        }
    }

    Some(out)
}

pub fn hierarchical_decode(buf: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos: usize = 0;

    // Layer 1: Template Dictionary
    let num_templates = decode_uvarint(buf, &mut pos)? as usize;
    let mut templates: Vec<Vec<String>> = Vec::with_capacity(num_templates);
    for _ in 0..num_templates {
        let num_segs = decode_uvarint(buf, &mut pos)? as usize;
        let mut segs = Vec::with_capacity(num_segs);
        for _ in 0..num_segs {
            let seg_len = decode_uvarint(buf, &mut pos)? as usize;
            if pos + seg_len > buf.len() {
                return Err("Truncated template segment".to_string());
            }
            let s = std::str::from_utf8(&buf[pos..pos + seg_len])
                .map_err(|e| format!("Invalid UTF-8 in template: {e}"))?
                .to_string();
            pos += seg_len;
            segs.push(s);
        }
        templates.push(segs);
    }

    // Layer 2: Line-by-line Template ID Delta
    let num_lines = decode_uvarint(buf, &mut pos)? as usize;
    let mut line_tids = Vec::with_capacity(num_lines);
    let mut template_counts = vec![0usize; num_templates];
    let mut prev_tid: i128 = 0;
    for _ in 0..num_lines {
        let z = decode_uvarint(buf, &mut pos)?;
        let tid = (prev_tid + zigzag_decode(z)) as usize;
        if tid >= num_templates {
            return Err(format!("Invalid template ID: {tid}"));
        }
        prev_tid = tid as i128;
        line_tids.push(tid);
        template_counts[tid] += 1;
    }

    // Layer 3: Per-template, Per-column Integer Delta
    let mut template_cols: Vec<Vec<Vec<i128>>> = Vec::with_capacity(num_templates);
    for tid in 0..num_templates {
        let count = template_counts[tid];
        let num_cols = templates[tid].len().saturating_sub(1);
        let mut cols = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            let mut col_vals = Vec::with_capacity(count);
            let mut prev_val: i128 = 0;
            for _ in 0..count {
                let z = decode_uvarint(buf, &mut pos)?;
                let val = prev_val + zigzag_decode(z);
                prev_val = val;
                col_vals.push(val);
            }
            cols.push(col_vals);
        }
        template_cols.push(cols);
    }

    if pos != buf.len() {
        return Err(format!(
            "Trailing bytes in hierarchical stream: {}",
            buf.len() - pos
        ));
    }

    // Reconstruct Exact Lines
    let mut cursors = vec![0usize; num_templates];
    let mut out = String::with_capacity(buf.len() * 2);
    for tid in line_tids {
        let segs = &templates[tid];
        let row_idx = cursors[tid];
        cursors[tid] = row_idx + 1;
        let cols = &template_cols[tid];
        out.push_str(&segs[0]);
        for c_idx in 0..cols.len() {
            out.push_str(&cols[c_idx][row_idx].to_string());
            out.push_str(&segs[c_idx + 1]);
        }
    }

    Ok(out.into_bytes())
}

// =============================================================================
// LZMA2 (XZ) Helpers & Entropy Probe
// =============================================================================

fn solid_block_limit(level: u32) -> usize {
    match level {
        0..=3 => 8 * 1024 * 1024,
        4..=6 => 32 * 1024 * 1024,
        _ => 64 * 1024 * 1024,
    }
}

pub fn lzma2_compress(data: &[u8], level: u32) -> Result<Vec<u8>, String> {
    let lvl = level.clamp(1, 9);
    let mut opts = XzOptions::with_preset(lvl);
    opts.check_type = lzma_rust2::CheckType::None;
    let mut writer = XzWriter::new(Vec::new(), opts)
        .map_err(|e| format!("XZ init error: {e}"))?;
    writer
        .write_all(data)
        .map_err(|e| format!("XZ write error: {e}"))?;
    writer
        .finish()
        .map_err(|e| format!("XZ finish error: {e}"))
}

pub fn lzma2_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut reader = XzReader::new(data, false);
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| format!("XZ decompress error: {e}"))?;
    Ok(out)
}

fn looks_incompressible(data: &[u8], ext_lower: &str) -> bool {
    if data.is_empty() || is_precompressed_ext(ext_lower) {
        return true;
    }
    if data.len() >= 16384 {
        let sample = &data[..data.len().min(32768)];
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        if enc.write_all(sample).is_ok() {
            if let Ok(comp) = enc.finish() {
                if (comp.len() as f64) >= (sample.len() as f64) * 0.995 {
                    return true;
                }
            }
        }
    }
    false
}

pub fn compress_blob(data: &[u8], level: u32, ext_lower: &str) -> Result<(u8, Vec<u8>), String> {
    let mut best_mode = MODE_STORE;
    let mut best_payload = data.to_vec();

    if data.is_empty() || looks_incompressible(data, ext_lower) {
        return Ok((best_mode, best_payload));
    }

    let lzma_payload = lzma2_compress(data, level)?;
    if lzma_payload.len() < best_payload.len() {
        best_mode = MODE_LZMA2;
        best_payload = lzma_payload;
    }

    if let Some(hier_pre) = hierarchical_encode(data) {
        let hier_payload = lzma2_compress(&hier_pre, level)?;
        if hier_payload.len() < best_payload.len() {
            best_mode = MODE_HIERARCHICAL_LZMA2;
            best_payload = hier_payload;
        }
    }

    Ok((best_mode, best_payload))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

// =============================================================================
// Path Safety (Zip Slip Defense)
// =============================================================================

fn sanitize_archive_relpath(rel: &str) -> Result<String, String> {
    let norm = rel.replace('\\', "/");
    let parts: Vec<&str> = norm
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "..") {
        return Err(format!("Invalid archive path: {rel:?}"));
    }
    Ok(parts.join("/"))
}

pub fn safe_extract_path(dest_dir: &Path, archive_path: &str) -> Result<PathBuf, String> {
    if archive_path.is_empty() || archive_path.starts_with('/') || archive_path.starts_with('\\') {
        return Err(format!("Zip Slip blocked (absolute path): {archive_path:?}"));
    }
    let normalized = archive_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    if parts.is_empty()
        || parts[0].contains(':')
        || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(format!("Zip Slip blocked (traversal): {archive_path:?}"));
    }

    let mut target = dest_dir.to_path_buf();
    for p in &parts {
        target.push(p);
    }
    // Verify no parent traversal components
    for comp in target.strip_prefix(dest_dir).map_err(|_| format!("Zip Slip blocked: {archive_path:?}"))?.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("Zip Slip blocked (non-normal component): {archive_path:?}"));
        }
    }
    Ok(target)
}

// =============================================================================
// Archive Inspection (Fast Preview without Extracting)
// =============================================================================

pub fn inspect_archive(archive_path: &Path) -> Result<ArchivePreview, String> {
    let meta = fs::metadata(archive_path).map_err(|e| format!("파일 열기 실패: {e}"))?;
    let mut f = File::open(archive_path).map_err(|e| format!("파일 열기 실패: {e}"))?;

    let mut header = [0u8; HEADER_SIZE];
    f.read_exact(&mut header)
        .map_err(|_| "유효하지 않은 HZip 파일입니다 (헤더 손상)".to_string())?;
    if &header[0..4] != MAGIC {
        return Err("유효하지 않은 HZip 매직 헤더입니다".to_string());
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != 1 && version != 2 {
        return Err(format!("지원하지 않는 HZip 버전입니다: v{version}"));
    }
    let manifest_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let mut m_zlib = vec![0u8; manifest_len];
    f.read_exact(&mut m_zlib)
        .map_err(|_| "매니페스트가 손상되었습니다".to_string())?;

    let mut dec = ZlibDecoder::new(&m_zlib[..]);
    let mut m_json = String::new();
    dec.read_to_string(&mut m_json)
        .map_err(|e| format!("매니페스트 압축 해제 실패: {e}"))?;

    let manifest: Manifest =
        serde_json::from_str(&m_json).map_err(|e| format!("매니페스트 JSON 파싱 실패: {e}"))?;

    let mut total_files = 0usize;
    let mut total_orig = 0u64;
    let mut dedup_count = 0usize;
    let mut dedup_saved = 0u64;

    for e in &manifest.entries {
        if !e.is_dir {
            total_files += 1;
            total_orig += e.size;
            if e.dedup {
                dedup_count += 1;
                dedup_saved += e.size;
            }
        }
    }

    Ok(ArchivePreview {
        archive_path: archive_path.to_path_buf(),
        archive_size: meta.len(),
        version,
        level: manifest.level,
        created_at: manifest.created_at,
        total_files,
        total_original_size: total_orig,
        dedup_count,
        dedup_saved_bytes: dedup_saved,
        solid_blocks_count: manifest.solid_blocks.len(),
        entries: manifest.entries,
    })
}

// =============================================================================
// Archive Creation (Parallel Hashing + Solid LZMA2 + SHA-256 Dedup + HIER)
// =============================================================================

struct ScannedItem {
    arc_path: String,
    fs_path: PathBuf,
    is_dir: bool,
    ext_lower: String,
    fname_lower: String,
    size: u64,
    sha256: String,
    incompressible: bool,
    use_hier: bool,
}

pub fn compress_path<FProg, FLog>(
    input_path: &Path,
    output_path: &Path,
    level: u32,
    mut progress_cb: FProg,
    mut log_cb: FLog,
) -> Result<CompressStats, String>
where
    FProg: FnMut(usize, usize, &str),
    FLog: FnMut(&str),
{
    let t0 = Instant::now();
    let level = level.clamp(1, 9);
    if !input_path.exists() {
        return Err(format!("입력 경로를 찾을 수 없습니다: {}", input_path.display()));
    }

    // Collect items
    let mut raw_items: Vec<(String, PathBuf, bool)> = Vec::new();
    if input_path.is_file() {
        let name = input_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("잘못된 파일명")?;
        raw_items.push((sanitize_archive_relpath(name)?, input_path.to_path_buf(), false));
    } else if input_path.is_dir() {
        let mut dir_has_children: HashSet<PathBuf> = HashSet::new();
        let mut all_dirs: Vec<PathBuf> = Vec::new();
        let mut all_files: Vec<PathBuf> = Vec::new();

        for entry in WalkDir::new(input_path).into_iter().filter_map(Result::ok) {
            let p = entry.path().to_path_buf();
            if p == input_path {
                continue;
            }
            if let Some(parent) = p.parent() {
                dir_has_children.insert(parent.to_path_buf());
            }
            if entry.file_type().is_dir() {
                all_dirs.push(p);
            } else if entry.file_type().is_file() {
                all_files.push(p);
            }
        }
        all_dirs.sort();
        all_files.sort();
        for d in all_dirs {
            if !dir_has_children.contains(&d) {
                let rel = d.strip_prefix(input_path).unwrap().to_string_lossy();
                raw_items.push((sanitize_archive_relpath(&rel)?, d, true));
            }
        }
        for f in all_files {
            let rel = f.strip_prefix(input_path).unwrap().to_string_lossy();
            raw_items.push((sanitize_archive_relpath(&rel)?, f, false));
        }
    } else {
        return Err("지원하지 않는 입력 경로 유형입니다".to_string());
    }

    let file_count = raw_items.iter().filter(|(_, _, is_dir)| !*is_dir).count();
    let use_solid = file_count > 1;
    let solid_limit = solid_block_limit(level);
    let total_items = raw_items.len().max(1);

    log_cb(&format!(
        "[압축 시작] {} -> {} (강도: {}, {}, 항목: {}개)",
        input_path.display(),
        output_path.display(),
        level,
        if use_solid {
            format!("멀티코어 솔리드 {}MB + 중복제거", solid_limit / (1024 * 1024))
        } else {
            "단일파일".to_string()
        },
        raw_items.len()
    ));

    progress_cb(0, total_items * 2, "파일 분석 및 SHA-256 해시 계산 중...");

    // Phase 1: Parallel SHA-256 hashing & compressibility classification
    let scanned_done = Arc::new(AtomicUsize::new(0));
    let scanned: Result<Vec<ScannedItem>, String> = raw_items
        .into_par_iter()
        .map(|(arc_path, fs_path, is_dir)| {
            if is_dir {
                scanned_done.fetch_add(1, Ordering::Relaxed);
                return Ok(ScannedItem {
                    arc_path,
                    fs_path,
                    is_dir: true,
                    ext_lower: String::new(),
                    fname_lower: String::new(),
                    size: 0,
                    sha256: String::new(),
                    incompressible: true,
                    use_hier: false,
                });
            }
            let data = fs::read(&fs_path)
                .map_err(|e| format!("파일 읽기 실패 ({}): {e}", fs_path.display()))?;
            let size = data.len() as u64;
            let sha = sha256_hex(&data);
            let ext_lower = fs_path
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| format!(".{}", s.to_ascii_lowercase()))
                .unwrap_or_default();
            let fname_lower = fs_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let incomp = looks_incompressible(&data, &ext_lower);
            let use_hier = if !incomp && use_solid {
                hierarchical_encode(&data)
                    .map(|h| (h.len() as f64) < (data.len() as f64) * 0.85)
                    .unwrap_or(false)
            } else {
                false
            };
            scanned_done.fetch_add(1, Ordering::Relaxed);
            Ok(ScannedItem {
                arc_path,
                fs_path,
                is_dir: false,
                ext_lower,
                fname_lower,
                size,
                sha256: sha,
                incompressible: incomp,
                use_hier,
            })
        })
        .collect();
    let scanned = scanned?;
    progress_cb(total_items, total_items * 2, "중복 제거 및 솔리드 블록 구성 중...");

    let mut entries: Vec<ManifestEntry> = Vec::with_capacity(scanned.len());
    let mut payload_chunks: Vec<Vec<u8>> = Vec::new();
    let mut current_offset: u64 = 0;
    let mut total_orig: u64 = 0;
    let mut dedup_count: usize = 0;
    let mut dedup_saved_bytes: u64 = 0;
    let mut mode_counts = [0usize; 3];

    let mut seen_hash: HashMap<(u64, String), usize> = HashMap::new();
    let mut dedup_links: Vec<(usize, usize)> = Vec::new();
    // (entry_idx, ext_lower, fname_lower, fs_path, use_hier)
    let mut solid_queue: Vec<(usize, String, String, PathBuf, bool)> = Vec::new();

    for item in scanned {
        if item.is_dir {
            entries.push(ManifestEntry {
                path: item.arc_path,
                is_dir: true,
                size: 0,
                compressed_size: 0,
                offset: 0,
                mode: MODE_STORE,
                sha256: String::new(),
                solid_block: -1,
                solid_offset: 0,
                solid_length: 0,
                dedup: false,
            });
            continue;
        }

        total_orig += item.size;
        let entry_idx = entries.len();
        let key = (item.size, item.sha256.clone());

        if item.size > 0 {
            if let Some(&canon_idx) = seen_hash.get(&key) {
                entries.push(ManifestEntry {
                    path: item.arc_path,
                    is_dir: false,
                    size: item.size,
                    compressed_size: 0,
                    offset: 0,
                    mode: MODE_STORE,
                    sha256: item.sha256,
                    solid_block: -1,
                    solid_offset: 0,
                    solid_length: 0,
                    dedup: true,
                });
                dedup_links.push((entry_idx, canon_idx));
                dedup_count += 1;
                dedup_saved_bytes += item.size;
                continue;
            }
            seen_hash.insert(key, entry_idx);
        }

        if !use_solid || item.incompressible {
            let raw = fs::read(&item.fs_path)
                .map_err(|e| format!("파일 읽기 실패 ({}): {e}", item.fs_path.display()))?;
            let (mode, comp) = compress_blob(&raw, level, &item.ext_lower)?;
            let comp_len = comp.len() as u64;
            mode_counts[mode as usize] += 1;
            entries.push(ManifestEntry {
                path: item.arc_path.clone(),
                is_dir: false,
                size: item.size,
                compressed_size: comp_len,
                offset: current_offset,
                mode,
                sha256: item.sha256,
                solid_block: -1,
                solid_offset: 0,
                solid_length: 0,
                dedup: false,
            });
            payload_chunks.push(comp);
            current_offset += comp_len;
            if !use_solid {
                let ratio = if item.size > 0 {
                    comp_len as f64 / item.size as f64 * 100.0
                } else {
                    100.0
                };
                log_cb(&format!(
                    "  [{:10}] {} ({} B -> {} B, {:.2}%)",
                    mode_name(mode),
                    item.arc_path,
                    item.size,
                    comp_len,
                    ratio
                ));
            }
        } else {
            let mode = if item.use_hier {
                MODE_HIERARCHICAL_LZMA2
            } else {
                MODE_LZMA2
            };
            entries.push(ManifestEntry {
                path: item.arc_path,
                is_dir: false,
                size: item.size,
                compressed_size: 0,
                offset: 0,
                mode,
                sha256: item.sha256,
                solid_block: -1,
                solid_offset: 0,
                solid_length: 0,
                dedup: false,
            });
            solid_queue.push((
                entry_idx,
                item.ext_lower,
                item.fname_lower,
                item.fs_path,
                item.use_hier,
            ));
        }
    }

    // Phase 2: Sort solid queue by (use_hier, ext, fname), chunk into batches, and compress IN PARALLEL!
    solid_queue.sort_by(|a, b| a.4.cmp(&b.4).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

    struct SolidBatchInput {
        uncomp: Vec<u8>,
        slices: Vec<(usize, u64, u64, bool)>, // (entry_idx, offset, len, is_hier)
    }

    let mut batches: Vec<SolidBatchInput> = Vec::new();
    let mut cur_uncomp: Vec<u8> = Vec::new();
    let mut cur_slices: Vec<(usize, u64, u64, bool)> = Vec::new();

    for (e_idx, _ext, _fname, fs_path, mut use_hier) in solid_queue {
        let raw = fs::read(&fs_path)
            .map_err(|e| format!("파일 읽기 실패 ({}): {e}", fs_path.display()))?;
        let data_for_solid = if use_hier {
            if let Some(h) = hierarchical_encode(&raw) {
                h
            } else {
                use_hier = false;
                raw
            }
        } else {
            raw
        };

        if !cur_slices.is_empty() && cur_uncomp.len() + data_for_solid.len() > solid_limit {
            batches.push(SolidBatchInput {
                uncomp: std::mem::take(&mut cur_uncomp),
                slices: std::mem::take(&mut cur_slices),
            });
        }
        let s_off = cur_uncomp.len() as u64;
        let s_len = data_for_solid.len() as u64;
        cur_uncomp.extend_from_slice(&data_for_solid);
        cur_slices.push((e_idx, s_off, s_len, use_hier));
    }
    if !cur_slices.is_empty() {
        batches.push(SolidBatchInput {
            uncomp: cur_uncomp,
            slices: cur_slices,
        });
    }

    let num_batches = batches.len();
    progress_cb(
        total_items + total_items / 4,
        total_items * 2,
        &format!("멀티코어 솔리드 LZMA2 압축 중 ({num_batches}개 블록)..."),
    );

    // Parallel LZMA2 compression across all solid blocks!
    let compressed_batches: Result<Vec<(SolidBatchInput, Vec<u8>)>, String> = batches
        .into_par_iter()
        .map(|batch| {
            let comp = lzma2_compress(&batch.uncomp, level)?;
            Ok((batch, comp))
        })
        .collect();
    let compressed_batches = compressed_batches?;

    let mut solid_blocks: Vec<SolidBlockMeta> = Vec::new();
    for (batch, comp) in compressed_batches {
        if comp.len() >= batch.uncomp.len() {
            // Fall back to STORE
            for (e_idx, s_off, s_len, is_hier) in batch.slices {
                let slice = &batch.uncomp[s_off as usize..(s_off + s_len) as usize];
                let orig = if is_hier {
                    hierarchical_decode(slice)?
                } else {
                    slice.to_vec()
                };
                let orig_len = orig.len() as u64;
                entries[e_idx].mode = MODE_STORE;
                entries[e_idx].solid_block = -1;
                entries[e_idx].offset = current_offset;
                entries[e_idx].compressed_size = orig_len;
                payload_chunks.push(orig);
                current_offset += orig_len;
                mode_counts[MODE_STORE as usize] += 1;
            }
            continue;
        }

        let block_id = solid_blocks.len() as i64;
        let comp_len = comp.len() as u64;
        let uncomp_len = batch.uncomp.len() as u64;
        let file_cnt = batch.slices.len();

        solid_blocks.push(SolidBlockMeta {
            id: block_id,
            offset: current_offset,
            compressed_size: comp_len,
            uncompressed_size: uncomp_len,
        });
        payload_chunks.push(comp);
        current_offset += comp_len;

        for (e_idx, s_off, s_len, is_hier) in batch.slices {
            let m = if is_hier {
                MODE_HIERARCHICAL_LZMA2
            } else {
                MODE_LZMA2
            };
            entries[e_idx].mode = m;
            entries[e_idx].solid_block = block_id;
            entries[e_idx].solid_offset = s_off;
            entries[e_idx].solid_length = s_len;
            mode_counts[m as usize] += 1;
        }

        let ratio = comp_len as f64 / uncomp_len.max(1) as f64 * 100.0;
        log_cb(&format!(
            "  [SOLID #{block_id:02}] {file_cnt}개 파일 ({uncomp_len} B -> {comp_len} B, {ratio:.2}%)"
        ));
    }

    // Phase 3: Wire deduplicated entries
    for (dup_idx, canon_idx) in dedup_links {
        let canon = entries[canon_idx].clone();
        let dup = &mut entries[dup_idx];
        dup.mode = canon.mode;
        dup.solid_block = canon.solid_block;
        if canon.solid_block >= 0 {
            dup.solid_offset = canon.solid_offset;
            dup.solid_length = canon.solid_length;
        } else {
            dup.offset = canon.offset;
            dup.compressed_size = canon.compressed_size;
        }
    }

    // Phase 4: Serialize manifest & write archive
    progress_cb(total_items * 2 - 1, total_items * 2, "아카이브 파일 저장 중...");
    let manifest = Manifest {
        version: FORMAT_VERSION,
        created_at: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
        level,
        solid_blocks,
        entries,
    };
    let manifest_json =
        serde_json::to_vec(&manifest).map_err(|e| format!("매니페스트 직렬화 실패: {e}"))?;
    let mut z_enc = ZlibEncoder::new(Vec::new(), Compression::best());
    z_enc
        .write_all(&manifest_json)
        .map_err(|e| format!("매니페스트 zlib 압축 실패: {e}"))?;
    let manifest_zlib = z_enc
        .finish()
        .map_err(|e| format!("매니페스트 zlib 마무리 실패: {e}"))?;

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("출력 폴더 생성 실패: {e}"))?;
    }
    let mut out_file =
        File::create(output_path).map_err(|e| format!("출력 파일 생성 실패: {e}"))?;

    let mut header = [0u8; HEADER_SIZE];
    header[0..4].copy_from_slice(MAGIC);
    header[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&0u16.to_le_bytes());
    header[8..12].copy_from_slice(&(manifest_zlib.len() as u32).to_le_bytes());

    out_file
        .write_all(&header)
        .map_err(|e| format!("헤더 쓰기 실패: {e}"))?;
    out_file
        .write_all(&manifest_zlib)
        .map_err(|e| format!("매니페스트 쓰기 실패: {e}"))?;
    for chunk in &payload_chunks {
        out_file
            .write_all(chunk)
            .map_err(|e| format!("페이로드 쓰기 실패: {e}"))?;
    }
    out_file.flush().map_err(|e| format!("파일 플러시 실패: {e}"))?;

    let archive_size = fs::metadata(output_path)
        .map_err(|e| format!("출력 크기 확인 실패: {e}"))?
        .len();
    let elapsed = t0.elapsed().as_secs_f64();
    let overall_ratio = if total_orig > 0 {
        archive_size as f64 / total_orig as f64 * 100.0
    } else {
        100.0
    };

    log_cb(&format!(
        "[압축 완료] 원본: {} B -> 아카이브: {} B ({:.2}%{}), 소요: {:.2}초",
        total_orig,
        archive_size,
        overall_ratio,
        if dedup_count > 0 {
            format!(", 중복 제거 {}개 ({} B)", dedup_count, dedup_saved_bytes)
        } else {
            String::new()
        },
        elapsed
    ));
    progress_cb(total_items * 2, total_items * 2, "압축 완료");

    Ok(CompressStats {
        input: input_path.to_path_buf(),
        output: output_path.to_path_buf(),
        files: file_count,
        original_size: total_orig,
        archive_size,
        ratio_pct: overall_ratio,
        solid_blocks: manifest.solid_blocks.len(),
        dedup_count,
        dedup_saved_bytes,
        mode_counts,
        elapsed_sec: elapsed,
    })
}

// =============================================================================
// Archive Extraction & SHA-256 Verification (Supports v1 & v2)
// =============================================================================

pub fn extract_archive<FProg, FLog>(
    archive_path: &Path,
    output_dir: &Path,
    mut progress_cb: FProg,
    mut log_cb: FLog,
) -> Result<ExtractStats, String>
where
    FProg: FnMut(usize, usize, &str),
    FLog: FnMut(&str),
{
    let t0 = Instant::now();
    fs::create_dir_all(output_dir).map_err(|e| format!("출력 폴더 생성 실패: {e}"))?;
    let mut f = File::open(archive_path).map_err(|e| format!("아카이브 열기 실패: {e}"))?;

    let mut header = [0u8; HEADER_SIZE];
    f.read_exact(&mut header)
        .map_err(|_| "유효하지 않은 HZip 파일입니다 (헤더 손상)".to_string())?;
    if &header[0..4] != MAGIC {
        return Err("유효하지 않은 HZip 매직 헤더입니다".to_string());
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != 1 && version != 2 {
        return Err(format!("지원하지 않는 HZip 버전입니다: v{version}"));
    }
    let manifest_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let mut m_zlib = vec![0u8; manifest_len];
    f.read_exact(&mut m_zlib)
        .map_err(|_| "매니페스트가 손상되었습니다".to_string())?;

    let mut dec = ZlibDecoder::new(&m_zlib[..]);
    let mut m_json = String::new();
    dec.read_to_string(&mut m_json)
        .map_err(|e| format!("매니페스트 압축 해제 실패: {e}"))?;
    let manifest: Manifest =
        serde_json::from_str(&m_json).map_err(|e| format!("매니페스트 파싱 실패: {e}"))?;

    let payload_base = (HEADER_SIZE + manifest_len) as u64;
    let solid_map: HashMap<i64, SolidBlockMeta> = manifest
        .solid_blocks
        .into_iter()
        .map(|b| (b.id, b))
        .collect();

    log_cb(&format!(
        "[해제 시작] {} -> {} (항목: {}개, v{})",
        archive_path.display(),
        output_dir.display(),
        manifest.entries.len(),
        version
    ));

    // Validate all paths first (fail-fast Zip Slip defense)
    let mut validated: Vec<(ManifestEntry, PathBuf)> = Vec::with_capacity(manifest.entries.len());
    for entry in manifest.entries {
        let target = safe_extract_path(output_dir, &entry.path)?;
        validated.push((entry, target));
    }

    // Sort by solid_block so each solid block is decompressed at most once
    validated.sort_by_key(|(e, _)| e.solid_block);

    let total_items = validated.len().max(1);
    let mut cached_block_id: Option<i64> = None;
    let mut cached_block_data: Vec<u8> = Vec::new();
    let mut verified_files = 0usize;
    let mut total_bytes = 0u64;

    for (idx, (entry, target_path)) in validated.into_iter().enumerate() {
        let step = idx + 1;
        if entry.is_dir {
            fs::create_dir_all(&target_path)
                .map_err(|e| format!("폴더 생성 실패 ({}): {e}", target_path.display()))?;
            progress_cb(step, total_items, &format!("폴더 생성: {}", entry.path));
            continue;
        }

        let raw_data: Vec<u8> = if entry.solid_block >= 0 {
            if cached_block_id != Some(entry.solid_block) {
                let blk = solid_map
                    .get(&entry.solid_block)
                    .ok_or_else(|| format!("누락된 솔리드 블록 #{}", entry.solid_block))?;
                f.seek(SeekFrom::Start(payload_base + blk.offset))
                    .map_err(|e| format!("Seek 실패: {e}"))?;
                let mut comp = vec![0u8; blk.compressed_size as usize];
                f.read_exact(&mut comp)
                    .map_err(|_| format!("솔리드 블록 #{} 손상", entry.solid_block))?;
                cached_block_data = lzma2_decompress(&comp)?;
                cached_block_id = Some(entry.solid_block);
            }
            let start = entry.solid_offset as usize;
            let end = start + entry.solid_length as usize;
            if end > cached_block_data.len() {
                return Err(format!("솔리드 오프셋 초과: {}", entry.path));
            }
            let slice = &cached_block_data[start..end];
            if entry.mode == MODE_HIERARCHICAL_LZMA2 {
                hierarchical_decode(slice)?
            } else {
                slice.to_vec()
            }
        } else {
            f.seek(SeekFrom::Start(payload_base + entry.offset))
                .map_err(|e| format!("Seek 실패: {e}"))?;
            let mut comp = vec![0u8; entry.compressed_size as usize];
            f.read_exact(&mut comp)
                .map_err(|_| format!("페이로드 손상: {}", entry.path))?;
            match entry.mode {
                MODE_STORE => comp,
                MODE_LZMA2 => lzma2_decompress(&comp)?,
                MODE_HIERARCHICAL_LZMA2 => {
                    let pre = lzma2_decompress(&comp)?;
                    hierarchical_decode(&pre)?
                }
                m => return Err(format!("지원하지 않는 압축 모드: {m}")),
            }
        };

        if raw_data.len() as u64 != entry.size {
            return Err(format!(
                "무결성 오류 (크기 불일치) {}: 예상 {} B, 실제 {} B",
                entry.path,
                entry.size,
                raw_data.len()
            ));
        }
        let actual_sha = sha256_hex(&raw_data);
        if actual_sha != entry.sha256 {
            return Err(format!(
                "SHA-256 무결성 검증 실패 ({}): 파일이 변조되었거나 손상되었습니다",
                entry.path
            ));
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("상위 폴더 생성 실패 ({}): {e}", parent.display()))?;
        }
        fs::write(&target_path, &raw_data)
            .map_err(|e| format!("파일 쓰기 실패 ({}): {e}", target_path.display()))?;

        verified_files += 1;
        total_bytes += raw_data.len() as u64;

        if total_items <= 100 || step % 50 == 0 || step == total_items {
            progress_cb(
                step,
                total_items,
                &format!("해제 및 검증 중 ({step}/{total_items}): {}", entry.path),
            );
        }
    }

    let elapsed = t0.elapsed().as_secs_f64();
    log_cb(&format!(
        "[해제 완료] {}개 파일 ({} B) SHA-256 무결성 검증 통과, 소요: {:.2}초",
        verified_files, total_bytes, elapsed
    ));
    progress_cb(total_items, total_items, "해제 및 검증 완료");

    Ok(ExtractStats {
        archive: archive_path.to_path_buf(),
        output_dir: output_dir.to_path_buf(),
        files: verified_files,
        total_bytes,
        elapsed_sec: elapsed,
    })
}
