//! Lightweight Built-in RAG Inverted Index & BM25 Search Engine
//! Embedded inside `.hzip` v3 manifests (zlib-compressed) for instant zero-extraction search.

use std::collections::HashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RagIndex {
    pub doc_count: usize,
    pub avg_doc_len: f64,
    /// entry_index -> total token count in that document
    pub doc_lens: HashMap<usize, usize>,
    /// token -> list of (entry_index, term_frequency)
    pub postings: HashMap<String, Vec<(usize, u32)>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagSearchHit {
    pub entry_index: usize,
    pub path: String,
    pub score: f64,
    pub size: u64,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagChunk {
    pub source: String,
    pub chunk_index: usize,
    pub score: f64,
    pub text: String,
}

/// Unicode-aware tokenizer (supports English, Korean Hangul, digits; splits on punctuation/whitespace).
/// Identical rules in both Rust and Python `hzip_rag.py`.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            if cur.chars().count() >= 2 && cur.chars().count() <= 40 {
                tokens.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.chars().count() >= 2 && cur.chars().count() <= 40 {
        tokens.push(cur);
    }
    tokens
}

impl RagIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Index a UTF-8 document (capped to first 128 KB and top 300 terms per doc to keep index tiny).
    pub fn add_document(&mut self, entry_index: usize, text: &str) {
        let sample = if text.len() > 131_072 {
            // Find valid UTF-8 char boundary <= 131072
            let mut end = 131_072;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            &text[..end]
        } else {
            text
        };

        let tokens = tokenize(sample);
        if tokens.is_empty() {
            return;
        }
        let doc_len = tokens.len();
        let mut tf_map: HashMap<String, u32> = HashMap::new();
        for tok in tokens {
            *tf_map.entry(tok).or_insert(0) += 1;
        }

        // Keep top 300 most frequent terms per document so index stays compact even for huge repos
        let mut pairs: Vec<(String, u32)> = tf_map.into_iter().collect();
        if pairs.len() > 300 {
            pairs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            pairs.truncate(300);
        }

        self.doc_count += 1;
        self.doc_lens.insert(entry_index, doc_len);
        for (term, tf) in pairs {
            self.postings.entry(term).or_default().push((entry_index, tf));
        }
    }

    pub fn finalize(&mut self) {
        if self.doc_count > 0 {
            let total_len: usize = self.doc_lens.values().sum();
            self.avg_doc_len = total_len as f64 / self.doc_count as f64;
        }
    }

    /// BM25 search directly over the embedded index (no payload decompression needed!).
    pub fn search_bm25(&self, query: &str, top_k: usize) -> Vec<(usize, f64)> {
        if self.doc_count == 0 || top_k == 0 {
            return Vec::new();
        }
        let q_tokens = tokenize(query);
        if q_tokens.is_empty() {
            return Vec::new();
        }

        let k1 = 1.5_f64;
        let b = 0.75_f64;
        let n = self.doc_count as f64;
        let avgdl = self.avg_doc_len.max(1.0);

        let mut scores: HashMap<usize, f64> = HashMap::new();
        for q in &q_tokens {
            if let Some(posting_list) = self.postings.get(q) {
                let df = posting_list.len() as f64;
                let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                for &(doc_id, tf) in posting_list {
                    let dl = *self.doc_lens.get(&doc_id).unwrap_or(&1) as f64;
                    let tf_f = tf as f64;
                    let denom = tf_f + k1 * (1.0 - b + b * dl / avgdl);
                    let score = idf * (tf_f * (k1 + 1.0)) / denom;
                    *scores.entry(doc_id).or_insert(0.0) += score;
                }
            }
        }

        let mut ranked: Vec<(usize, f64)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        ranked.truncate(top_k);
        ranked
    }
}

/// Extract a short readable snippet around the first matching query term.
pub fn make_snippet(text: &str, query: &str, max_chars: usize) -> String {
    let q_tokens = tokenize(query);
    let lower = text.to_lowercase();
    let mut best_byte = 0usize;
    for q in &q_tokens {
        if let Some(pos) = lower.find(q.as_str()) {
            best_byte = pos;
            break;
        }
    }

    // Walk back ~40 chars for context
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let match_char_idx = chars
        .iter()
        .position(|&(b, _)| b >= best_byte)
        .unwrap_or(0);
    let start_c = match_char_idx.saturating_sub(40);
    let end_c = (start_c + max_chars).min(chars.len());

    let start_b = chars.get(start_c).map(|x| x.0).unwrap_or(0);
    let end_b = chars.get(end_c).map(|x| x.0).unwrap_or(text.len());
    text[start_b..end_b]
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_string()
}

/// Split document text into overlapping RAG chunks by character count.
pub fn chunk_text(text: &str, chunk_size: usize, overlap: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Vec::new();
    }
    let step = chunk_size.saturating_sub(overlap).max(1);
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let end = (i + chunk_size).min(chars.len());
        let s: String = chars[i..end].iter().collect();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_string());
        }
        if end >= chars.len() {
            break;
        }
        i += step;
    }
    chunks
}
