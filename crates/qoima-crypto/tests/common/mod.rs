//! Helpers shared by the vector tests.
#![allow(dead_code)]

use std::path::PathBuf;

/// Prints one machine-readable line per vector suite, which
/// `tools/report` collects into the verification report.
pub fn tally(primitive: &str, source: &str, passed: usize) {
    eprintln!("QOIMA-TALLY|{primitive}|{source}|{passed}");
}

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors")
}

pub fn read(rel: &str) -> String {
    std::fs::read_to_string(vectors_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

pub fn json(rel: &str) -> serde_json::Value {
    serde_json::from_str(&read(rel)).expect("valid JSON")
}

pub fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', ':', '\n'], "")).expect("hex")
}

pub fn hs(v: &serde_json::Value) -> Vec<u8> {
    h(v.as_str().expect("string"))
}

pub fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("length")
}

/// Base64url without padding (JWK fields).
pub fn b64url(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => panic!("bad base64url"),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Parses a NIST CAVP .rsp file into records: each record is a list of
/// (key, value) pairs in file order, plus the bracketed section headers
/// in force.
pub struct Record {
    pub section: Vec<(String, String)>,
    pub fields: Vec<(String, String)>,
}

impl Record {
    pub fn get(&self, k: &str) -> &str {
        self.fields.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str()).unwrap_or_else(|| panic!("missing {k}"))
    }
    pub fn all(&self, k: &str) -> Vec<&str> {
        self.fields.iter().filter(|(a, _)| a == k).map(|(_, v)| v.as_str()).collect()
    }
    pub fn sect(&self, k: &str) -> Option<&str> {
        self.section.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
}

pub fn rsp(rel: &str, first_key: &str) -> Vec<Record> {
    let text = read(rel);
    let mut out = Vec::new();
    let mut section: Vec<(String, String)> = Vec::new();
    let mut new_section = false;
    let mut cur: Option<Record> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if !new_section {
                section.clear();
                new_section = true;
            }
            let inner = line.trim_start_matches('[').trim_end_matches(']');
            let (k, v) = inner.split_once('=').map(|(a, b)| (a.trim(), b.trim())).unwrap_or((inner, ""));
            section.push((k.to_string(), v.to_string()));
            continue;
        }
        new_section = false;
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        if k == first_key {
            if let Some(r) = cur.take() {
                out.push(r);
            }
            cur = Some(Record { section: section.clone(), fields: Vec::new() });
        }
        if let Some(r) = cur.as_mut() {
            r.fields.push((k, v));
        }
    }
    if let Some(r) = cur.take() {
        out.push(r);
    }
    out
}
