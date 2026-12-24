//! Helpers shared by the qoima-core tests.
#![allow(dead_code)]

use std::path::PathBuf;

/// One machine-readable line per vector suite, collected by `tools/report`.
pub fn tally(area: &str, source: &str, passed: usize) {
    eprintln!("QOIMA-TALLY|{area}|{source}|{passed}");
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
    hex::decode(s).expect("hex")
}
