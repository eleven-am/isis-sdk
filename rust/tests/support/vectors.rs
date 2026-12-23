//! Loading the shared vector files of `spec/`.

use std::path::PathBuf;

use serde::de::DeserializeOwned;

pub fn spec_path(parts: &[&str]) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("..");
    path.push("spec");
    path.extend(parts);
    path
}

pub fn decode_vectors<T: DeserializeOwned>(raw: &[u8]) -> Result<Vec<T>, String> {
    let vectors: Vec<T> = serde_json::from_slice(raw).map_err(|error| error.to_string())?;
    if vectors.is_empty() {
        return Err("the vector file has no entries".to_owned());
    }
    Ok(vectors)
}

pub fn read_vectors<T: DeserializeOwned>(parts: &[&str]) -> Vec<T> {
    let path = spec_path(parts);
    let raw = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    decode_vectors(&raw).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub fn read_json<T: DeserializeOwned>(parts: &[&str]) -> T {
    let path = spec_path(parts);
    let raw = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub fn read_text(parts: &[&str]) -> String {
    std::fs::read_to_string(spec_path(parts)).expect("a readable vector file")
}
