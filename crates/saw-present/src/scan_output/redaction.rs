//! Evidence fingerprinted for a report that is kept: a kept report must not carry again the payload
//! it found, so it holds a hash, the length and a short preview in its place.

use sha2::{Digest, Sha256};

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::text_forms::quoted_code_points;
use saw_utils::encodings::hex::lower_hex;

/// How many characters of evidence a fingerprint previews.
const PREVIEW_LENGTH: usize = 48;

/// Evidence as a kept report holds it.
pub struct Fingerprint {
    pub sha256: String,
    pub preview: Vec<u32>,
    pub length: usize,
}

/// Fingerprint evidence. Takes it. Returns the hash of its exact code points, its first characters and
/// its length in characters.
pub fn fingerprint(evidence: &SurrogateText) -> Fingerprint {
    let points = evidence.code_points();
    Fingerprint {
        sha256: sha256_hex(evidence),
        preview: points[..points.len().min(PREVIEW_LENGTH)].to_vec(),
        length: points.len(),
    }
}

/// Hash text losslessly. Takes it, lone surrogates kept. Returns the SHA-256 in lowercase hex of each
/// code point in its UTF-8 form, a lone surrogate in the same three-byte form, as Python's
/// `surrogatepass` writes it: text without one hashes exactly as main hashes it, and two texts that
/// differ only in a lone surrogate hash differently. Main stops on such text.
pub fn sha256_hex(text: &SurrogateText) -> String {
    let mut bytes = Vec::new();
    for point in text.code_points() {
        match point {
            0..0x80 => bytes.push(point as u8),
            0x80..0x800 => bytes.extend([0xc0 | (point >> 6) as u8, 0x80 | (point & 0x3f) as u8]),
            0x800..0x10000 => bytes.extend([0xe0 | (point >> 12) as u8, 0x80 | ((point >> 6) & 0x3f) as u8, 0x80 | (point & 0x3f) as u8]),
            _ => bytes.extend([0xf0 | (point >> 18) as u8, 0x80 | ((point >> 12) & 0x3f) as u8, 0x80 | ((point >> 6) & 0x3f) as u8, 0x80 | (point & 0x3f) as u8]),
        }
    }
    lower_hex(&Sha256::digest(&bytes))
}

impl Fingerprint {
    /// Show the fingerprint on one line. Returns its preview quoted as Python's `repr` quotes it,
    /// ending in … when the evidence is longer.
    pub fn shown(&self) -> String {
        let cut = if self.length > self.preview.len() { "…" } else { "" };
        format!("{}{cut}", quoted_code_points(&self.preview))
    }

    /// Write the fingerprint as a kept JSON report holds it. Returns the value.
    pub fn value(&self) -> Value {
        let preview = SurrogateText::from_code_points(self.preview.clone());
        Value::map(vec![
            (Value::Text("sha256".to_string()), Value::Text(self.sha256.clone())),
            (Value::Text("preview".to_string()), Value::text(preview)),
            (Value::Text("len".to_string()), Value::Integer(self.length as i64)),
        ])
    }
}
