//! Evidence fingerprinted for a report that is kept: a kept report must not carry again the payload
//! it found, so it holds a hash, the length and a short preview in its place.

use sha2::{Digest, Sha256};

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::text_forms::quoted_code_points;

/// How many characters of evidence a fingerprint previews.
const PREVIEW_LENGTH: usize = 48;

/// Evidence as a kept report holds it.
pub struct Fingerprint {
    pub sha256: String,
    pub preview: Vec<u32>,
    pub length: usize,
}

/// Fingerprint evidence. Takes it. Returns the hash of its UTF-8 bytes, its first characters and its
/// length in characters. Main cannot hash evidence holding a lone surrogate and stops; here such a
/// character is hashed as U+FFFD.
pub fn fingerprint(evidence: &SurrogateText) -> Fingerprint {
    let points = evidence.code_points();
    Fingerprint {
        sha256: sha256_hex(&evidence.with_surrogates_replaced()),
        preview: points[..points.len().min(PREVIEW_LENGTH)].to_vec(),
        length: points.len(),
    }
}

/// Hash text. Takes it. Returns the SHA-256 of its UTF-8 bytes in lowercase hex.
pub fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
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
