//! Proves that restoring a clean committed version loses no legitimate code, and previews what a
//! recovery removes with every payload line redacted to a digest.

use saw_utils::characters::lowercase_text;
use saw_utils::encodings::hex::lower_hex;
use saw_utils::line_matching::{Edit, opcodes, unified_body};
use saw_utils::patterns::PatternError;
use saw_utils::program_text::{split_lines, stripped};
use sha2::{Digest, Sha256};

use super::loader_fingerprints::LoaderFingerprints;
use super::payload_lines::line_is_pure_payload;

const SHOWN_CHARACTERS: usize = 100;

/// The lowercased extension of a path, from its last dot, empty when it has none.
pub fn file_extension(path: &str) -> String {
    path.rfind('.').map(|at| lowercase_text(&path[at..])).unwrap_or_default()
}

/// Tell whether the only change from `clean` to `work` is added lines, each blank or payload end to end, and at least one payload.
pub fn safe_to_recover(work: &str, clean: &str, fingerprints: &LoaderFingerprints) -> Result<bool, PatternError> {
    let (worked, cleaned) = (split_lines(work), split_lines(clean));
    let mut saw_payload = false;
    for code in opcodes(&cleaned, &worked, false) {
        match code.edit {
            Edit::Equal => continue,
            Edit::Insert => {}
            _ => return Ok(false),
        }
        for line in &worked[code.second.0..code.second.1] {
            if stripped(line).is_empty() {
                continue;
            }
            if !line_is_pure_payload(line, fingerprints)? {
                return Ok(false);
            }
            saw_payload = true;
        }
    }
    Ok(saw_payload)
}

/// Cut a line to its first characters, marked with an ellipsis when cut.
pub fn shortened(text: &str, most: usize) -> String {
    let text = text.trim_end_matches('\n');
    if text.chars().count() <= most {
        return text.to_string();
    }
    format!("{}…", text.chars().take(most).collect::<String>())
}

/// A payload line as its length and digest, never its text.
fn redacted(body: &str) -> String {
    let digest = lower_hex(&Sha256::digest(body.as_bytes()));
    format!("[obfuscated payload · {} chars · sha256 {}…]", body.chars().count(), &digest[..8])
}

/// The preview of what a recovery from `work` to `clean` removes, each fingerprinted removed line redacted.
pub fn recovery_diff(work: &str, clean: &str, fingerprints: &LoaderFingerprints) -> Result<String, PatternError> {
    let mut out = Vec::new();
    for line in unified_body(&split_lines(work), &split_lines(clean), 1) {
        if line.starts_with("---") || line.starts_with("+++") || line.starts_with("@@") {
            continue;
        }
        let body = &line[1..];
        out.push(match line.as_bytes()[0] {
            b'-' if fingerprints.fires(body)? => format!("    - {}", redacted(body)),
            b'-' => format!("    - {}", shortened(body, SHOWN_CHARACTERS)),
            b'+' => format!("    + {}", shortened(body, SHOWN_CHARACTERS)),
            _ => format!("      {}", shortened(body, SHOWN_CHARACTERS)),
        });
    }
    Ok(out.join("\n"))
}
