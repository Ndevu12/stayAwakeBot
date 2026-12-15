//! Reads what a report says of each signature saw ships, as main's `found` module reads it: the
//! words shown for it, its own description, and whether its confirmed finding runs on this machine.

use saw_detect::signatures::{load_signatures, runs_on_this_machine};
use saw_model::signature_words::SignatureWords;

/// Read the words of each packaged signature. Returns them, or none when the signatures cannot be
/// read.
pub fn signature_words() -> SignatureWords {
    let Ok(signatures) = load_signatures(None) else { return SignatureWords::default() };
    let every = signatures.every_signature();
    SignatureWords {
        shown_as: every.iter().filter_map(|signature| Some((signature.id(), signature.text("shown_as")?.to_string()))).collect(),
        descriptions: every.iter().filter_map(|signature| Some((signature.id(), signature.text("description")?.to_string()))).collect(),
        runs_on_this_machine: runs_on_this_machine().cloned().unwrap_or_default(),
    }
}
