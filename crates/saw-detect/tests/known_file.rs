//! A file that is byte for byte a known payload file is found, and a file that differs is not.

mod support {
    pub mod memory_folder;
}

use saw_detect::matchers::Matcher;
use saw_detect::matchers::known_file::{KnownFileMatcher, known_files};
use saw_detect::signatures::{Signature, load_signatures};
use saw_utils::yaml;
use support::memory_folder::folder;

const SAMPLE: &str = "a harmless sample\n";
const SAMPLE_SHA256: &str = "c80e8f5411a87dfa7d4db48f1e4934ddbfa025b96d8ae8dcf483a6d1c08364fe";

/// Give a signature that knows the harmless sample by its length and digest.
fn knows_the_sample() -> Signature {
    let text = format!("id: known-sample\nmatcher: known-file\nconfidence: confirmed\nfiles:\n  - size: 18\n    sha256: \"{SAMPLE_SHA256}\"\n");
    Signature::new(yaml::load(&text).expect("the signature reads"))
}

/// Give the paths the matcher finds in a folder holding these files.
fn found(files: &[(&str, &str)]) -> Vec<String> {
    let findings = KnownFileMatcher.scan(&folder(files), &[knows_the_sample()]).expect("the scan completes");
    findings.iter().map(|matched| matched.finding.path.with_surrogates_replaced()).collect()
}

#[test]
fn a_file_byte_for_byte_a_known_file_is_found_under_any_name() {
    assert_eq!(found(&[("init", SAMPLE), ("public/fonts/a.orc", SAMPLE), ("README.md", "a project\n")]), ["init", "public/fonts/a.orc"]);
}

#[test]
fn a_file_of_the_same_length_with_one_byte_changed_is_not_found() {
    assert_eq!(found(&[("init", "a harmless sampla\n")]), Vec::<String>::new());
}

#[test]
fn a_longer_file_that_starts_with_a_known_file_is_not_found() {
    assert_eq!(found(&[("init", &format!("{SAMPLE}more\n"))]), Vec::<String>::new());
}

#[test]
fn a_signature_without_known_files_finds_nothing() {
    let signature = Signature::new(yaml::load("id: empty\nmatcher: known-file\n").expect("the signature reads"));
    let findings = KnownFileMatcher.scan(&folder(&[("init", SAMPLE)]), &[signature]).expect("the scan completes");
    assert!(findings.is_empty());
}

#[test]
fn the_packaged_known_payload_files_each_carry_a_length_and_a_full_digest() {
    let signatures = load_signatures(None).expect("the packaged signatures load");
    let known: Vec<Signature> = signatures.every_signature().into_iter().filter(|signature| signature.text("matcher") == Some("known-file")).cloned().collect();
    assert!(!known.is_empty());
    for signature in &known {
        let files = known_files(signature);
        assert!(!files.is_empty(), "{} lists no files", signature.id());
        assert!(files.iter().all(|file| file.size > 0 && file.sha256.len() == 64 && file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())));
    }
}
