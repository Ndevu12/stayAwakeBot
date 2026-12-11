//! The line every scan report ends with: what its verdict covers on this machine.

use saw_model::documents::scan::ScanDocument;
use saw_model::scan_report::folder_and_path;
use saw_model::signature_words::SignatureWords;

use super::location::Encode;
use super::safe::FIELD_LIMIT;

const AUDIT_FIRST: &str = "Before you change any password or token, run `saw audit`: changing them first can set off code that deletes your files.";

/// Build the run's note on what its verdict covers on this machine. Takes the document, the
/// signatures' words and the surface's encoding of a path. Returns the note.
pub fn host_note(document: &ScanDocument, words: &SignatureWords, encode: Encode) -> String {
    let infected = document.summary.infected > 0;
    let found = if infected { document.code_that_runs_here(&words.runs_on_this_machine) } else { Vec::new() };
    let loaders: Vec<String> = found.iter().map(|(folder, path)| encode(&folder_and_path(folder, path), FIELD_LIMIT)).collect();
    let mut folders: Vec<&str> = found.iter().map(|(folder, _)| folder.as_str()).collect();
    folders.sort_unstable();
    folders.dedup();
    scan_host_note(infected, &loaders, folders.len().max(1), document.fully_clean())
}

/// Say what a scan's verdict covers on this machine. Takes whether any target is infected, the
/// files on this machine holding confirmed code that runs when their folder is used, how many
/// folders hold them, and whether every target was scanned and found clean. Returns the note.
fn scan_host_note(infected: bool, loaders: &[String], folders: usize, clean: bool) -> String {
    if loaders.is_empty() {
        return if infected || !clean {
            format!("Host note: this scan checked repositories, not this machine. {AUDIT_FIRST}")
        } else {
            format!("Host note: a clean result covers these repositories, not this machine. {AUDIT_FIRST}")
        };
    }
    let many = folders > 1;
    let mut place = loaders[..loaders.len().min(3)].join(", ");
    if loaders.len() > 3 {
        place.push_str(&format!(", and {} more", loaders.len() - 3));
    }
    let (s, hold, it, those, them) = if many { ("s", "", "one of them", "those folders", "them") } else { ("", "s", "it", "that folder", "it") };
    format!(
        "Host note: {folders} folder{s} on this machine hold{hold} malicious code that runs when a folder is opened, installed or built ({place}). If you opened, installed or built {it}, that code may have run. Run `saw audit` now: changing a password or token before it has checked this machine can set off code that deletes your files. Do not open, install or build {those} until `saw fix` has cleaned {them}."
    )
}
