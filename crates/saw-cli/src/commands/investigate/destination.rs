//! Refuses an output folder that would overwrite an earlier investigation or write into the evidence
//! it reads, before anything is collected or written.

use std::path::{Path, PathBuf};

use saw_present::investigation_output::REPORT_FOLDER;

/// The folder a collection writes its evidence into, inside the output folder.
pub const EVIDENCE_FOLDER: &str = "evidence";

/// Give why an output folder named with `-o` cannot take this investigation, None when it can.
pub fn refusal(output: &Path, from: Option<&Path>, collecting: bool) -> Option<String> {
    let report = output.join(REPORT_FOLDER);
    let evidence = output.join(EVIDENCE_FOLDER);
    if let Some(why) = inside_evidence(output, from) {
        return Some(why);
    }
    let standing = [(collecting, &evidence), (true, &report)].into_iter().find(|(asked, place)| *asked && place.symlink_metadata().is_ok());
    standing.map(|(_, place)| format!("{} is already there: saw writes each investigation into new folders and keeps an earlier one whole. Name another output folder with -o.", place.display()))
}

/// Give why an output folder would put the report inside the evidence it reads, None when it would not.
pub fn inside_evidence(output: &Path, from: Option<&Path>) -> Option<String> {
    let report = output.join(REPORT_FOLDER);
    let evidence = from.and_then(|from| from.canonicalize().ok())?;
    resolved(&report).starts_with(&evidence).then(|| {
        format!("{} is inside the evidence folder it would report on: saw keeps the evidence as it was collected. Name an output folder outside it with -o.", report.display())
    })
}

/// Give a path with its deepest existing folder resolved, the rest of it kept as written.
fn resolved(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut existing = path;
    while existing.symlink_metadata().is_err() {
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else { return path.to_path_buf() };
        rest.push(name);
        existing = parent;
    }
    let mut found = existing.canonicalize().unwrap_or_else(|_| existing.to_path_buf());
    found.extend(rest.into_iter().rev());
    found
}
