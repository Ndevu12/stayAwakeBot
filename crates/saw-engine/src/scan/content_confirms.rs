//! Answers whether some content, written alone at a path, still confirms a payload.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Component, Path, PathBuf};

use saw_model::finding::{Confidence, Finding};
use saw_model::scan_report::ScanResult;
use saw_platform::files::path_text;
use saw_platform::programs::placed_link::place_link;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::run::LocalRun;
use super::session::ScanSession;
use crate::judge::accepts_at_its_file;
use crate::planner::{PlannedTarget, TargetKind};
use crate::policy::Policy;

/// What the scratch folder holding the content is for.
const PURPOSE: &str = "the amend oracle";

/// What a scan of some content written alone at a path answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentVerdict {
    /// The content confirms the payload the signature with this id names.
    Confirms(String),
    /// The content confirms no payload.
    Clean,
    /// The content could not be written into the scratch area.
    CouldNotWrite,
    /// The scan of the content stopped with an error.
    CouldNotScan,
}

impl ContentVerdict {
    /// Tell whether the write or the scan of the content failed, leaving it unjudged.
    pub fn could_not_judge(&self) -> bool {
        matches!(self, ContentVerdict::CouldNotWrite | ContentVerdict::CouldNotScan)
    }
}

/// What the content is written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrittenAs {
    /// A regular file holding the content.
    File,
    /// A symbolic link naming the content's text.
    Link,
}

impl ScanSession {
    /// Scan content written alone at a relative path with the policy's payload matchers.
    /// Answers the first confirmed signature at exactly that path, else why it went unjudged.
    pub fn content_confirms(&self, policy: &Policy, content: &[u8], path: &Path, written_as: WrittenAs) -> ContentVerdict {
        self.confirms_besides(policy, content, path, written_as, |_| false)
    }

    /// Judge a file's content under the name a link gives it, leaving out each finding the allowlist accepts at the file's own path.
    pub fn content_confirms_behind_a_link(&self, policy: &Policy, content: &[u8], name: &Path, file: &SurrogateText) -> ContentVerdict {
        self.confirms_besides(policy, content, name, WrittenAs::File, |finding| accepts_at_its_file(policy.allowlist(), finding, file))
    }

    fn confirms_besides(&self, policy: &Policy, content: &[u8], path: &Path, written_as: WrittenAs, left_out: impl Fn(&Finding) -> bool) -> ContentVerdict {
        let Ok(folder) = self.scratch().new_dir(PURPOSE, None) else { return ContentVerdict::CouldNotWrite };
        let verdict = match write_alone(&folder, path, content, written_as) {
            Ok(()) => self.judged_alone(policy, folder.clone(), path, left_out),
            Err(_) => ContentVerdict::CouldNotWrite,
        };
        self.scratch().release_path(&folder);
        verdict
    }

    /// Scan the one file at a path under a folder with the policy's payload matchers, as `saw scan` does.
    fn judged_alone(&self, policy: &Policy, folder: PathBuf, path: &Path, left_out: impl Fn(&Finding) -> bool) -> ContentVerdict {
        let payload = policy.payload_signatures();
        let run = LocalRun { signatures: &payload, ..self.local_run(policy, false) };
        let planned = PlannedTarget { include_only: Some(vec![path.to_path_buf()]), ..PlannedTarget::whole(folder, TargetKind::OneFile) };
        let shown = run.shown_name(&planned);
        match catch_unwind(AssertUnwindSafe(|| run.scan_target_as(&planned, &shown))) {
            Ok(result) => verdict_at(&result, path, left_out),
            Err(_) => ContentVerdict::CouldNotScan,
        }
    }
}

/// Read a scan's answer about the file at a path: its first confirmed finding there that is neither advisory only nor left out.
fn verdict_at(result: &ScanResult, path: &Path, left_out: impl Fn(&Finding) -> bool) -> ContentVerdict {
    if result.error.is_some() {
        return ContentVerdict::CouldNotScan;
    }
    let at_path = path_text(path);
    let confirms = |finding: &&Finding| finding.path == at_path && finding.confidence == Confidence::Confirmed && !finding.advisory_only && !left_out(finding);
    result.findings.iter().find(confirms).map_or(ContentVerdict::Clean, |finding| ContentVerdict::Confirms(finding.signature_id.clone()))
}

/// Write content at a relative path under a folder, in a file or in a link naming its text.
fn write_alone(folder: &Path, path: &Path, content: &[u8], written_as: WrittenAs) -> std::io::Result<()> {
    let relative = path.components().all(|part| matches!(part, Component::Normal(_))) && path.components().next().is_some();
    if !relative {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path is not relative"));
    }
    let destination = folder.join(path);
    fs::create_dir_all(destination.parent().unwrap_or(folder))?;
    match written_as {
        WrittenAs::File => fs::write(&destination, content),
        WrittenAs::Link => place_link(&link_text(content)?, &destination),
    }
}

/// Give a link's text from its bytes, as they are.
#[cfg(unix)]
fn link_text(content: &[u8]) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(content)))
}

/// Give a link's text from its bytes, read as UTF-8.
#[cfg(windows)]
fn link_text(content: &[u8]) -> std::io::Result<PathBuf> {
    std::str::from_utf8(content).map(PathBuf::from).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "the link's text is not UTF-8"))
}
