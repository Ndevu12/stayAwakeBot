//! What a content scan of one module's folder established, including whether it ran at all.

use std::path::Path;

use crate::host::outcome::CheckStopped;

/// A content scan's own account of one folder, as main's `verify_dir` reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderVerdict {
    /// The confirmed worm markers found.
    pub markers: Vec<String>,
    /// Whether the folder was walked and read whole and nothing was found.
    pub scanned_clean: bool,
    /// Whether the folder was too large to scan.
    pub too_large: bool,
    /// Whether part of the folder could not be read.
    pub partial: bool,
    /// What stopped the scan, when something did.
    pub error: Option<String>,
    /// What went unread, named.
    pub unread: Vec<String>,
}

/// Content-scans one folder. Takes the folder. Returns the scan's verdict, or what stopped it.
pub type FolderScanner<'a> = &'a dyn Fn(&Path) -> Result<FolderVerdict, CheckStopped>;

/// What a content scan of one module's folder established.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkerScan {
    /// The confirmed markers found.
    pub markers: Vec<String>,
    /// What kept the scan from clearing the folder, when something did.
    pub stopped_by: Option<String>,
    /// Whether a scan was asked for.
    pub asked: bool,
}

impl MarkerScan {
    /// Tell whether the scan was asked for and could not clear the folder. Returns the answer.
    pub fn blocked(&self) -> bool {
        self.stopped_by.is_some()
    }

    /// Tell whether the scan was asked for and ran. Returns the answer.
    pub fn ran(&self) -> bool {
        self.asked && !self.blocked()
    }
}

/// Content-scan a module's folder for confirmed markers. Takes the scanner and the folder. Returns
/// what the scan established, a scan that failed included.
pub fn scan_markers(scanner: FolderScanner<'_>, folder: &Path) -> MarkerScan {
    match scanner(folder) {
        Ok(verdict) => from_verdict(&verdict),
        Err(stopped) => MarkerScan { stopped_by: Some(format!("{}: {}", stopped.kind, stopped.message)), asked: true, ..MarkerScan::default() },
    }
}

/// Read a scan's whole account of itself, not just its markers. Takes the verdict. Returns what it
/// established.
pub fn from_verdict(verdict: &FolderVerdict) -> MarkerScan {
    if !verdict.markers.is_empty() {
        return MarkerScan { markers: verdict.markers.clone(), stopped_by: None, asked: true };
    }
    if verdict.scanned_clean {
        return MarkerScan { asked: true, ..MarkerScan::default() };
    }
    MarkerScan { stopped_by: Some(why_not_cleared(verdict)), asked: true, ..MarkerScan::default() }
}

fn why_not_cleared(verdict: &FolderVerdict) -> String {
    if verdict.too_large {
        return "it is too large to scan automatically".to_string();
    }
    if verdict.partial && !verdict.unread.is_empty() {
        return format!("it was not fully scanned ({})", verdict.unread.join("; "));
    }
    if verdict.partial {
        return "part of it could not be read".to_string();
    }
    match verdict.error.as_deref() {
        Some(error) if !error.is_empty() => format!("it could not be fully scanned ({error})"),
        _ => "the scan did not report a result".to_string(),
    }
}
