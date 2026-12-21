//! What a run did to the live checkout, and what it found there and did about it.

use crate::remediation::installed::Report;
use crate::remediation::preserve::Preserved;

/// The condemned paths a run removed, stripped, found gone, could not read or was refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveResult {
    pub removed: Vec<String>,
    pub stripped: Vec<String>,
    pub absent: Vec<String>,
    pub unread: Vec<String>,
    pub refused: Vec<String>,
}

impl LiveResult {
    /// Every path the plan condemned, whatever became of it.
    pub fn named(&self) -> Vec<String> {
        [&self.removed, &self.stripped, &self.absent, &self.unread, &self.refused].into_iter().flatten().cloned().collect()
    }

    /// The paths still to account for.
    pub fn unfinished(&self) -> Vec<String> {
        self.unread.iter().chain(&self.refused).cloned().collect()
    }

    /// Tell whether every condemned path was accounted for.
    pub fn complete(&self) -> bool {
        self.unread.is_empty() && self.refused.is_empty()
    }
}

/// What a run found in the operator's checkout and what it did about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckoutResult {
    pub confirmed: usize,
    pub left_alone: Vec<String>,
    pub report: Option<Report>,
    pub removed: LiveResult,
    pub kept: Preserved,
    pub scan_error: String,
    pub failure: String,
    pub staged: Vec<String>,
    pub unstaged: Vec<String>,
    pub cleared: Vec<String>,
    pub index_unread: String,
    pub settings_left: Vec<String>,
    pub copies_removed: Vec<String>,
    pub copies_left: Vec<String>,
}

impl CheckoutResult {
    /// Tell whether the checkout carried a confirmed payload.
    pub fn infected(&self) -> bool {
        self.confirmed > 0
    }

    /// Tell whether part of the checkout, or of git's index, could not be read.
    pub fn unread(&self) -> bool {
        !self.scan_error.is_empty() || !self.removed.unread.is_empty() || !self.index_unread.is_empty()
    }

    /// Name what the installed-tree pass could not remove.
    pub fn not_removed(&self) -> Vec<String> {
        self.report.iter().flat_map(|report| &report.not_removed).map(|path| path.to_string_lossy().into_owned()).collect()
    }

    /// Name the confirmed paths still in the checkout, staged ones among them.
    pub fn still_in(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for path in self.left_alone.iter().chain(&self.removed.refused).chain(&self.staged) {
            if !found.contains(path) {
                found.push(path.clone());
            }
        }
        found
    }

    /// Tell whether the checkout can be called clean.
    pub fn complete(&self) -> bool {
        !self.unread() && self.still_in().is_empty() && self.failure.is_empty() && !self.kept.blocked && self.not_removed().is_empty()
    }
}
