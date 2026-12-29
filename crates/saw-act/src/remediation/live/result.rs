//! What a run did to the live checkout, and what it found there and did about it.

use std::path::PathBuf;

use saw_model::finding::Finding;
use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::installed::Report;
use crate::remediation::linked_folders::LinkedFolders;
use crate::remediation::preserve::Preserved;

/// The condemned paths a run removed, stripped, found gone, could not read or was refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveResult {
    pub removed: Vec<SurrogateText>,
    pub stripped: Vec<SurrogateText>,
    pub absent: Vec<SurrogateText>,
    pub unread: Vec<SurrogateText>,
    pub refused: Vec<SurrogateText>,
    /// The removed files a removed link led to, which `removed` lists too.
    pub led_to: Vec<SurrogateText>,
    /// Each removed link with the infected file it led to that is still on the disk.
    pub left_behind: Vec<(SurrogateText, PathBuf)>,
}

impl LiveResult {
    /// Every path the plan condemned, whatever became of it.
    pub fn named(&self) -> Vec<SurrogateText> {
        [&self.removed, &self.stripped, &self.absent, &self.unread, &self.refused].into_iter().flatten().cloned().collect()
    }

    /// The paths still to account for.
    pub fn unfinished(&self) -> Vec<SurrogateText> {
        self.unread.iter().chain(&self.refused).cloned().collect()
    }

    /// Tell whether every condemned path was accounted for.
    pub fn complete(&self) -> bool {
        self.unread.is_empty() && self.refused.is_empty()
    }
}

/// What a run found in the operator's checkout and what it did about it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CheckoutResult {
    pub confirmed: usize,
    /// The suspicious findings a scan of the checkout gives, but for those whose file the run took away.
    pub suspicious: Vec<Finding>,
    pub left_alone: Vec<SurrogateText>,
    /// The committed payloads still read at their path through a linked folder.
    pub behind_a_link: Vec<SurrogateText>,
    /// The links that lead to committed paths whose files could not be judged there.
    pub unjudged_links: Vec<SurrogateText>,
    pub report: Option<Report>,
    pub removed: LiveResult,
    pub kept: Preserved,
    pub scan_error: String,
    pub failure: String,
    pub staged: Vec<SurrogateText>,
    pub unstaged: Vec<SurrogateText>,
    pub cleared: Vec<SurrogateText>,
    /// The staged payloads among them that are still staged or still on the disk.
    pub not_taken_out: Vec<SurrogateText>,
    pub index_unread: String,
    pub settings_left: Vec<String>,
    pub copies_removed: Vec<String>,
    pub copies_left: Vec<String>,
    pub copies_behind_a_link: Vec<SurrogateText>,
    /// The files a tool opens through a link to them or to their folder.
    pub linked: LinkedFolders,
    /// The files behind the confirmed findings whose path led through links before the run.
    pub confirmed_behind_links: LinkedFolders,
    /// The files among them the operator's allowlist accepts at their own paths.
    pub accepted_behind_links: LinkedFolders,
    /// The files the last commit stores that a tool opens through a link of the checkout's own, one git does not store.
    pub behind_links_git_does_not_store: LinkedFolders,
}

impl CheckoutResult {
    /// Give every file a tool opens through a link, before the run or after it, with the names it opens it by.
    pub fn every_file_behind_a_link(&self) -> LinkedFolders {
        self.linked.clone().and(&self.confirmed_behind_links).and(&self.behind_links_git_does_not_store)
    }

    /// Tell whether the checkout carried a confirmed payload.
    pub fn infected(&self) -> bool {
        self.confirmed > 0
    }

    /// Tell whether part of the checkout, or of git's index, could not be read.
    pub fn unread(&self) -> bool {
        !self.scan_error.is_empty() || !self.removed.unread.is_empty() || !self.index_unread.is_empty()
    }

    /// Name what the installed-tree pass could not remove.
    pub fn not_removed(&self) -> Vec<SurrogateText> {
        let named = |report: &Report| report.not_removed.iter().map(|path| os_text(path.as_os_str())).chain(report.behind_a_link.clone()).collect::<Vec<_>>();
        self.report.iter().flat_map(named).collect()
    }

    /// Name the confirmed paths still in the checkout, staged ones among them.
    pub fn still_in(&self) -> Vec<SurrogateText> {
        let mut found: Vec<SurrogateText> = Vec::new();
        for path in self.left_alone.iter().chain(&self.removed.refused).chain(&self.staged).chain(&self.behind_a_link) {
            if !found.contains(path) {
                found.push(path.clone());
            }
        }
        found
    }

    /// Name what the run took out of the checkout and the staged changes.
    pub fn taken_out(&self) -> Vec<SurrogateText> {
        self.cleared.iter().filter(|path| !self.not_taken_out.contains(path)).cloned().collect()
    }

    /// Tell whether the checkout can be called clean.
    pub fn complete(&self) -> bool {
        !self.unread() && self.still_in().is_empty() && self.failure.is_empty() && self.removed.left_behind.is_empty() && !self.kept.blocked && self.not_removed().is_empty() && self.unjudged_links.is_empty()
    }
}
