//! Checks an installed package's files for a confirmed loader fingerprint: its entry files on
//! every scan, and on a deep scan its other source files too, within a byte budget shared by the
//! whole scan.

use std::collections::HashSet;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::patterns::PatternError;

use crate::dependencies::installed::{InstalledPackage, InstalledTree, ScanPlace};
use crate::matchers::base::ContentCheck;
use crate::matchers::content::Corroborators;
use crate::matchers::{FilePath, Target};
use crate::signatures::Signature;

use super::findings::loader;

/// What a sweep reads and what it has spent.
pub(super) struct LoaderSweep<'a> {
    pub signature: &'a Signature,
    pub check: &'a ContentCheck,
    pub corroborators: &'a Corroborators,
    pub target: &'a dyn Target,
    pub place: &'a ScanPlace,
    pub deep: bool,
    /// The characters left to read from files other than entry files; it may go below zero.
    pub budget: i64,
    /// Whether a package's files were left unread.
    pub truncated: bool,
}

impl LoaderSweep<'_> {
    /// Check a package's files. Takes its tree and the package. Returns the finding of the first
    /// fingerprint found, None when there is none, or why a search stopped.
    pub(super) fn sweep(&mut self, tree: &dyn InstalledTree, package: &InstalledPackage) -> Result<Option<Finding>, PatternError> {
        for file in &package.entries {
            if let Some(hit) = self.first_hit(file, false)? {
                return Ok(Some(loader(self.signature, package, file, "entry", &hit)));
            }
        }
        if !self.deep {
            return Ok(None);
        }
        let entries: HashSet<&SurrogateText> = package.entries.iter().collect();
        let mut capped = false;
        let mut found = None;
        for file in tree.source_files(self.place, package, &mut capped) {
            if entries.contains(&file) {
                continue;
            }
            if self.budget <= 0 {
                self.truncated = true;
                break;
            }
            if let Some(hit) = self.first_hit(&file, true)? {
                found = Some(loader(self.signature, package, &file, "file", &hit));
                break;
            }
        }
        self.truncated |= capped;
        Ok(found)
    }

    /// Check a file's text, window by window. Takes the file and whether its characters count
    /// against the budget. Returns the id of the first fingerprint found, or why a search stopped.
    fn first_hit(&mut self, file: &SurrogateText, budgeted: bool) -> Result<Option<String>, PatternError> {
        for (_, text) in self.target.source_windows(&FilePath::new(file.clone())) {
            if budgeted {
                self.budget -= i64::try_from(text.chars().count()).unwrap_or(i64::MAX);
            }
            if let Some(hit) = self.check.check(SurrogateStr::Text(&text), self.corroborators)? {
                return Ok(Some(hit));
            }
        }
        Ok(None)
    }
}
