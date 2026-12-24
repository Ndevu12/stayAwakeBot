//! Scans one batch of the file versions a push sends, with the merge commits it pushes: one stored
//! version of each path, read by its real path.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::own_view::OwnView;
use saw_git::pushed::Introduced;
use saw_git::stored::link_targets;
use saw_model::finding::Finding;
use saw_utils::posix_paths::{code_points, has_extension};

use super::{LocalRun, LocalScan};
use crate::examiner::stored_versions::StoredVersions;

/// One version a batch reads: its path, its object id, whether git stores a link and whether git
/// stores a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedVersion {
    pub path: String,
    pub oid: String,
    pub link: bool,
    pub executable: bool,
}

impl PushedVersion {
    /// Build the version a batch reads from one a commit introduces.
    pub fn of(entry: &Introduced) -> PushedVersion {
        PushedVersion { path: entry.path.with_surrogates_replaced(), oid: entry.oid.clone(), link: entry.link, executable: entry.executable }
    }
}

/// What one batch's scan found: each finding with the place in the batch of the version it came
/// from, the paths not read, the paths whose Git LFS object this repository does not keep, and
/// those of them that run as programs.
#[derive(Debug, Clone, Default)]
pub struct BatchScan {
    pub findings: Vec<(Finding, Option<usize>)>,
    pub unread: BTreeSet<String>,
    pub outside_git: BTreeSet<String>,
    pub runnable: BTreeSet<String>,
}

impl LocalRun<'_> {
    /// Scan one batch of pushed versions in the repository at `root`, judging the merges named with them.
    pub fn pushed_batch(&self, root: &Path, batch: &[PushedVersion], merges: &[String]) -> BatchScan {
        self.scanning(|scan| scan.pushed_batch(root, batch, merges))
    }
}

impl LocalScan<'_> {
    fn pushed_batch(&self, root: &Path, batch: &[PushedVersion], merges: &[String]) -> BatchScan {
        let every_path = || batch.iter().map(|version| version.path.clone()).collect::<BTreeSet<_>>();
        let Some(access) = self.git else { return BatchScan { unread: every_path(), ..BatchScan::default() } };
        let files: Vec<(String, Vec<String>)> = batch.iter().filter(|version| !version.link).map(|version| (version.path.clone(), vec![version.oid.clone()])).collect();
        let links_wanted: Vec<&PushedVersion> = batch.iter().filter(|version| version.link).collect();
        let link_ids: Vec<String> = links_wanted.iter().map(|version| version.oid.clone()).collect();
        let (text_of, _every_one) = link_targets(&OwnView::new(access.git, access.pass, root), &link_ids);
        let links: BTreeMap<String, Vec<String>> = links_wanted
            .iter()
            .filter_map(|version| text_of.get(&version.oid).map(|target| (version.path.clone(), vec![target.clone()])))
            .collect();
        let round = StoredVersions::round(root, access, self.options, &files, 0, links).with_merges(merges.to_vec()).until(self.deadline);
        let judged = self.judge_round(&round, self.signatures);
        let errored = !judged.read_errors.is_empty() || !round.merges_left_unchecked().is_empty();
        let found: BTreeSet<String> = judged.findings.iter().map(|finding| finding.shown_path().into_owned()).collect();
        let mut unread: BTreeSet<String> = judged.read_errors.iter().cloned().collect();
        unread.extend(links_wanted.iter().filter(|version| !text_of.contains_key(&version.oid)).map(|version| version.path.clone()));
        if errored {
            unread.extend(every_path().into_iter().filter(|path| !found.contains(path)));
        }
        let place_of: BTreeMap<&str, usize> = batch.iter().enumerate().map(|(place, version)| (version.path.as_str(), place)).collect();
        let findings = judged.findings.iter().map(|finding| (finding.clone(), place_of.get(finding.shown_path().as_ref()).copied())).collect();
        let outside_git = judged.elsewhere.clone();
        let runnable = outside_git.iter().filter(|path| names_a_program(path, place_of.get(path.as_str()).map(|place| &batch[*place]))).cloned().collect();
        BatchScan { findings, unread, outside_git, runnable }
    }
}

/// Tell whether a path names a program: git stores its version executable, or its name has no extension.
fn names_a_program(path: &str, version: Option<&PushedVersion>) -> bool {
    version.is_some_and(|version| version.executable) || !has_extension(&code_points(path))
}
