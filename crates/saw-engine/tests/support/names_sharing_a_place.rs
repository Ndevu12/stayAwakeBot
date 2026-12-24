//! Repositories whose git holds files under names a disk may take for one.

use std::fs;
use std::path::Path;

use saw_engine::judge::Judgement;
use saw_platform::sandbox::Isolated;

use super::real_repositories::{git, stored};

/// Commit files under names a disk may hold as one, then check the commit out over the folder.
pub fn stored_and_checked_out(isolated: &Isolated, repo: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let object = stored(isolated, repo, text);
        git(isolated, repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{object},{name}")]);
    }
    git(isolated, repo, &["commit", "-q", "-m", "stored"]);
    git(isolated, repo, &["reset", "-q", "--hard"]);
}

pub fn paths_found(judged: &Judgement) -> Vec<String> {
    let mut paths: Vec<String> = judged.findings().iter().map(|finding| finding.path.with_surrogates_replaced()).collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Tell whether the folder a repository is in takes two names that differ in letter case for one.
pub fn takes_two_names_for_one(repo: &Path) -> bool {
    fs::symlink_metadata(repo.join("INDEX.JS")).is_ok()
}
