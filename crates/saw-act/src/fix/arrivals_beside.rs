//! The files added in the same commit as a confirmed payload, named for the operator when nobody is asked.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::working_tree::listed_entries::git_dir;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrivals_for_fix::{ArrivalAnswers, confirmed_versions, settled_arrivals};
use super::held::StoredJudge;
use super::verdict::Arrivals;
use crate::remediation::delivery::{Brought, add_first_carriers, brought_by_each, sweep_merges};

/// Where the arrivals of one fix are read: git, the repository, the base's ref and the fix branch.
pub struct ArrivalsAt<'a> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub baseref: &'a str,
    pub fix_branch: &'a str,
}

/// Name the files added in the same commit as a confirmed payload at the paths, each left undecided as no one is asked.
pub fn arrivals_beside(at: &ArrivalsAt<'_>, paths: &[SurrogateText], findings: &[Finding], stored: &dyn StoredJudge) -> Arrivals {
    let paths: BTreeSet<SurrogateText> = paths.iter().cloned().collect();
    let mut answers = ArrivalAnswers { holds_its_history: holds_its_history(at.git, at.repo), ..ArrivalAnswers::default() };
    if !paths.is_empty() {
        let objects = GitRepo::new(at.repo, at.git, None);
        let mut excluded: BTreeSet<SurrogateText> = paths.clone();
        excluded.extend(findings.iter().map(|finding| finding.path.clone()));
        let sweeps = sweep_merges(&objects, findings);
        answers.unread.extend(sweeps.failed.iter().map(|(_, detail)| detail.clone()));
        let mut deliveries = sweeps.swept.clone();
        let mut carriers: BTreeMap<SurrogateText, Vec<String>> = BTreeMap::new();
        for path in &paths {
            match confirmed_versions(&objects, path, stored) {
                Ok(commits) => {
                    carriers.insert(path.clone(), commits);
                }
                Err(missed) => answers.unread.push(missed.0),
            }
        }
        add_first_carriers(&objects, &carriers, &mut deliveries, &mut answers.unread);
        deliveries.retain(|(commit, _)| !sweeps.left_to_ask.iter().any(|(asked, _)| asked == commit));
        for (_, swept) in sweeps.swept.iter().chain(&sweeps.left_to_ask) {
            excluded.extend(swept.iter().cloned());
        }
        let commits: Vec<String> = deliveries.iter().map(|(commit, _)| commit.clone()).collect();
        let mut brought: BTreeMap<String, Option<Brought>> = BTreeMap::new();
        brought_by_each(&objects, &commits, &mut brought);
        undecided_from_history(&commits, &brought, &excluded, &mut answers);
    }
    settled_arrivals(at.git, at.repo, answers, at.baseref, at.fix_branch)
}

/// Add the files each delivery added that nothing else handles, and the first commits that added any.
fn undecided_from_history(commits: &[String], brought: &BTreeMap<String, Option<Brought>>, excluded: &BTreeSet<SurrogateText>, answers: &mut ArrivalAnswers) {
    let mut seen: BTreeSet<(SurrogateText, String)> = BTreeSet::new();
    for commit in commits {
        let Some(Some(found)) = brought.get(commit) else {
            answers.unread.push(commit.chars().take(12).collect());
            continue;
        };
        let fresh: Vec<(SurrogateText, String)> = found.added.iter().filter(|(path, blob)| !excluded.contains(path) && !seen.contains(&(path.clone(), blob.clone()))).cloned().collect();
        if found.parentless {
            if !fresh.is_empty() {
                answers.first_commits.push(commit.chars().take(12).collect());
            }
            continue;
        }
        seen.extend(fresh.iter().cloned());
        answers.undecided_files.extend(fresh.into_iter().map(|(path, _)| path));
    }
}

/// Tell whether the repository holds its whole history, not a shallow part of it.
fn holds_its_history(git: &Git, repo: &Path) -> bool {
    !Path::new(&git_dir(git, repo)).join("shallow").exists()
}
