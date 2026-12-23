//! Lists a checkout's branches under a name and deletes one that no checkout has checked out.

use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::calls::{CAT_FILE_OBJECT_TYPES, FOR_EACH_REF_NAMES_AND_IDS_UNDER, FOR_EACH_REF_TIPS, REV_LIST_MAKERS_BETWEEN, REV_PARSE_IS_SHALLOW, UPDATE_REF_DELETE, WORKTREE_LIST};
use crate::{Call, Git, Request};

/// A branch and the commit it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTip {
    pub name: String,
    pub commit: String,
}

/// List the local branches whose names start with the prefix, with their commits, sorted by name.
pub fn branches_starting(git: &Git, repo: &Path, prefix: &str) -> Vec<BranchTip> {
    let pattern = format!("refs/heads/{prefix}*");
    let Some(listed) = answer(git, repo, FOR_EACH_REF_NAMES_AND_IDS_UNDER.with(&[&pattern])) else { return Vec::new() };
    let mut tips: Vec<BranchTip> = listed
        .lines()
        .filter_map(|line| {
            let (reference, commit) = line.rsplit_once(' ')?;
            Some(BranchTip { name: reference.strip_prefix("refs/heads/")?.to_string(), commit: commit.to_string() })
        })
        .collect();
    tips.sort_by(|one, other| one.name.cmp(&other.name));
    tips.dedup();
    tips
}

/// List a checkout's local branches and its fetched copies of the origin's, aliases aside, none when git could not.
pub fn local_and_fetched_branches(git: &Git, repo: &Path) -> Option<(Vec<BranchTip>, Vec<BranchTip>)> {
    let folders = ["refs/heads/", "refs/remotes/origin/"];
    let listed = answer(git, repo, FOR_EACH_REF_TIPS.with(&folders))?;
    let tips_in = |folder: &str| {
        let rows = listed.lines().filter_map(|line| line.strip_prefix(folder)?.strip_suffix('\0')?.split_once('\0'));
        rows.map(|(name, commit)| BranchTip { name: name.to_string(), commit: commit.to_string() }).collect()
    };
    Some((tips_in(folders[0]), tips_in(folders[1])))
}

/// A commit's parents, by number, the emails of its author and committer, and the committer's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMakers {
    pub parents: usize,
    pub author: String,
    pub committer: String,
    pub committer_name: String,
}

/// List the commits this one reaches that none of the others do, none when git could not.
pub fn commits_past(git: &Git, repo: &Path, commit: &str, others: &[String]) -> Option<Vec<CommitMakers>> {
    let excluded = others.iter().map(|other| format!("^{other}\n"));
    let listed = fed(git, repo, REV_LIST_MAKERS_BETWEEN.call(), std::iter::once(format!("{commit}\n")).chain(excluded).collect())?;
    let read = |commit: &[&str]| {
        let [_, makers] = commit else { return None };
        let [parents, author, committer, name] = makers.strip_prefix('\0')?.splitn(4, '\0').collect::<Vec<_>>()[..] else { return None };
        let [author, committer, committer_name] = [author, committer, name].map(str::to_string);
        Some(CommitMakers { parents: parents.split_whitespace().count(), author, committer, committer_name })
    };
    listed.split_terminator('\n').collect::<Vec<_>>().chunks(2).map(read).collect()
}

/// Tell whether a repository holds every one of these commits.
pub fn holds_commits(git: &Git, repo: &Path, commits: &[String]) -> bool {
    let answers = fed(git, repo, CAT_FILE_OBJECT_TYPES.call(), commits.iter().map(|commit| format!("{commit}\n")).collect());
    answers.is_some_and(|answers| answers.lines().count() == commits.len() && answers.lines().all(|answer| answer.ends_with(" commit")))
}

/// Tell whether a clone holds only the latest part of its history, yes when git did not say.
pub fn holds_part_of_its_history(git: &Git, repo: &Path) -> bool {
    answer(git, repo, REV_PARSE_IS_SHALLOW.call()).is_none_or(|said| said.trim() != "false")
}

/// Tell whether a checkout of the repository has a branch checked out, None when git did not say.
pub fn is_checked_out(git: &Git, repo: &Path, branch: &str) -> Option<bool> {
    let held = format!("branch refs/heads/{branch}");
    Some(answer(git, repo, WORKTREE_LIST.call())?.lines().any(|line| line == held))
}

/// Delete a local branch unless a checkout has it checked out or it moved, telling whether it is gone.
pub fn delete_unheld_branch(git: &Git, repo: &Path, tip: &BranchTip) -> bool {
    is_checked_out(git, repo, &tip.name) == Some(false) && answer(git, repo, UPDATE_REF_DELETE.with(&[&format!("refs/heads/{}", tip.name), &tip.commit])).is_some()
}

fn answer(git: &Git, repo: &Path, call: Call) -> Option<String> {
    let done = git.run(&Request::new(Some(repo), call)).ok().filter(Finished::succeeded)?;
    Some(decoded_text(&done.stdout))
}

fn fed(git: &Git, repo: &Path, call: Call, lines: String) -> Option<String> {
    let done = git.run(&Request { stdin: Some(lines.into_bytes()), ..Request::new(Some(repo), call) }).ok().filter(Finished::succeeded)?;
    Some(decoded_text(&done.stdout))
}
