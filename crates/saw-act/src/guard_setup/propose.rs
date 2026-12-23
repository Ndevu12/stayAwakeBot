//! Proposes a planned gate as one rolling pull request: its workflows committed on their own branch from
//! the default branch, pushed, and its pull request opened or updated.

use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_model::gate::{SETUP_BRANCH, SetupPlan, SetupProposal, SetupResult};
use saw_platform::network::Fetch;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::workflow_file::{NotWritten, write_below};
use crate::fix::{FixCheckout, ShowStep};
use crate::pull_request::{GithubPublisher, ProposedChange, Submission, submit_change_pr};

/// What a gate is proposed with: git, a folder of the run, GitHub's API, the token, the folder patches
/// go to, and what shows each step.
pub struct Proposing<'a> {
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub fetch: Fetch<'a>,
    pub token: &'a str,
    pub patches_dir: &'a Path,
    pub show: ShowStep<'a>,
}

/// Commit the plan's workflows on their own branch from `baseref` and open or update its pull request onto `base`.
pub fn propose_workflow(with: &Proposing<'_>, repo: &Path, slug: &str, (base, baseref): (&str, &str), plan: SetupPlan, words: &SetupProposal) -> SetupResult {
    let wanted: Vec<&SurrogateText> = plan.changes.iter().map(|change| &change.path).collect();
    let result = SetupResult { slug: Some(slug.to_string()), ..SetupResult::planned(plan.clone()) };
    let Some(mut checkout) = FixCheckout::open_for_files(with.git, with.scratch, repo, SETUP_BRANCH, baseref, &wanted) else { return result.stopped("could not create a worktree for the PR") };
    let committed = written_in(&checkout, &plan).map(|files| checkout.commit_files(&files, &words.commit_message));
    checkout.remove();
    match committed {
        Err(NotWritten::Failed(_, why, _)) => return SetupResult::failed(format!("setup failed — {why}")),
        Err(refused) => return result.stopped(refused.said()),
        Ok(false) => return result.stopped("could not commit the workflow change"),
        Ok(true) => {}
    }
    let publisher = GithubPublisher::new(with.git, with.scratch, repo, Some(with.token));
    let submission = Submission { fetch: with.fetch, publisher: &publisher, token: Some(with.token), patches_dir: with.patches_dir };
    let change = ProposedChange { slug, base, branch: SETUP_BRANCH, title: &words.title, body: &words.body, issue: None };
    let mut submitted = None;
    (with.show)(&format!("opening guard PR for {slug}…"), &mut || submitted = Some(submit_change_pr(&submission, &change)));
    SetupResult { submit: submitted, signed: checkout.signed, ..result }
}

/// Write each workflow of a plan in the folder of the copy that holds it, none when one would take the place of something else.
/// Gives their paths below the folder.
fn written_in(checkout: &FixCheckout<'_>, plan: &SetupPlan) -> Result<Vec<PathBuf>, NotWritten> {
    let submodules = checkout.submodules();
    let mut files = Vec::new();
    for (folder, changes) in checkout.folders().with_their(&plan.changes, |change| &change.path) {
        files.extend(write_below(&folder.dir, &submodules, &SetupPlan { changes, ..plan.clone() })?);
    }
    match plan.changes.iter().find(|change| checkout.takes_the_place_of_another(&change.path)) {
        Some(change) => Err(NotWritten::Taken(change.path.clone(), "something else is stored there or on the way to it; move it away, then run this again")),
        None => Ok(files),
    }
}
