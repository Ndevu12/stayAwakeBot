//! `saw govern verdict`: answers whether the open folder's current tree is one saw let in, from what
//! saw already recorded, without scanning again or changing anything.

use std::path::Path;

use saw_engine::ledger::clean_trees::CleanKey;
use saw_engine::records::Records;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::head_commit;
use saw_git::working_tree::uncommitted::uncommitted_paths;
use saw_model::documents::govern::{GovernField, Interrupted};
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;

use super::apply::interrupted::interrupted_apply;
use super::apply::{Governing, with_governing};
use super::let_in_records::{accepted_verdict, governed, let_in_commit};
use super::prepare::{Answer, CLEAN, FINDINGS, INCOMPLETE};

const COULD_NOT_ANSWER: &str = "could-not-answer";
const NOT_LET_IN: &str = "not-let-in";

/// Answer whether the open folder's current tree is one saw let in, and where the folder is when an
/// apply did not finish.
pub fn verdict(repo: &str, config: Option<&str>, environment: &Environment) -> Answer {
    let answered = with_governing(environment, |governing| {
        let root = Path::new(repo);
        let (mut fields, code) = verdict_under(governing, root, fingerprint(governing, config).as_ref());
        if let Some(matches) = interrupted_apply(governing, root) {
            fields.push(GovernField::Interrupted(Interrupted { matches }));
        }
        (fields, code)
    });
    answered.unwrap_or_else(|| (said(COULD_NOT_ANSWER, COULD_NOT_ANSWER, "the open folder could not be read", None, None), INCOMPLETE))
}

/// Answer whether the open folder's current tree is one saw let in under a policy.
pub fn verdict_under(governing: &Governing<'_>, root: &Path, policy: Option<&PolicyFingerprint>) -> Answer {
    let head = head_commit(&RepositoryQueries::new(governing.git, None, root));
    let changed = || governing.new_place("a repository to compare files in").and_then(|place| uncommitted_paths(governing.git, root, &place));
    decided(governing.records, governing.stores, root, head, policy, changed)
}

/// Decide the verdict from the folder's HEAD, the ledger, and the paths it changed on top, read
/// for a commit the ledger knows.
pub fn decided(records: &Records, stores: &Stores, root: &Path, head: Option<String>, policy: Option<&PolicyFingerprint>, changed: impl FnOnce() -> Option<Vec<Vec<u8>>>) -> Answer {
    let let_in = let_in_commit(records, stores, root, policy);
    let Some(head) = head else {
        return (said(COULD_NOT_ANSWER, COULD_NOT_ANSWER, "the open folder has no commit yet", None, let_in), INCOMPLETE);
    };
    if let Some(accepted) = accepted_verdict(records, stores, root, &head) {
        return (said(NOT_LET_IN, "let-in-by-you", &format!("you let this tree in although saw found it {accepted}"), Some(head), let_in), FINDINGS);
    }
    if !CleanKey::of(&head, policy).is_some_and(|key| governed(records, stores, root, &key)) {
        return (said(NOT_LET_IN, "unknown-commit", "this tree is not one saw let in", Some(head), let_in), FINDINGS);
    }
    match changed() {
        None => (said(COULD_NOT_ANSWER, COULD_NOT_ANSWER, "the working tree could not be read", Some(head), let_in), INCOMPLETE),
        Some(changed) if !changed.is_empty() => (said(NOT_LET_IN, "tree-changed", "the working tree changed on top of a tree saw let in", Some(head), let_in), FINDINGS),
        Some(_) => (said("let-in", "let-in", "this tree is one saw let in", Some(head), let_in), CLEAN),
    }
}

/// Name the operator's policy for the ledger, None when it cannot be read or has no name.
pub(super) fn fingerprint(governing: &Governing<'_>, config: Option<&str>) -> Option<PolicyFingerprint> {
    let working_folder = std::env::current_dir().unwrap_or_default();
    let resolution = resolve(&PolicyRequest { named_config: config.map(Path::new), installed_with: None, working_folder: &working_folder, acts_on: "the open folder", switches: Switches::default() });
    let policy = resolution.policy?;
    BuildIdentity::of_this_build().and_then(|build| policy.fingerprint(&build, &AdvisoryDatabase::in_folder(&governing.stores.advisories())))
}

fn said(verdict: &str, code: &str, sentence: &str, head: Option<String>, let_in: Option<String>) -> Vec<GovernField> {
    let mut fields = vec![GovernField::Governed(verdict.into()), GovernField::Code(code.into()), GovernField::Reason(sentence.into())];
    fields.extend(head.map(GovernField::Head));
    fields.extend(let_in.map(GovernField::LetIn));
    fields
}
