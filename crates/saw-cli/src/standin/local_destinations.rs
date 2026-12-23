//! Turns git's local transport off for a push into a repository on this machine whose own settings
//! start a program the operator did not keep, or one saw cannot read.

use std::path::Path;

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::folder_guard::{fingerprint_of_folder, reached_here, turns_local_transport_off, with_local_transport_off, Environment, ReachedHere, RepositoryHere, RunWith};
use saw_present::standin_messages::destinations::{destination_runs_programs, ran_without_reaching_repositories_here};

use super::decisions::{attended, output_is_terminal};
use super::run_with::{kept_when_asked, recorded_for, tell_once};
use super::saw::Saw;

const CANNOT_BE_CHECKED: &str = "cannot be checked: ";

/// Give how to run a command, with git's local transport turned off unless every repository on this
/// machine it pushes into starts no program of its own or the operator kept its settings.
pub fn reaching_only_kept_repositories(run_with: RunWith, reads: &dyn Fn() -> Reads, folder: &Path, args: &[String], environ: &Environment, unlocated: &Environment, saw: &dyn Saw) -> RunWith {
    if turns_local_transport_off(&run_with) {
        return run_with;
    }
    let every_one_kept = match reached_here(&reads(), folder, args, environ) {
        ReachedHere::Repositories(reached) => reached.iter().fold(true, |kept, one| kept_or_starts_nothing(one, reads, environ, unlocated, saw) && kept),
        ReachedHere::Unknown(why) => {
            told_cannot_check(None, &why, environ);
            false
        }
    };
    if every_one_kept { run_with } else { with_local_transport_off(run_with, environ) }
}

/// Tell whether a repository a command pushes into starts no program of its own or the operator kept
/// its settings, asking a person at a terminal or saying how to keep them when not.
fn kept_or_starts_nothing(one: &RepositoryHere, reads: &dyn Fn() -> Reads, environ: &Environment, unlocated: &Environment, saw: &dyn Saw) -> bool {
    let found = match fingerprint_of_folder(&reads(), &one.folder, unlocated) {
        Ok(Some(found)) if found.repository == one.common_dir => found,
        Ok(_) => {
            told_cannot_check(Some(&one.common_dir), &format!("{}: git finds another repository there", one.folder.display()), environ);
            return false;
        }
        Err(why) => {
            told_cannot_check(Some(&one.common_dir), &why, environ);
            return false;
        }
    };
    if found.is_empty() {
        return true;
    }
    let digest = found.digest();
    let recorded = recorded_for(environ, &found.repository);
    let notice = destination_runs_programs(&found.folder.to_string_lossy());
    (found.covers_the_hooks_git_runs && recorded.keeps(&digest)) || kept_when_asked(saw, &found, &digest, &recorded, &notice, environ)
}

fn told_cannot_check(repository: Option<&Path>, why: &str, environ: &Environment) {
    let in_person = attended() && output_is_terminal();
    tell_once(ran_without_reaching_repositories_here(), repository, &format!("{CANNOT_BE_CHECKED}{why}"), in_person, environ);
}
