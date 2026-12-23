//! Turns git's local transport off for a command that reaches a repository on this machine whose own
//! settings start a program the operator did not keep, or one saw cannot read or name by its folder.

use std::env;
use std::path::Path;

use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::typed_command::take_environment;
use saw_git::folder_guard::{fingerprint_of_folder, reached_here, turns_local_transport_off, with_local_transport_off, Environment, Reach, ReachedHere, RepositoryHere, RunWith};
use saw_present::standin_messages::destinations::{destination_runs_programs, name_the_whole_folder, ran_without_reaching_repositories_here};

use super::decisions::{attended, output_is_terminal};
use super::environment;
use super::run_with::{kept_when_asked, recorded_for, tell_once};
use super::saw::Saw;

const CANNOT_BE_CHECKED: &str = "cannot be checked: ";
const NOT_ITS_FOLDER: &str = "not named by its folder: ";

/// Give how to run a command the person chose to run as typed: with git's local transport turned off
/// unless every repository on this machine it reaches starts no program of its own or was kept.
pub fn run_as_typed_with(real: &Path, args: &[String], saw: &dyn Saw) -> RunWith {
    let Ok(environ) = environment() else { return with_local_transport_off(RunWith::default(), &Environment::default()) };
    let Ok(folder) = env::current_dir() else { return with_local_transport_off(RunWith::default(), &environ) };
    let (left, _taken) = take_environment(&environ);
    let reads = || Reads::new(&left).running(real);
    reaching_only_kept_repositories(RunWith::default(), &reads, &folder, args, &environ, &left, saw)
}

/// Give how to run a command, with git's local transport turned off unless every repository on this
/// machine it reaches starts no program of its own or the operator kept its settings.
pub fn reaching_only_kept_repositories(run_with: RunWith, reads: &dyn Fn() -> Reads, folder: &Path, args: &[String], environ: &Environment, unlocated: &Environment, saw: &dyn Saw) -> RunWith {
    if turns_local_transport_off(&run_with) {
        return run_with;
    }
    let every_one_kept = match reached_here(&reads(), folder, args, environ) {
        ReachedHere::Repositories(reached, reach) => reached.iter().fold(true, |kept, one| kept_or_starts_nothing(one, reach, reads, environ, unlocated, saw) && kept),
        ReachedHere::NotNamedByItsFolder(address) => {
            told(&name_the_whole_folder(&address), None, &format!("{NOT_ITS_FOLDER}{address}"), environ);
            false
        }
        ReachedHere::Unknown(why) => {
            told_cannot_check(None, &why, environ);
            false
        }
    };
    if every_one_kept { run_with } else { with_local_transport_off(run_with, environ) }
}

/// Tell whether a repository a push reaches holds no program, or a fetch reaches fetches nothing it
/// lacks from another, or the operator kept its settings, asking a person or saying how to keep them.
fn kept_or_starts_nothing(one: &RepositoryHere, reach: Reach, reads: &dyn Fn() -> Reads, environ: &Environment, unlocated: &Environment, saw: &dyn Saw) -> bool {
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
    let starts_nothing = match reach {
        Reach::PushesInto => found.has_nothing_to_keep(),
        Reach::FetchesFrom => !found.fetches_missing_objects(),
    };
    if starts_nothing {
        return true;
    }
    let digest = found.digest();
    let recorded = recorded_for(environ, &found.repository);
    let notice = destination_runs_programs(&found.folder.to_string_lossy());
    (found.covers_the_hooks_git_runs && recorded.keeps(&digest)) || kept_when_asked(saw, &found, &digest, &recorded, &notice, environ)
}

fn told_cannot_check(repository: Option<&Path>, why: &str, environ: &Environment) {
    told(ran_without_reaching_repositories_here(), repository, &format!("{CANNOT_BE_CHECKED}{why}"), environ);
}

fn told(notice: &str, repository: Option<&Path>, digest: &str, environ: &Environment) {
    tell_once(notice, repository, digest, attended() && output_is_terminal(), environ);
}
