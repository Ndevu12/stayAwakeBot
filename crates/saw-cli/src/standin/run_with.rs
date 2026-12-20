//! Decides how to run a git command directly: as typed when the repository's own settings start
//! no program or the operator kept them, else without the settings that start a program.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use saw_domains::govern::kept_settings::{self, Recorded};
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::typed_command::take_environment;
use saw_git::folder_guard::{expanded_line, fingerprint_pinned, guard_by, no_hooks_folder, repository_of, starts_no_program_in, Environment, Fingerprint, Judgement, Place, RunWith};
use saw_platform::env::Environment as SawEnvironment;
use saw_platform::programs::attached::waited;
use saw_present::standin_messages::{ran_without_settings_saw_cannot_check, ran_without_the_settings, trust_command};

use super::decisions::{attended, output_is_terminal};
use super::environment;
use super::found_programs::real_saw;
use super::local_destinations::reaching_only_kept_repositories;

const CANNOT_BE_CHECKED: &str = "cannot be checked: ";
const CANNOT_BE_PINNED: &str = "the folder this command starts in cannot be held while saw checks it";

/// Decide how to run a git command directly with the real git, asking a person at a terminal once
/// about settings saw was not told to keep. Gives why saw cannot vouch for running it directly.
pub fn run_with_for(real: &Path, args: &[String]) -> Result<RunWith, String> {
    let typed = env::current_dir().map_err(|error| format!("the current folder cannot be read: {error}"))?;
    let environ = environment();
    let (left, _taken) = take_environment(&environ);
    let reads = || Reads::new(&left).running(real);
    let line = expanded_line(&reads(), &typed, args, &environ);
    let Some(place) = Place::of(&typed, &line) else {
        let (run_with, kept) = judged_in(&reads, &typed, &line, &environ, &left)?;
        return if kept { Err(CANNOT_BE_PINNED.to_string()) } else { Ok(RunWith { line: Some(line), ..run_with }) };
    };
    let (mut run_with, _) = judged_in(&reads, &place.folder, &place.args, &environ, &left)?;
    run_with.pin = Some(place.pinned(std::mem::take(&mut run_with.judgement)));
    Ok(run_with)
}

/// Decide how to run a git command started in a folder, and tell whether it runs settings the operator kept.
fn judged_in(reads: &dyn Fn() -> Reads, folder: &Path, args: &[String], environ: &Environment, unlocated: &Environment) -> Result<(RunWith, bool), String> {
    let (run_with, kept) = for_the_repository_it_acts_on(reads, folder, args, environ)?;
    Ok((reaching_only_kept_repositories(run_with, reads, folder, args, environ, unlocated), kept))
}

/// Decide how to run a git command for the settings of the repository it acts on, and tell whether they run kept.
fn for_the_repository_it_acts_on(reads: &dyn Fn() -> Reads, folder: &Path, args: &[String], environ: &Environment) -> Result<(RunWith, bool), String> {
    if let Some(judged) = starts_no_program_in(&reads(), folder, args, environ) {
        return Ok((as_typed_on(judged), false));
    }
    match fingerprint_pinned(&reads(), folder, args, environ) {
        Ok(None) => return Ok((as_typed_on(Judgement::NoRepository), false)),
        Ok(Some((found, judged))) if found.is_empty() => return Ok((as_typed_on(Judgement::Repository(judged)), false)),
        Ok(Some((found, judged))) => {
            let digest = found.digest();
            let recorded = recorded_for(environ, &found.repository);
            let kept = found.covers_the_hooks_git_runs && recorded.keeps(&digest);
            if kept || kept_when_asked(&found, &digest, &recorded, &folder_notice(&found, folder), environ) {
                return Ok((as_typed_on(Judgement::Repository(judged)), true));
            }
        }
        Err(why) => {
            let guarded = guard_by(&reads(), folder, args, environ);
            if guarded.is_ok() {
                let repository = repository_of(&reads(), folder, args, environ);
                let in_person = attended() && output_is_terminal();
                tell_once(ran_without_settings_saw_cannot_check(), repository.as_deref(), &format!("{CANNOT_BE_CHECKED}{why}"), in_person, environ);
            }
            return guarded.map(|run_with| (run_with, false));
        }
    }
    guard_by(&reads(), folder, args, environ).map(|run_with| (run_with, false))
}

/// Run a command as typed on the repository the judgement read.
fn as_typed_on(judgement: Judgement) -> RunWith {
    RunWith { judgement, ..RunWith::default() }
}

/// Name what the settings of the repository a command acts on start, and the command that keeps them:
/// plain inside its folder, else naming it.
fn folder_notice(found: &Fingerprint, folder: &Path) -> String {
    let inside = fs::canonicalize(folder).ok().is_some_and(|here| here.starts_with(&found.folder));
    let named_folder = (!inside).then(|| found.folder.to_string_lossy().into_owned());
    ran_without_the_settings(&found.named(), &trust_command(named_folder.as_deref()))
}

/// Ask a person at a terminal, through `saw govern trust`, about settings whose hooks git runs and no
/// one answered no to, or tell a notice, once per fingerprint unasked. Tell whether they are kept.
pub(super) fn kept_when_asked(found: &Fingerprint, digest: &str, recorded: &Recorded, notice: &str, environ: &Environment) -> bool {
    let in_person = attended() && output_is_terminal();
    let Some(saw) = real_saw().filter(|_| found.covers_the_hooks_git_runs && !recorded.declined(digest) && in_person) else {
        tell_once(notice, Some(found.repository.as_path()), digest, in_person, environ);
        return false;
    };
    let asked = waited(&saw, &[OsString::from("govern"), "trust".into(), "--repo".into(), found.folder.clone().into()], &["SAW_GOVERN_DECISION"]);
    asked.is_ok_and(|code| code == Some(0)) && recorded_for(environ, &found.repository).keeps(digest)
}

/// Write a notice, to a terminal no person is asked at only once a day for a repository and digest,
/// each such tell recorded.
pub(super) fn tell_once(notice: &str, repository: Option<&Path>, digest: &str, in_person: bool, environ: &Environment) {
    let recorded = repository.filter(|_| !in_person && io::stderr().is_terminal());
    if recorded.is_some_and(|repository| recorded_for(environ, repository).told(digest)) {
        return;
    }
    let written = writeln!(io::stderr(), "{notice}").and_then(|()| io::stderr().flush()).is_ok();
    if let Some(repository) = recorded.filter(|_| written) {
        record_told(environ, repository, digest);
    }
}

/// Record that a terminal not asked was told about these settings.
fn record_told(environ: &Environment, repository: &Path, digest: &str) {
    if let Ok(no_hooks) = no_hooks_folder(environ) {
        kept_settings::record_told(&SawEnvironment::from_process(), &no_hooks, repository, digest);
    }
}

/// Read what the kept-settings record holds for a repository.
pub(super) fn recorded_for(environ: &Environment, repository: &Path) -> Recorded {
    match no_hooks_folder(environ) {
        Ok(no_hooks) => kept_settings::read(&SawEnvironment::from_process(), &no_hooks, repository),
        Err(_) => Recorded::default(),
    }
}
