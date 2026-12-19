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
use saw_git::folder_guard::{fingerprint, guard_by, no_hooks_folder, starts_no_program, Environment, Fingerprint, RunWith};
use saw_platform::env::Environment as SawEnvironment;
use saw_platform::programs::attached::waited;
use saw_present::standin_messages::{ran_without_the_settings, trust_command};

use super::decisions::{attended, output_is_terminal};
use super::environment;
use super::found_programs::real_saw;

/// Decide how to run a git command directly with the real git, asking a person at a terminal once
/// about settings saw was not told to keep. Gives why saw cannot vouch for running it directly.
pub fn run_with_for(real: &Path, args: &[String]) -> Result<RunWith, String> {
    let folder = env::current_dir().map_err(|error| format!("the current folder cannot be read: {error}"))?;
    let environ = environment();
    let (left, _taken) = take_environment(&environ);
    let reads = || Reads::new(&left).running(real);
    if starts_no_program(&reads(), &folder, args, &environ) {
        return Ok(RunWith::default());
    }
    match fingerprint(&reads(), &folder, args, &environ) {
        Ok(None) => return Ok(RunWith::default()),
        Ok(Some(found)) if found.is_empty() => return Ok(RunWith::default()),
        Ok(Some(found)) => {
            let digest = found.digest();
            let recorded = recorded_for(&environ, &found.repository);
            let kept = found.covers_the_hooks_git_runs && recorded.keeps(&digest);
            if kept || kept_when_asked(&found, &digest, &recorded, &folder, &environ) {
                return Ok(RunWith::default());
            }
        }
        Err(_) => {}
    }
    guard_by(&reads(), &folder, args, &environ)
}

/// Ask a person at a terminal, through `saw govern trust`, about settings whose hooks git runs and no
/// one answered no to, or say how to keep them, once per fingerprint unasked. Tell whether they are kept.
fn kept_when_asked(found: &Fingerprint, digest: &str, recorded: &Recorded, folder: &Path, environ: &Environment) -> bool {
    let inside = fs::canonicalize(folder).ok().is_some_and(|here| here.starts_with(&found.folder));
    let named_folder = (!inside).then(|| found.folder.to_string_lossy().into_owned());
    let in_person = attended() && output_is_terminal();
    let Some(saw) = real_saw().filter(|_| found.covers_the_hooks_git_runs && !recorded.declined(digest) && in_person) else {
        let errors_at_a_terminal = io::stderr().is_terminal();
        let told_before = !in_person && errors_at_a_terminal && recorded.told(digest);
        if told_before {
            return false;
        }
        let notice = ran_without_the_settings(&found.named(), &trust_command(named_folder.as_deref()));
        let written = writeln!(io::stderr(), "{notice}").and_then(|()| io::stderr().flush()).is_ok();
        if !in_person && errors_at_a_terminal && written {
            record_told(environ, &found.repository, digest);
        }
        return false;
    };
    let asked = waited(&saw, &[OsString::from("govern"), "trust".into(), "--repo".into(), found.folder.clone().into()], &["SAW_GOVERN_DECISION"]);
    asked.is_ok_and(|code| code == Some(0)) && recorded_for(environ, &found.repository).keeps(digest)
}

/// Record that a terminal not asked was told about these settings.
fn record_told(environ: &Environment, repository: &Path, digest: &str) {
    if let Ok(no_hooks) = no_hooks_folder(environ) {
        kept_settings::record_told(&SawEnvironment::from_process(), &no_hooks, repository, digest);
    }
}

/// Read what the kept-settings record holds for a repository.
fn recorded_for(environ: &Environment, repository: &Path) -> Recorded {
    match no_hooks_folder(environ) {
        Ok(no_hooks) => kept_settings::read(&SawEnvironment::from_process(), &no_hooks, repository),
        Err(_) => Recorded::default(),
    }
}
