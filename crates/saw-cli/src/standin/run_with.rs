//! Decides how to run a git command directly: as typed when the repository's own settings start
//! no program or the operator kept them, else without the settings that start a program.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use saw_domains::govern::fingerprints_read;
use saw_domains::govern::standin_records::StandinRecords;
use saw_domains::govern::kept_settings::{self, Recorded};
use saw_git::command_typing::git_reads::Git as Reads;
use saw_git::command_typing::typed_command::take_environment;
use saw_git::folder_guard::{command_key, fingerprint_read_from, may_reuse, guard_by, no_hooks_folder, starts_no_program, Environment, Fingerprint, RunWith};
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
    let no_hooks = no_hooks_folder(&environ).ok();
    let key = command_key(&folder, args, &environ, real);
    let records = no_hooks.as_ref().map(|no_hooks| StandinRecords::read(&SawEnvironment::from_process(), no_hooks, key.as_deref())).unwrap_or_default();
    match settings_fingerprint(&reads, real, &folder, args, &environ, &records, key.as_deref()) {
        Ok(None) => return Ok(RunWith::default()),
        Ok(Some(found)) if found.is_empty() => return Ok(RunWith::default()),
        Ok(Some(found)) => {
            let digest = found.digest();
            let recorded = records.recorded(&found.repository);
            if recorded.keeps(&digest) || kept_when_asked(&found, &digest, &recorded, &folder, &environ) {
                return Ok(RunWith::default());
            }
        }
        Err(_) => {}
    }
    guard_by(&reads(), &folder, args, &environ)
}

/// Read the fingerprint of the repository's own settings: the one saw recorded when nothing it was
/// read from changed, else read anew and recorded with what it was read from.
fn settings_fingerprint(reads: &dyn Fn() -> Reads, real: &Path, folder: &Path, args: &[String], environ: &Environment, records: &StandinRecords,
                        key: Option<&str>) -> Result<Option<Fingerprint>, String> {
    if let (Some(key), Some((found, read_from))) = (key, records.fingerprint()) {
        if may_reuse(&reads(), folder, args, environ, key, &read_from) {
            return Ok(Some(found));
        }
    }
    let Some((found, read_from)) = fingerprint_read_from(reads, real, folder, args, environ)? else { return Ok(None) };
    if let (Ok(no_hooks), Some(read_from)) = (no_hooks_folder(environ), &read_from) {
        fingerprints_read::remember(&SawEnvironment::from_process(), &no_hooks, &found, read_from);
    }
    Ok(Some(found))
}

/// Ask the person at a terminal, through `saw govern trust`, about settings no one answered no to,
/// or say how to keep them: once per fingerprint to a terminal not asked, else each time. Tell whether
/// the operator kept exactly these settings.
fn kept_when_asked(found: &Fingerprint, digest: &str, recorded: &Recorded, folder: &Path, environ: &Environment) -> bool {
    let inside = fs::canonicalize(folder).ok().is_some_and(|here| here.starts_with(&found.folder));
    let named_folder = (!inside).then(|| found.folder.to_string_lossy().into_owned());
    let in_person = attended() && output_is_terminal();
    let Some(saw) = real_saw().filter(|_| !recorded.declined(digest) && in_person) else {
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
