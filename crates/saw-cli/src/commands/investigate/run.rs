//! Runs `saw investigate`: the policy, the evidence collected or read, the analysis through the one
//! engine and the report folder, then a line per repository and the full paths written.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_domains::investigate::analyse::{Made, analyse};
use saw_domains::investigate::collect::verify_evidence;
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_model::documents::investigation::{Investigation, RepositoryState};
use saw_model::release::RELEASE;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::write::new_folder;
use saw_present::investigation_output::{repository_lines, write_report_folder};
use saw_utils::local_time::{Now, iso_text, utc_stamp};
use saw_utils::safe_text::without_control_characters;

use super::collecting::{NamedAccounts, collected};
use super::destination::{EVIDENCE_FOLDER, inside_evidence, refusal};
use crate::arguments::Parsed;
use crate::commands::fix::FixRun;

const NOT_ALL_CLEAN: u8 = 1;
const REFUSED: u8 = 2;
const DID_NOT_RUN: u8 = 4;
const INVESTIGATIONS_FOLDER: &str = "saw-investigations";
const GOES_ONLINE: &str = "saw goes online now to copy these accounts' repositories and push logs from GitHub.";
const NAME_AN_ACCOUNT: &str = "Name what to investigate with --org NAME, --user NAME or --repo OWNER/NAME, or an evidence folder with --from EVIDENCE.";
const FROM_NAMES_ITS_ACCOUNTS: &str = "--from reads the accounts and repositories its evidence folder holds: leave out --org, --user and --repo.";
const MICROSECONDS_PER_SECOND: i128 = 1_000_000;
const INVESTIGATION_FOLDER_MODE: u32 = 0o700;
const NAMES_TRIED: usize = 100;

/// Run a `saw investigate` command line, giving the status it ends with.
pub fn run(parsed: &Parsed, needs: &FixRun<'_>) -> u8 {
    let (out, err) = (&mut io::stdout().lock(), &mut io::stderr().lock());
    match investigated(parsed, needs, out, err) {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(err, "saw investigate: the command did not complete. OSError: {error}");
            DID_NOT_RUN
        }
    }
}

fn investigated(parsed: &Parsed, needs: &FixRun<'_>, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let named = NamedAccounts { users: parsed.list("user"), orgs: parsed.list("org"), repositories: parsed.list("repo") };
    if let Some(malformed) = named.malformed_repository() {
        return refused(err, &format!("--repo takes OWNER/NAME, not {malformed}"));
    }
    let from = parsed.path("from");
    match (from, named.is_empty()) {
        (None, true) => return refused(err, NAME_AN_ACCOUNT),
        (Some(_), false) => return refused(err, FROM_NAMES_ITS_ACCOUNTS),
        _ => {}
    }
    let working_folder = std::env::current_dir()?;
    let evidence_from = from.map(|from| working_folder.join(from));
    let output_refused = match parsed.path("output") {
        Some(output) => refusal(&working_folder.join(output), evidence_from.as_deref(), !named.is_empty()),
        None => inside_evidence(&needs.environment.home().join(INVESTIGATIONS_FOLDER).join(folder_stamp(needs.now)), evidence_from.as_deref()),
    };
    if let Some(why) = output_refused {
        return refused(err, &format!("saw investigate: {why}"));
    }
    if from.is_none() {
        writeln!(err, "{GOES_ONLINE}")?;
    }
    let installed_with = recorded_hook_install(&hook_install_record(needs.environment)).and_then(|install| install.config).map(PathBuf::from);
    let resolution = resolve(&PolicyRequest { named_config: parsed.path("config"), installed_with: installed_with.as_deref(), working_folder: &working_folder, acts_on: "the evidence", switches: Switches::default() });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    let Some(policy) = resolution.policy else { return Ok(REFUSED) };
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, Deadline::none(), Arc::clone(&needs.auditors))?;
    let made_at = utc_text(needs.now);
    let output = match parsed.path("output") {
        Some(output) => working_folder.join(output),
        None => new_folder(&needs.environment.home().join(INVESTIGATIONS_FOLDER), &folder_stamp(needs.now), INVESTIGATION_FOLDER_MODE, NAMES_TRIED).map_err(io::Error::other)?,
    };
    let evidence = from.map_or_else(|| output.join(EVIDENCE_FOLDER), |evidence| working_folder.join(evidence));
    let investigating = Investigating { session: &session, policy: &policy, named: &named, evidence: &evidence, output: &output, made_at: &made_at, needs };
    let outcome = reported(&investigating, out, err);
    for reason in session.release() {
        writeln!(err, "saw: left behind {reason}")?;
    }
    outcome
}

/// What one investigation works with: the engine's session and policy, the accounts, the folders and its time.
struct Investigating<'a> {
    session: &'a ScanSession,
    policy: &'a Policy,
    named: &'a NamedAccounts<'a>,
    evidence: &'a Path,
    output: &'a Path,
    made_at: &'a str,
    needs: &'a FixRun<'a>,
}

fn reported(investigating: &Investigating<'_>, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<u8> {
    let Investigating { session, policy, named, evidence, output, made_at, needs } = *investigating;
    if !named.is_empty() {
        if let Err(why) = collected(needs, session, named, evidence, made_at, err)? {
            said(err, &format!("saw investigate: the evidence could not be collected: {why}"))?;
            return Ok(DID_NOT_RUN);
        }
    }
    let verified = match verify_evidence(evidence) {
        Ok(verified) => verified,
        Err(refusal) => return refused(err, &format!("saw investigate: {refusal}. Nothing was analysed.")),
    };
    let made = Made { generated_at: made_at, saw_version: RELEASE, evidence_manifest_sha256: &verified.manifest_sha256 };
    let investigation = match analyse(evidence, session, policy, made) {
        Ok(investigation) => investigation,
        Err(why) => {
            said(err, &format!("saw investigate: the evidence could not be analysed: {why}"))?;
            return Ok(DID_NOT_RUN);
        }
    };
    let report = write_report_folder(output, &investigation)?;
    for line in repository_lines(&investigation) {
        said(out, &line)?;
    }
    writeln!(out, "Report: {}", report.display())?;
    writeln!(out, "Evidence: {}", evidence.display())?;
    writeln!(out, "Evidence manifest SHA-256: {}", verified.manifest_sha256)?;
    Ok(if some_repository_not_clean(&investigation) { NOT_ALL_CLEAN } else { 0 })
}

fn refused(err: &mut dyn Write, line: &str) -> io::Result<u8> {
    said(err, line)?;
    Ok(REFUSED)
}

/// Write a line that may hold text from the evidence or from GitHub, its control characters left out.
pub(super) fn said(to: &mut dyn Write, line: &str) -> io::Result<()> {
    writeln!(to, "{}", without_control_characters(line))
}

fn some_repository_not_clean(investigation: &Investigation) -> bool {
    !investigation.unlisted_accounts.is_empty() || investigation.repositories.iter().any(|repository| !matches!(repository.state, RepositoryState::Clean | RepositoryState::Review))
}

fn utc_text(now: Now) -> String {
    let whole_seconds = now.utc_microseconds - now.utc_microseconds.rem_euclid(MICROSECONDS_PER_SECOND);
    iso_text(&Now { utc_microseconds: whole_seconds, local_offset_seconds: 0 })
}

fn folder_stamp(now: Now) -> String {
    utc_stamp(now.utc_microseconds).replace('T', "-").replace('Z', "")
}
