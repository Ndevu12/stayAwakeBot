//! `saw hook run pre-push`: judges what a push sends on the engine, once per git operation, and
//! prints what main's hook prints about it.

use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::Arc;

use saw_domains::outbound::{EVENT, PushCheck, ThePush, check_push};
use saw_engine::ledger::clean_trees::CleanKey;
use saw_engine::ledger::hook_operations::{git_command, operation_key, outcome_already_found, record_outcome, seconds_now};
use saw_engine::ledger::push_record::PushRecord;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint};
use saw_engine::records::Records;
use saw_engine::scan::ScanSession;
use saw_git::blob_copies::top_level;
use saw_git::holds_a_file::folder_or_its_repository_holds;
use saw_git::pushed::{pushing_repository, read_push_updates, remote_for_url};
use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::head_commit;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::stores::Stores;
use saw_platform::terminal::columns;
use saw_present::push_messages::{Page, checking, not_checked, report};
use saw_ui::live_output::{show_spinner_while, Typewriter};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::home_shown;

use super::kept_outcome::SECONDS_TO_KEEP_AN_OUTCOME;
use super::run_event::{HookRun, folder_named, unnamed_report, words_git_gave};
use super::scan_policy::{HookPolicy, hook_policy};
use crate::arguments::Parsed;
use crate::commands::shared_options::live_output_for;

/// The most characters the report shows of the repository's folder.
const FOLDER_LIMIT: usize = 4096;

/// Read the lines git gives the hook, none from a terminal.
pub(super) fn lines_git_gave() -> io::Result<String> {
    let mut input = io::stdin();
    if input.is_terminal() {
        return Ok(String::new());
    }
    let mut bytes = Vec::new();
    input.read_to_end(&mut bytes)?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

/// Judge a push once per git operation: give the outcome saw's other hook for the same push found
/// moments ago, else check it and record the outcome.
pub(super) fn push_checked(parsed: &Parsed, refs_text: &str, needs: &HookRun<'_>, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let working_folder = std::env::current_dir()?;
    let args = &words_git_gave(parsed);
    let page = Page { colour: needs.colour, width: columns(needs.environment) };
    let HookPolicy { policy, left_out } = hook_policy(parsed, needs.environment, &working_folder, &|file| folder_or_its_repository_holds(&working_folder, file), err)?;
    let Some(policy) = policy else {
        write!(err, "{}", not_checked(&page, args.first().map_or("", String::as_str), ""))?;
        return Ok(2);
    };
    let budget = needs.environment.hook_timeout(Some(EVENT));
    let ending_after = |seconds: f64| if budget > 0.0 { Deadline::after_seconds(budget + seconds) } else { Deadline::none() };
    let deadline = ending_after(0.0);
    let session = ScanSession::open(needs.environment.clone(), &policy, needs.now, deadline, Arc::clone(&needs.auditors))?;
    let git = session.git();
    let stores = session.stores();
    let records_folder = stores.records_folder();
    let git_for_records = git.clone().until(ending_after(SECONDS_TO_KEEP_AN_OUTCOME));
    let records = Records::new(&records_folder, &git_for_records);
    let fingerprint = BuildIdentity::of_this_build().and_then(|build| policy.fingerprint(&build, &AdvisoryDatabase::in_folder(&stores.advisories())));
    let root = top_level(&RepositoryQueries::new(git, None, &working_folder)).and_then(|named| folder_named(&named));
    let head = root.as_deref().and_then(|root| head_commit(&RepositoryQueries::new(git, None, root)));
    let operation = head.zip(git_command()).map(|(head, command)| {
        let commit_and_policy = CleanKey::of(&head, fingerprint.as_ref()).map_or_else(|| format!("{head}:"), |key| key.as_text().to_string());
        operation_key(&commit_and_policy, EVENT, args, refs_text, &command)
    });
    let now = seconds_now();
    let once = root.as_deref().zip(operation.as_deref());
    if let Some(outcome) = once.and_then(|(root, operation)| outcome_already_found(&records, &stores, root, operation, now)) {
        return Ok(outcome);
    }
    if let Some(left_out) = &left_out {
        write!(err, "{}", left_out.said(&unnamed_report(needs)))?;
    }
    let checking = Checking { session: &session, policy: &policy, stores: &stores, records: &records, fingerprint: fingerprint.as_ref(), deadline, live: live_output_for(parsed, needs.environment, needs.error_is_terminal) };
    let status = checking.checked(&working_folder, args, refs_text, &page, err)?;
    if let Some((root, operation)) = once {
        record_outcome(&records, &stores, root, operation, status, now);
    }
    Ok(status)
}

/// What one check of a push runs with.
struct Checking<'c> {
    session: &'c ScanSession,
    policy: &'c saw_engine::policy::Policy,
    stores: &'c Stores<'c>,
    records: &'c Records<'c>,
    fingerprint: Option<&'c PolicyFingerprint>,
    deadline: Deadline,
    live: bool,
}

impl Checking<'_> {
    /// Check what a push sends and write its report, giving 0, 1 for a confirmed worm or 2 for a push not known to be clean.
    fn checked(&self, working_folder: &Path, args: &[String], refs_text: &str, page: &Page, err: &mut (dyn Write + Send)) -> io::Result<u8> {
        let git = self.session.git();
        let remote = args.first().map_or("", String::as_str);
        let Some(repository) = pushing_repository(git, None, working_folder) else {
            Typewriter::new(err, self.live).write(&not_checked(page, remote, ""))?;
            return Ok(2);
        };
        let shown = repository.top.as_deref().unwrap_or(&repository.git_dir).to_string_lossy().into_owned();
        let display = home_shown(&SurrogateText::from(shown.as_str()), &SurrogateText::from(self.session.home().to_string_lossy().as_ref()), FOLDER_LIMIT);
        let Some(updates) = read_push_updates(refs_text) else {
            Typewriter::new(err, self.live).write(&not_checked(page, remote, &display))?;
            return Ok(2);
        };
        if !updates.iter().any(|update| update.publishes()) {
            return Ok(0);
        }
        let named_remote = if !remote.is_empty() && args.get(1).is_none_or(|url| url != remote) {
            Some(remote.to_string())
        } else {
            args.get(1).and_then(|url| remote_for_url(git, None, &repository.git_dir, url))
        };
        let loaded = PushRecord::load(self.records, self.stores.push_record(&repository.common_dir), self.fingerprint);
        let run = self.session.local_run(self.policy, false);
        let check = PushCheck { run: &run, git, git_dir: &repository.git_dir, records: self.records, deadline: self.deadline };
        let push = ThePush { updates: &updates, named_remote: named_remote.as_deref(), remote, display: &display };
        match show_spinner_while(&checking(), err, self.live, || check_push(&check, &push, loaded.record, loaded.problem.is_some())) {
            Some(facts) => {
                Typewriter::new(err, self.live).write(&report(page, &facts))?;
                Ok(facts.status())
            }
            None => {
                Typewriter::new(err, self.live).write(&not_checked(page, remote, &display))?;
                Ok(2)
            }
        }
    }
}
