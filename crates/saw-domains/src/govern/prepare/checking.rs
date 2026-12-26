//! What one `saw govern prepare` run works with: the request, saw's own git and folders, the
//! records it reads and writes, and the scan it opens once it judges an update.

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::Path;
use std::sync::Arc;

use saw_engine::ledger::clean_trees::CleanKey;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, Policy, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_engine::records::Records;
use saw_engine::scan::ScanSession;
use saw_git::command_typing::Environment as Variables;
use saw_git::governed::signing::commit_signing;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Sandbox;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::stores::Stores;
use saw_utils::local_time::{Now, iso_text};

use crate::govern::no_hooks::no_hooks_folder;

use super::super::let_in_records::{LetIn, blobs_let_in, let_in_commit};
use super::super::status::StatusRecords;
use super::answers::Answer;
use super::scan::Scanning;

const CONFIG_NOT_USED: &str = "the check could not use your config";

/// The command line of one run: the folders, the tool and its arguments, the operator's config,
/// the deadline in seconds, the command's own variables, and whether it brings no files.
pub struct PrepareRequest<'a> {
    pub repo: &'a str,
    pub into: &'a str,
    pub tool: &'a str,
    pub args: &'a [String],
    pub config: Option<&'a str>,
    pub deadline: Option<f64>,
    pub command_environment: &'a Variables,
    pub brings_no_files: bool,
}

/// What a run needs from the system: the environment without the command's own variables, the
/// moment it runs at, what starts the auditors, and the words each finding is described in.
pub struct PrepareNeeds<'a> {
    pub environment: &'a Environment,
    pub now: Now,
    pub auditors: Arc<dyn AuditorPrograms>,
    pub describe: &'a dyn Fn(&Finding) -> String,
}

/// One run's request with saw's git, folders and records.
pub struct Checking<'a> {
    pub repo: &'a str,
    pub into: &'a Path,
    pub into_text: &'a str,
    pub tool: &'a str,
    pub args: &'a [String],
    pub command_environment: &'a Variables,
    pub brings_no_files: bool,
    pub git: &'a Git,
    pub scratch: &'a Scratch,
    pub status: &'a StatusRecords<'a>,
    pub describe: &'a dyn Fn(&Finding) -> String,
    records: &'a Records<'a>,
    stores: Stores<'a>,
    policy: Result<Policy, String>,
    request: &'a PrepareRequest<'a>,
    needs: &'a PrepareNeeds<'a>,
}

/// A scan session opened under the operator's policy.
pub struct OpenScan<'a> {
    session: ScanSession,
    checking: &'a Checking<'a>,
    policy: &'a Policy,
}

impl OpenScan<'_> {
    /// Give the scanner of what arrived.
    pub fn scanner(&self) -> Scanning<'_> {
        Scanning { session: &self.session, policy: self.policy, git: self.checking.git, scratch: self.checking.scratch, describe: self.checking.describe }
    }
}

pub const CHECK_DID_NOT_FINISH: &str = "the check could not finish";

/// Build the git a check runs in a sandbox, with saw's lasting empty hooks folder and a neutral
/// folder in the sandbox's scratch, or why it cannot be built.
pub fn checking_git(sandbox: &Sandbox) -> Result<Git, String> {
    let scratch = sandbox.scratch();
    let neutral = scratch.new_dir("git neutral", None).map_err(|_| CHECK_DID_NOT_FINISH.to_string())?.join("dir");
    std::fs::create_dir_all(&neutral).map_err(|_| CHECK_DID_NOT_FINISH.to_string())?;
    let folders = Folders { empty_hooks: no_hooks_folder(sandbox.env())?, neutral };
    Ok(Git::new(folders, sandbox.env().os_variables().clone()))
}

/// Run `work` with one run's checking made from its request and needs.
pub fn with_checking(request: &PrepareRequest<'_>, needs: &PrepareNeeds<'_>, work: impl FnOnce(&Checking<'_>) -> Answer) -> Answer {
    let sandbox = Sandbox::new(needs.environment.clone());
    let scratch = sandbox.scratch();
    let stores = sandbox.stores();
    let git = match checking_git(&sandbox) {
        Ok(git) => git,
        Err(why) => return (vec![saw_model::documents::govern::GovernField::Reason(why)], super::INCOMPLETE),
    };
    let records_folder = stores.records_folder();
    let records = Records::new(&records_folder, &git);
    let status = StatusRecords { records: &records, folder: stores.govern_status() };
    let working_folder = std::env::current_dir().unwrap_or_default();
    let resolution = resolve(&PolicyRequest { named_config: request.config.map(Path::new), installed_with: None, working_folder: &working_folder, acts_on: "the open folder", switches: Switches::default() });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.first().cloned().unwrap_or_else(|| CONFIG_NOT_USED.to_string()));
    let checking = Checking {
        repo: request.repo,
        into: Path::new(request.into),
        into_text: request.into,
        tool: request.tool,
        args: request.args,
        command_environment: request.command_environment,
        brings_no_files: request.brings_no_files,
        git: &git,
        scratch,
        status: &status,
        describe: needs.describe,
        records: &records,
        stores: sandbox.stores(),
        policy,
        request,
        needs,
    };
    work(&checking)
}

impl<'a> Checking<'a> {
    /// Name the policy for the ledger, None when it has no name.
    pub fn fingerprint(&self) -> Option<PolicyFingerprint> {
        let policy = self.policy.as_ref().ok()?;
        BuildIdentity::of_this_build().and_then(|build| policy.fingerprint(&build, &AdvisoryDatabase::in_folder(&self.stores.advisories())))
    }

    /// Read the contents saw let into a repository before.
    pub fn blobs_let_in(&self, root: &Path, policy: Option<&PolicyFingerprint>) -> BTreeSet<LetIn> {
        blobs_let_in(self.records, &self.stores, root, policy)
    }

    /// Name the commit saw last let into a repository.
    pub fn let_in_commit(&self, root: &Path, policy: Option<&PolicyFingerprint>) -> Option<String> {
        let_in_commit(self.records, &self.stores, root, policy)
    }

    /// Name a complete clean scan of a commit under the policy.
    pub fn clean_key(&self, commit: &str, policy: Option<&PolicyFingerprint>) -> Option<String> {
        CleanKey::of(commit, policy).map(|key| key.as_text().to_string())
    }

    /// Make a new id for a recorded check.
    pub fn state_id(&self) -> String {
        let halves = [RandomState::new().hash_one(self.into_text), RandomState::new().hash_one(self.repo)];
        halves.iter().map(|half| format!("{half:016x}")).collect()
    }

    /// Write the moment of this run in the form a scan document dates it with.
    pub fn generated_at(&self) -> String {
        iso_text(&self.needs.now)
    }

    /// Give the `-c` settings a commit made for a folder signs with.
    pub fn signing(&self, folder: &Path) -> Vec<String> {
        commit_signing(self.git, folder)
    }

    /// Open the scan under the operator's policy, or say why it cannot be opened.
    pub fn scanning(&'a self) -> Result<OpenScan<'a>, String> {
        let policy = self.policy.as_ref().map_err(Clone::clone)?;
        let deadline = self.request.deadline.map_or_else(Deadline::none, Deadline::after_seconds);
        let session = ScanSession::open(self.needs.environment.clone(), policy, self.needs.now, deadline, Arc::clone(&self.needs.auditors)).map_err(|_| "the check could not finish".to_string())?;
        Ok(OpenScan { session, checking: self, policy })
    }
}

