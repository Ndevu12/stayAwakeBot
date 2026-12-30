//! The audit's checks on this machine, each given the real places, programs and records it reads.

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_detect::signatures::Signatures;
use saw_git::Git;
use saw_platform::credential_stores::{system_asker, SystemCredentialStores};
use saw_platform::env::Environment;
use saw_platform::host_denial::held_by_us;
use saw_platform::network::Fetch;
use saw_platform::processes::snapshot;
use saw_platform::programs::{Runner, SystemAsker};

use super::content_judges::{ContentJudgesHere, GlobalTree};
use super::AuditCheck;
use crate::host::agents::{check_agents, installed, KNOWN_AGENTS};
use crate::host::app_bundle::check_app_bundles;
use crate::host::app_bundle::marker_scan::FolderVerdict;
use crate::host::app_bundle::roots::BundleBases;
use crate::host::app_bundle::seal::check_app_seals;
use crate::host::autorun::on_this_host::{check_autorun_on_this_host, SawsRecords};
use crate::host::autorun::surface::git_hooks::SawHooks;
use crate::host::autorun::surface::user_persistence_dirs;
use crate::host::coverage::check_persistence_coverage;
use crate::host::coverage::locations::CertifiedPlaces;
use crate::host::credentials::{check_credentials, keychain_predicate, CredentialHost, HostSystem};
use crate::host::editor::check_editors;
use crate::host::editors;
use crate::host::global_install_tree::{check_global_install_tree, global_module_roots};
use crate::host::host_artifacts::{check_host_artifacts, HostFacts};
use crate::host::live_code::LiveCodeFinder;
use crate::host::live_processes::check_live_processes;
use crate::host::models::HygieneIssue;
use crate::host::mechanism::git_config::{check_git_config_execution, git_config_predicate, global_git_config_paths, global_settings, list_global_settings};
use crate::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use crate::host::mechanism::shell_profile::{check_shell_profile, shell_startup_locations};
use crate::host::mechanism::ssh_keys::check_ssh_authorized_keys;
use crate::host::os_service::{check_persistence, ServiceFolders};
use crate::host::outcome::CheckStopped;
use crate::host::remote::check_branch_protection;
use crate::host::runner::{check_runner_persistence, read_listing, runner_dir_candidates, services_predicate, user_runner_dirs};
use crate::host::saws_records::{hook_folders, seeded_repositories, SawsRecordsHere};
use crate::host::verify_folder::FolderVerifier;
use crate::host::watch_on_this_machine::WatchOnThisMachine;
use crate::host::watching::check_self_check;

/// How long the code seal of one application is given.
const SEAL_TIME_LIMIT: Duration = Duration::from_secs(120);

/// The repository whose branch protection `--repo` asks for, and how GitHub is read.
pub struct BranchToCheck<'a> {
    pub slug: Option<&'a str>,
    pub token: Option<&'a str>,
    pub branch: &'a str,
    pub fetch: Fetch<'a>,
}

/// What the audit reads this machine with.
pub struct HostAudit<'a> {
    pub env: &'a Environment,
    pub working_folder: PathBuf,
    pub git: &'a Git,
    /// The command saw runs as.
    pub own_program: Vec<String>,
    /// Asks the service manager whether the watcher runs.
    pub runner: &'a dyn Runner,
    /// The time now, in seconds.
    pub clock: &'a dyn Fn() -> f64,
    /// The signatures of the run's policy, which the live code and the global install tree are
    /// matched against.
    pub signatures: &'a Signatures,
    /// The advisory database's stores for the global install tree.
    pub global_tree: &'a GlobalTree,
    /// The content check `--verify` asks, none without it.
    pub verifier: Option<&'a FolderVerifier<'a>>,
    pub branch: BranchToCheck<'a>,
}

impl<'a> HostAudit<'a> {
    /// List every check of the audit in the order it runs: running processes first: the only
    /// evidence that can leave mid-run.
    pub fn checks(&'a self) -> Vec<AuditCheck<'a>> {
        let check = |label: &'static str, work: Box<dyn FnOnce() -> Result<_, CheckStopped> + 'a>| AuditCheck { label, work, precondition: None };
        let mut checks = vec![
            check("running processes", Box::new(|| self.running_processes())),
            self.cached_credentials(),
            check("editor settings", Box::new(|| check_editors(&editors::installed(None, self.env)))),
            check("agent permissions", Box::new(|| check_agents(&installed(KNOWN_AGENTS, &self.env.home())))),
            check("self-check", Box::new(|| check_self_check(&WatchOnThisMachine::new(self.env, self.own_program.clone(), self.runner, self.clock)))),
            AuditCheck {
                label: "self-hosted runner",
                work: Box::new(|| Ok(check_runner_persistence(&runner_dir_candidates(&self.env.home()), &read_listing))),
                precondition: Some(Box::new(|| Ok(services_predicate(&read_listing)))),
            },
            check("OS-service persistence", Box::new(|| check_persistence(&ServiceFolders::of_this_host(&self.env.home())))),
            check("persistence surface coverage", Box::new(|| Ok(check_persistence_coverage(&self.certified_places())))),
            check("host drop-files", Box::new(|| Ok(check_host_artifacts(&self.host_facts(), &self.judges(), self.verifier.is_some())))),
            check("application bundles", Box::new(|| self.application_bundles())),
        ];
        if on_macos() {
            checks.push(check("application seals", Box::new(|| Ok(self.application_seals()))));
        }
        checks.extend([
            check("global install tree", Box::new(|| self.global_install_tree())),
            check("SSH authorized_keys", Box::new(|| check_ssh_authorized_keys(&self.env.home()))),
            check("shell startup files", Box::new(|| check_shell_profile(&shell_startup_locations(self.env, on_macos())))),
        ]);
        checks.push(self.git_exec_config());
        checks.push(check("autorun surface", Box::new(|| self.autorun_surface())));
        let BranchToCheck { slug, token, branch, fetch } = &self.branch;
        checks.push(check("branch protection", Box::new(move || Ok(check_branch_protection(*slug, *token, branch, *fetch)))));
        checks
    }

    fn running_processes(&self) -> Result<Vec<HygieneIssue>, CheckStopped> {
        let mut finder = LiveCodeFinder::for_this_host(self.signatures);
        check_live_processes(&snapshot(), |found| finder.find(found))
    }

    fn cached_credentials(&'a self) -> AuditCheck<'a> {
        AuditCheck {
            label: "cached credentials",
            work: Box::new(move || Ok(self.asking_credentials(check_credentials))),
            precondition: Some(Box::new(move || Ok(self.asking_credentials(keychain_predicate)))),
        }
    }

    fn asking_credentials<T>(&self, question: impl FnOnce(&CredentialHost) -> T) -> T {
        let asker = system_asker();
        let stores = SystemCredentialStores::new(&asker);
        let seeded_repositories = seeded_repositories(self.env, self.git);
        question(&CredentialHost { env: self.env, system: HostSystem::current(), stores: &stores, git: self.git, seeded_repositories })
    }

    fn certified_places(&self) -> CertifiedPlaces {
        let home = self.env.home();
        CertifiedPlaces {
            persistence_dirs: user_persistence_dirs(&home),
            runner_dirs: user_runner_dirs(&home),
            shell_rc_locations: shell_startup_locations(self.env, on_macos()),
            git_hook_dirs: hook_folders(self.env, self.git, &mut Vec::new()),
            home,
        }
    }

    fn host_facts(&self) -> HostFacts {
        HostFacts::of_this_host(self.env.clone(), self.working_folder.clone())
    }

    fn judges(&self) -> ContentJudgesHere<'_> {
        ContentJudgesHere { env: self.env, verifier: self.verifier }
    }

    fn application_bundles(&self) -> Result<Vec<HygieneIssue>, CheckStopped> {
        let scanner = |module: &Path| -> Result<FolderVerdict, CheckStopped> { Ok(self.verifier.map(|verifier| verifier.verify(module)).unwrap_or_default()) };
        let held = |location: &Path| held_by_us(location, self.env);
        let global_roots = global_module_roots(&self.host_facts(), &held).map_err(|error| CheckStopped { kind: "Error".to_string(), message: error.to_string() })?;
        let mut bases = BundleBases::of_this_host(self.env);
        bases.npm_clients = global_roots.iter().map(|root| root.join("npm")).collect();
        Ok(check_app_bundles(&bases, self.verifier.is_some().then_some(&scanner as _)))
    }

    fn application_seals(&self) -> Vec<HygieneIssue> {
        check_app_seals(&BundleBases::of_this_host(self.env).bundles, &SystemAsker { timeout: SEAL_TIME_LIMIT })
    }

    fn global_install_tree(&self) -> Result<Vec<HygieneIssue>, CheckStopped> {
        let held = |location: &Path| held_by_us(location, self.env);
        let audit = self.global_tree.audit(self.signatures, &self.env.home());
        check_global_install_tree(&self.host_facts(), &self.global_tree.parts(&*audit, self.signatures, &held))
    }

    fn git_exec_config(&'a self) -> AuditCheck<'a> {
        AuditCheck {
            label: "git exec config",
            work: Box::new(move || {
                let pairs = global_settings(&list_global_settings(self.git));
                check_git_config_execution(&pairs, &self.env.home(), recorded_hook_install(&hook_install_record(self.env)).as_ref())
            }),
            precondition: Some(Box::new(move || Ok(git_config_predicate(&global_git_config_paths(self.env), || list_global_settings(self.git))))),
        }
    }

    fn autorun_surface(&self) -> Result<Vec<HygieneIssue>, CheckStopped> {
        let records = SawsRecordsHere::new(self.env, self.own_program.clone());
        let hook_dirs = |unread: &mut Vec<_>| hook_folders(self.env, self.git, unread);
        let saw_hooks = SawHooks::new(saw_platform::sandbox::stores::Stores::new(self.env).hooks());
        check_autorun_on_this_host(self.env, self.git, &SawsRecords { git_hook_dirs: &hook_dirs, saws_own: &records, saw_hooks: &saw_hooks })
    }
}

/// Tell whether this program was built for macOS, where nushell also reads its support folder.
fn on_macos() -> bool {
    cfg!(target_os = "macos")
}
