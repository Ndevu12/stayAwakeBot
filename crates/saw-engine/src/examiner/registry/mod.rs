//! Every matcher saw examines with, each built with the real checks it needs, as main's registry
//! holds them.

mod advisory_stores;
mod checks;

use std::path::PathBuf;
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::matchers::Matcher;
use saw_detect::matchers::config_secret::ConfigSecretMatcher;
use saw_detect::matchers::content::ContentMatcher;
use saw_detect::matchers::credential_shape::CredentialShapeMatcher;
use saw_detect::matchers::dependency_audit::{DependencyAuditMatcher, ExternalAuditors, NoExternalAuditors};
use saw_detect::matchers::destructive::DestructiveMatcher;
use saw_detect::matchers::remote_loader::RemoteLoaderMatcher;
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::dockerfile::DockerfileMatcher;
use saw_detect::matchers::known_file::KnownFileMatcher;
use saw_detect::matchers::kubernetes::KubernetesMatcher;
use saw_detect::matchers::compose::ComposeMatcher;
use saw_detect::matchers::git_exec_surface::GitExecSurfaceMatcher;
use saw_detect::matchers::git_history::GitHistoryMatcher;
use saw_detect::matchers::heuristic::HeuristicMatcher;
use saw_detect::matchers::logged_credential::LoggedCredentialMatcher;
use saw_detect::matchers::npm_manifest::NpmManifestMatcher;
use saw_detect::matchers::obfuscation::ObfuscationMatcher;
use saw_detect::matchers::structural::StructuralMatcher;
use saw_detect::matchers::symlink::SymlinkMatcher;
use saw_detect::matchers::task_package_script::TaskPackageScriptMatcher;
use saw_detect::matchers::workflow::WorkflowMatcher;
use saw_detect::obfuscation::{analyze_delta, analyze_file};
use saw_detect::signatures::Signature;
use saw_detect::taint::{detect_destructive, detect_remote_loader};
use saw_git::merge::Limits;
use saw_platform::env::Environment;

use super::matchers::MatcherSet;
use advisory_stores::AdvisoryDatabase;
use checks::in_dependency_cache;

pub use checks::{corroborators, saws_own_hooks};

/// What the matchers are built with.
pub struct MatcherInputs<'a> {
    /// Every signature the policy loaded.
    pub every_signature: &'a [Signature],
    /// The environment saw runs in.
    pub environment: &'a Environment,
    /// The folder of the advisory database.
    pub advisories: PathBuf,
    /// The moment the database's age is counted to.
    pub now: Now,
    /// Where each warning about reading the database goes.
    pub warn: Rc<dyn Fn(&str)>,
}

/// Build every matcher from what they are built with, the advisory database loaded once for all of
/// them and no external auditor run.
pub fn every_matcher(inputs: &MatcherInputs<'_>) -> MatcherSet {
    every_matcher_with_auditors(inputs, Box::new(NoExternalAuditors))
}

/// Build every matcher from what they are built with and the external auditors `-x/--external`
/// runs, the advisory database loaded once for all of them.
pub fn every_matcher_with_auditors(inputs: &MatcherInputs<'_>, external: Box<dyn ExternalAuditors>) -> MatcherSet {
    let every = || inputs.every_signature.to_vec();
    let database = AdvisoryDatabase::new(inputs.advisories.clone(), inputs.now, Rc::clone(&inputs.warn));
    let home = inputs.environment.home();
    let built: Vec<Box<dyn Matcher>> = vec![
        Box::new(ContentMatcher::new(corroborators())),
        Box::new(FilenameMatcher),
        Box::new(StructuralMatcher::new(corroborators(), every())),
        Box::new(HeuristicMatcher::new(Box::new(analyze_file), corroborators(), every())),
        Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators(), every(), Limits::default())),
        Box::new(ObfuscationMatcher::new(Box::new(analyze_file), corroborators(), every())),
        Box::new(DestructiveMatcher::new(Box::new(detect_destructive), inputs.environment.is_ephemeral_runner())),
        Box::new(RemoteLoaderMatcher::new(Box::new(detect_remote_loader))),
        Box::new(NpmManifestMatcher),
        Box::new(WorkflowMatcher),
        Box::new(DependencyAuditMatcher::new(database.stores()).with_external_auditors(external)),
        installed_package_audit(every(), &database, &home),
        Box::new(SymlinkMatcher::new(in_dependency_cache(inputs.environment))),
        Box::new(GitExecSurfaceMatcher::new(corroborators(), every(), saws_own_hooks(), Box::new(analyze_file))),
        Box::new(TaskPackageScriptMatcher::new(corroborators(), every())),
        Box::new(ConfigSecretMatcher),
        Box::new(CredentialShapeMatcher),
        Box::new(LoggedCredentialMatcher),
        Box::new(KnownFileMatcher),
        Box::new(DockerfileMatcher),
        Box::new(KubernetesMatcher),
        Box::new(ComposeMatcher),
    ];
    MatcherSet::new(built)
}

/// Build the audit of installed packages. Takes every signature, the advisory database and the home
/// folder a path under it is shown from. Returns the matcher.
fn installed_package_audit(every: Vec<Signature>, database: &AdvisoryDatabase, home: &std::path::Path) -> Box<dyn Matcher> {
    use saw_detect::matchers::installed_package_audit::InstalledPackageAuditMatcher;
    Box::new(InstalledPackageAuditMatcher::new(corroborators(), every, database.stores(), saw_platform::files::path_text(home)))
}
