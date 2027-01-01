//! The matchers the engine's probes examine with: every matcher that needs no advisory store, with
//! stand-ins for saw's own hooks and the dependency cache, as main's tests stand them in.

use saw_detect::matchers::Matcher;
use saw_detect::matchers::config_secret::ConfigSecretMatcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::credential_shape::CredentialShapeMatcher;
use saw_detect::matchers::destructive::DestructiveMatcher;
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::git_exec_surface::{GitExecSurfaceMatcher, SawsOwnHooks};
use saw_detect::matchers::git_history::{GitHistoryMatcher, Limits};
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
use saw_detect::taint::detect_destructive;
use saw_engine::examiner::matchers::MatcherSet;

fn stand_in_dependency_cache(resolved: &std::path::Path) -> bool {
    resolved.components().any(|part| part.as_os_str() == "dependency-cache")
}

fn stand_in_saws_own_hooks() -> SawsOwnHooks {
    SawsOwnHooks {
        claims_to_be_saws: Box::new(|text| Ok(text.contains("STAND-IN SAW HOOK"))),
        is_exactly_saws: Box::new(|text| Ok(text.contains("STAND-IN UNALTERED"))),
    }
}

/// Build the matchers. Takes every signature. Returns them.
pub fn matchers(every: &[Signature]) -> MatcherSet {
    let corroborators = || Corroborators::new(Box::new(|_| Ok(false)));
    let built: Vec<Box<dyn Matcher>> = vec![
        Box::new(ContentMatcher::new(corroborators())),
        Box::new(FilenameMatcher),
        Box::new(StructuralMatcher::new(corroborators(), every.to_vec())),
        Box::new(HeuristicMatcher::new(Box::new(analyze_file), corroborators(), every.to_vec())),
        Box::new(ObfuscationMatcher::new(Box::new(analyze_file), corroborators(), every.to_vec())),
        Box::new(DestructiveMatcher::new(Box::new(detect_destructive), false)),
        Box::new(NpmManifestMatcher),
        Box::new(WorkflowMatcher),
        Box::new(SymlinkMatcher::new(Box::new(stand_in_dependency_cache))),
        Box::new(TaskPackageScriptMatcher::new(corroborators(), every.to_vec())),
        Box::new(ConfigSecretMatcher),
        Box::new(CredentialShapeMatcher),
        Box::new(LoggedCredentialMatcher),
        Box::new(GitExecSurfaceMatcher::new(corroborators(), every.to_vec(), stand_in_saws_own_hooks(), Box::new(analyze_file))),
        Box::new(GitHistoryMatcher::new(Box::new(analyze_delta), corroborators(), every.to_vec(), Limits::default())),
    ];
    MatcherSet::new(built)
}
