//! The matchers the engine's probes examine with: every matcher that needs no advisory store, with
//! stand-ins for the analyses main's tests stand in for too.

use saw_detect::matchers::Matcher;
use saw_detect::matchers::config_secret::ConfigSecretMatcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::destructive::{DestructiveMatcher, WipeVerdict};
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::git_exec_surface::{GitExecSurfaceMatcher, SawsOwnHooks};
use saw_detect::matchers::heuristic::HeuristicMatcher;
use saw_detect::matchers::npm_manifest::NpmManifestMatcher;
use saw_detect::matchers::obfuscation::ObfuscationMatcher;
use saw_detect::matchers::structural::StructuralMatcher;
use saw_detect::matchers::symlink::SymlinkMatcher;
use saw_detect::matchers::task_package_script::TaskPackageScriptMatcher;
use saw_detect::matchers::workflow::WorkflowMatcher;
use saw_detect::signatures::Signature;
use saw_engine::examiner::matchers::MatcherSet;

fn stand_in_wipe(text: &str) -> Option<WipeVerdict> {
    if text.contains("WIPE-SECURE") {
        return Some(WipeVerdict { secure: true, reason: "stand-in secure wipe".to_string() });
    }
    text.contains("WIPE").then(|| WipeVerdict { secure: false, reason: "stand-in wipe".to_string() })
}

fn stand_in_analysis(text: &str, ext: &str, constructs_only: bool) -> Option<String> {
    let constructs_only = if constructs_only { "True" } else { "False" };
    text.contains("PACKED").then(|| format!("stand-in packed {ext} constructs_only={constructs_only}"))
}

fn stand_in_dependency_cache(resolved: &str) -> bool {
    resolved.split('/').any(|part| part == "dependency-cache")
}

fn stand_in_saws_own_hooks() -> SawsOwnHooks {
    SawsOwnHooks {
        claims_to_be_saws: Box::new(|text| text.contains("STAND-IN SAW HOOK")),
        is_exactly_saws: Box::new(|text| text.contains("STAND-IN UNALTERED")),
    }
}

/// Build the matchers. Takes every signature. Returns them.
pub fn matchers(every: &[Signature]) -> MatcherSet {
    let corroborators = || Corroborators::new(Box::new(|_| false));
    let built: Vec<Box<dyn Matcher>> = vec![
        Box::new(ContentMatcher::new(corroborators())),
        Box::new(FilenameMatcher),
        Box::new(StructuralMatcher::new(corroborators(), every.to_vec())),
        Box::new(HeuristicMatcher::new(Box::new(stand_in_analysis), corroborators(), every.to_vec())),
        Box::new(ObfuscationMatcher::new(Box::new(stand_in_analysis), corroborators(), every.to_vec())),
        Box::new(DestructiveMatcher::new(Box::new(stand_in_wipe), false)),
        Box::new(NpmManifestMatcher),
        Box::new(WorkflowMatcher),
        Box::new(SymlinkMatcher::new(Box::new(stand_in_dependency_cache))),
        Box::new(TaskPackageScriptMatcher::new(corroborators(), every.to_vec())),
        Box::new(ConfigSecretMatcher),
        Box::new(GitExecSurfaceMatcher::new(corroborators(), every.to_vec(), stand_in_saws_own_hooks(), Box::new(stand_in_analysis))),
    ];
    MatcherSet::new(built)
}
