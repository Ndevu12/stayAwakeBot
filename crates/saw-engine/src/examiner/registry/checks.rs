//! The checks the matchers are built with: whether code runs beyond decoding, whether a hook script
//! is saw's own, and whether a path lies in a package manager's install cache.

use saw_detect::matchers::content::Corroborators;
use saw_detect::matchers::git_exec_surface::SawsOwnHooks;
use saw_detect::matchers::symlink::InDependencyCache;
use saw_detect::obfuscation::exec_sink::has_exec_sink_beyond_decoding;
use saw_git::hook_scripts::{claims_to_be_saws, is_exactly_saws};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::patterns::PatternError;

/// Build the corroborators over the check of whether code runs beyond decoding it. Returns them.
pub(super) fn corroborators() -> Corroborators {
    Corroborators::new(Box::new(runs_code_beyond_decoding))
}

/// Tell whether text runs code beyond decoding it, each lone surrogate read as U+FFFD. Takes the
/// text. Returns the answer, or why a search stopped.
fn runs_code_beyond_decoding(text: SurrogateStr<'_>) -> Result<bool, PatternError> {
    match text.as_str() {
        Some(text) => has_exec_sink_beyond_decoding(text),
        None => has_exec_sink_beyond_decoding(&text.to_text().with_surrogates_replaced()),
    }
}

/// Build the checks that tell saw's own hook scripts. Returns them.
pub(super) fn saws_own_hooks() -> SawsOwnHooks {
    SawsOwnHooks { claims_to_be_saws: Box::new(claims_to_be_saws), is_exactly_saws: Box::new(is_exactly_saws) }
}

/// Build the check of whether a resolved path lies in a package manager's install cache. Takes the
/// environment saw runs in. Returns the check.
#[cfg(unix)]
pub(super) fn in_dependency_cache(environment: &Environment) -> InDependencyCache {
    use saw_detect::dependencies::installed::layout;
    let environment = environment.clone();
    Box::new(move |resolved| {
        let variable = |name: &str| environment.get(name).map(std::ffi::OsString::from);
        layout::in_dependency_cache(std::path::Path::new(resolved), &variable, Some(&environment.home()))
    })
}

/// Build the check of whether a resolved path lies in a package manager's install cache, on a system
/// where this build reads no install cache: every path is outside one. Takes the environment saw
/// runs in. Returns the check.
#[cfg(windows)]
pub(super) fn in_dependency_cache(_environment: &Environment) -> InDependencyCache {
    Box::new(|_resolved| false)
}
