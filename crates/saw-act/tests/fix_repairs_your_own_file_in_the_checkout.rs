//! `saw fix` takes a loader out of a file of your own in the checkout with the proof it uses on the branch.
#![cfg(unix)]

#[path = "../../saw-git/tests/support/mod.rs"]
mod support;

#[path = "support/amend_repository.rs"]
mod amend_repository;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use amend_repository::loader_line;
use saw_act::fix::{DependencyChooser, EngineReads, FixEngine, FixParts, clean_operator_checkout};
use saw_act::remediation::live::{CheckoutChoices, CheckoutResult};
use saw_engine::examiner::checkout::kept_copies::proven;
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::ScanSession;
use saw_git::repository_queries::RepositoryQueries;
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const FILE: &str = "app.config.js";
const OWN: &str = "export default { plugins: {} };\n";
const MINE: &str = "export const mine = 1;\n";

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }
    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }
    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

/// Your config with a loader after a long run of spaces at the end of its line.
fn infected() -> String {
    format!("{}{}{}\n", OWN.trim_end(), " ".repeat(20), loader_line())
}

fn run(isolated: &Isolated, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(isolated.sandbox().env().os_variables(), repo, args, &[])
}

/// A repository in the sandbox with one commit for each version of the file.
fn repository(isolated: &Isolated, versions: &[&str]) -> PathBuf {
    let repo = isolated.folder("repo").unwrap();
    run(isolated, &repo, &["init", "-q", "-b", "main"]);
    for version in versions {
        isolated.file(&format!("repo/{FILE}"), version.as_bytes()).unwrap();
        run(isolated, &repo, &["add", "-A"]);
        run(isolated, &repo, &["-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@t.test", "commit", "-q", "-m", "a version"]);
    }
    repo
}

/// Clear the repository's checkout as `saw fix` does, offline, under a configuration.
fn cleared_under(isolated: &Isolated, repo: &Path, configuration: &str) -> CheckoutResult {
    let config = isolated.file("saw.yml", configuration.as_bytes()).unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let engine = FixEngine::open(&session, &policy).unwrap();
    let (scan, options, chooser) = (session.local_run(&policy, false), policy.options(), DependencyChooser::default());
    let settings = engine.settings.taker(session.git(), 2_000_000);
    let parts = FixParts {
        git: session.git(),
        scratch: session.scratch(),
        reads: &EngineReads { run: &scan },
        judge: &engine.judge,
        markers: &engine.markers,
        fingerprints: &engine.fingerprints,
        exclude_dirs: &options.exclude_dirs,
        keep: &[],
        max_file_bytes: 2_000_000,
        environment: isolated.sandbox().env(),
        stamp: "2026-01-02-030405",
        settings: &settings,
        chooser: &chooser,
        resolver: None,
        proven_copies: &|root| proven(&RepositoryQueries::new(session.git(), None, root), root),
        cloned_by_saw: false,
    };
    clean_operator_checkout(&parts, repo, &CheckoutChoices::default())
}

fn cleared(isolated: &Isolated, repo: &Path) -> CheckoutResult {
    cleared_under(isolated, repo, "{}\n")
}

fn named(result: &CheckoutResult) -> Vec<String> {
    result.still_in().iter().map(SurrogateText::with_surrogates_replaced).collect()
}

#[test]
fn a_loader_your_last_commit_holds_is_taken_out_of_your_checkout() {
    let isolated = Isolated::new("fix-checkout-committed-loader").unwrap();
    let repo = repository(&isolated, &[OWN, &infected()]);
    let result = cleared(&isolated, &repo);
    assert_eq!(fs::read_to_string(repo.join(FILE)).unwrap(), OWN, "{:?}", named(&result));
    assert!(result.still_in().is_empty() && result.removed.stripped.contains(&SurrogateText::from(FILE)), "{:?}", result.removed);
}

#[test]
fn a_loader_only_in_your_checkout_is_taken_out_when_your_last_commit_is_clean() {
    let isolated = Isolated::new("fix-checkout-uncommitted-loader").unwrap();
    let repo = repository(&isolated, &[OWN]);
    isolated.file(&format!("repo/{FILE}"), infected().as_bytes()).unwrap();
    let result = cleared(&isolated, &repo);
    assert_eq!(fs::read_to_string(repo.join(FILE)).unwrap(), OWN, "{:?}", named(&result));
    assert!(result.still_in().is_empty(), "{:?}", named(&result));
}

#[test]
fn a_line_of_your_own_after_the_loader_stays_and_only_the_loader_goes() {
    let isolated = Isolated::new("fix-checkout-own-line-kept").unwrap();
    let repo = repository(&isolated, &[OWN, &infected()]);
    isolated.file(&format!("repo/{FILE}"), format!("{}{MINE}", infected()).as_bytes()).unwrap();
    let result = cleared(&isolated, &repo);
    assert_eq!(fs::read_to_string(repo.join(FILE)).unwrap(), format!("{OWN}{MINE}"), "{:?}", named(&result));
    assert!(result.still_in().is_empty(), "{:?}", named(&result));
}

#[test]
fn a_file_with_a_second_name_is_not_written_and_is_named() {
    let isolated = Isolated::new("fix-checkout-hard-link").unwrap();
    let repo = repository(&isolated, &[OWN, &infected()]);
    fs::hard_link(repo.join(FILE), isolated.root().join("second-name.js")).unwrap();
    let result = cleared(&isolated, &repo);
    assert_eq!(fs::read_to_string(repo.join(FILE)).unwrap(), infected());
    assert_eq!(named(&result), [FILE]);
}

#[test]
fn a_file_reached_through_a_link_is_not_written() {
    let isolated = Isolated::new("fix-checkout-linked-file").unwrap();
    let repo = repository(&isolated, &[OWN]);
    let outside = isolated.file("outside/app.config.js", infected().as_bytes()).unwrap();
    fs::remove_file(repo.join(FILE)).unwrap();
    std::os::unix::fs::symlink(&outside, repo.join(FILE)).unwrap();
    let result = cleared(&isolated, &repo);
    assert_eq!(fs::read_to_string(&outside).unwrap(), infected());
    assert!(!result.complete(), "{:?}", result);
}
