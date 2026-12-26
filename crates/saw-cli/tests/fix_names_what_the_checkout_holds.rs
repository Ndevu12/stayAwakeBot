//! Tests that a fix names the suspicious findings of the checkout, says which of them the branch has, and leaves their files alone.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::Isolated;
use serde_json::Value as Json;
use support::kept::Home;
use support::loader_sample::{CLEAN_CONFIG, suspected};
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const SETTINGS: &str = ".claude/settings.json";
/// A script under an image's name, which a fix removes.
const DISGUISED: &str = "public/logo.png";
const SCRIPT: &str = "(function () { return 1; })();\n";
const NAMED: &str = ".claude/settings.json  (claude-hook-autorun)";
const ONLY_HERE: &str = "1 suspicious (heuristic) finding is in your checkout and not on 'main'";
const ON_BOTH: &str = "1 suspicious (heuristic) finding on 'main' is in your checkout too";

/// Give a home for one test, in a sandbox of its own.
fn home(name: &str) -> Home {
    Home::new(Isolated::new(name).unwrap())
}

/// The settings of a hook that starts a file the folder does not have.
fn hook_starting(file: &str) -> String {
    format!(r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":"node ./{file}"}}]}}]}}}}"#)
}

/// Write a file of a repository, its folders made.
fn write(repo: &Path, name: &str, text: &str) {
    let path = repo.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Write a file of a repository and commit it.
fn commit(home: &Home, repo: &Path, name: &str, text: &str) {
    write(repo, name, text);
    home.real(repo, &["add", "-A", "-f"]);
    home.real(repo, &["commit", "-q", "-m", "a file"]);
}

/// A repository whose submodule `vendor/lib` holds a suspicious hook.
fn repository_with_a_hook_in_its_submodule(home: &Home) -> PathBuf {
    let library = home.repository("library");
    commit(home, &library, SETTINGS, &hook_starting("x.js"));
    let repo = home.repository("project");
    home.real(&repo, &["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", library.to_str().unwrap(), "vendor/lib"]);
    home.real(&repo, &["commit", "-q", "-m", "library"]);
    repo
}

/// Run saw in a folder, giving what it printed and what it said.
fn saw(home: &Home, folder: &Path, args: &[&str]) -> (String, String) {
    let done = run_in(Path::new(SAW), args, folder, &home.variables());
    (String::from_utf8_lossy(&done.stdout).into_owned(), done.said())
}

/// Give what `saw fix` says in a repository.
fn fixed(home: &Home, repo: &Path) -> String {
    saw(home, repo, &["fix", "."]).1
}

/// Give the lines `saw fix --json` leaves for review in a repository.
fn left_for_review(home: &Home, repo: &Path) -> Vec<String> {
    let document: Json = serde_json::from_str(&saw(home, repo, &["fix", "--json", "."]).0).unwrap();
    document["results"][0]["needs_review"].as_array().unwrap().iter().map(|line| line.as_str().unwrap().to_string()).collect()
}

/// Require that no line calls the branch or the checkout clean of everything.
fn says_nothing_is_clean(said: &str) {
    assert!(!said.contains("already clean") && !said.contains("your checkout is clean"), "{said}");
}

/// Require that the text and the JSON name this finding once, with this sentence.
fn names_once(home: &Home, repo: &Path, sentence: &str, finding: &str) {
    let (said, review) = (fixed(home, repo), left_for_review(home, repo));
    says_nothing_is_clean(&said);
    assert!(said.contains(sentence) && said.matches(finding).count() == 1, "{said}");
    assert!(review.iter().any(|line| line == sentence), "{review:?}");
    assert_eq!(review.iter().filter(|line| line.contains(finding)).count(), 1, "{review:?}");
}

#[test]
fn a_suspicious_file_in_a_submodule_is_named_and_left_alone() {
    let home = home("fix-held-submodule");
    let repo = repository_with_a_hook_in_its_submodule(&home);
    names_once(&home, &repo, ONLY_HERE, &format!("vendor/lib/{NAMED}"));
    assert_eq!(fs::read_to_string(repo.join("vendor/lib").join(SETTINGS)).unwrap(), hook_starting("x.js"));
}

#[test]
fn a_suspicious_file_not_committed_is_named_and_left_alone() {
    let home = home("fix-held-uncommitted");
    let repo = home.repository("project");
    write(&repo, SETTINGS, &hook_starting("x.js"));
    names_once(&home, &repo, ONLY_HERE, NAMED);
    assert_eq!(fs::read_to_string(repo.join(SETTINGS)).unwrap(), hook_starting("x.js"));
}

#[test]
fn a_suspicious_file_on_the_branch_and_in_the_checkout_is_named_once() {
    let home = home("fix-held-both");
    let repo = home.repository("project");
    commit(&home, &repo, SETTINGS, &hook_starting("x.js"));
    names_once(&home, &repo, ON_BOTH, NAMED);
    write(&repo, SETTINGS, &format!("\n\n{}", hook_starting("x.js")));
    names_once(&home, &repo, ON_BOTH, NAMED);
}

#[test]
fn a_suspicious_file_whose_command_changed_in_the_checkout_is_named_there_too() {
    let home = home("fix-held-changed");
    let repo = home.repository("project");
    commit(&home, &repo, SETTINGS, &hook_starting("x.js"));
    write(&repo, SETTINGS, &hook_starting("other.js"));
    let said = fixed(&home, &repo);
    says_nothing_is_clean(&said);
    assert!(said.contains(ONLY_HERE) && said.matches(NAMED).count() == 2, "{said}");
}

#[test]
fn a_suspicious_file_only_the_branch_has_leaves_the_checkout_clean() {
    let home = home("fix-held-branch");
    let repo = home.repository("project");
    commit(&home, &repo, SETTINGS, &hook_starting("x.js"));
    fs::remove_file(repo.join(SETTINGS)).unwrap();
    let said = fixed(&home, &repo);
    assert!(said.contains("1 suspicious (heuristic) finding —") && said.contains("your checkout is clean"), "{said}");
}

#[test]
fn a_suspicious_file_the_allowlist_accepts_is_left_out() {
    let home = home("fix-held-accepted");
    let repo = home.repository("project");
    write(&repo, SETTINGS, &hook_starting("x.js"));
    let config = home.dir.join("rules.yml");
    fs::write(&config, format!("allowlist:\n  - {{signature: claude-hook-autorun, path_glob: '{SETTINGS}', reason: ours}}\n")).unwrap();
    let said = saw(&home, &repo, &["fix", "--config", config.to_str().unwrap(), "."]).1;
    assert!(said.contains("'main' already clean — nothing to fix") && said.contains("your checkout is clean") && !said.contains("suspicious"), "{said}");
}

#[test]
fn a_run_that_removes_a_payload_names_the_suspicious_file_it_leaves() {
    let home = home("fix-held-beside");
    let repo = home.repository("project");
    commit(&home, &repo, DISGUISED, SCRIPT);
    write(&repo, SETTINGS, &hook_starting("x.js"));
    let said = fixed(&home, &repo);
    assert!(said.contains("your checkout has no confirmed finding left — removed 1 file(s)") && !said.contains("your checkout is cleaned"), "{said}");
    assert!(said.contains(ONLY_HERE) && said.contains(NAMED), "{said}");
    assert!(!repo.join(DISGUISED).exists() && repo.join(SETTINGS).exists());
}

#[test]
fn a_run_that_prepares_a_branch_names_the_suspicious_file_the_branch_keeps() {
    let home = home("fix-held-prepared");
    let repo = home.repository("project");
    commit(&home, &repo, SETTINGS, &hook_starting("x.js"));
    commit(&home, &repo, DISGUISED, SCRIPT);
    let said = fixed(&home, &repo);
    assert!(said.contains("prepared 1 change(s)") && said.contains(ON_BOTH) && said.matches(NAMED).count() == 1, "{said}");
}

#[test]
fn a_suspicious_file_put_right_on_the_fix_branch_is_still_named_in_the_checkout() {
    let home = home("fix-held-recovered");
    let repo = home.repository("project");
    commit(&home, &repo, "postcss.config.mjs", CLEAN_CONFIG);
    commit(&home, &repo, "postcss.config.mjs", &suspected());
    let said = fixed(&home, &repo);
    says_nothing_is_clean(&said);
    assert!(said.contains("prepared 1 change(s)") && said.contains(" on 'main' are in your checkout too") && said.contains("• postcss.config.mjs"), "{said}");
    assert_eq!(fs::read_to_string(repo.join("postcss.config.mjs")).unwrap(), suspected());
}

#[test]
fn a_suspicious_file_that_went_with_a_generated_folder_is_not_named() {
    let home = home("fix-held-generated");
    let repo = home.repository("project");
    commit(&home, &repo, DISGUISED, SCRIPT);
    write(&repo, "dist/postcss.config.mjs", &suspected());
    let before = saw(&home, &repo, &["scan", "."]).0;
    assert!(before.contains("dist/postcss.config.mjs"), "{before}");
    let said = fixed(&home, &repo);
    assert!(!repo.join("dist").exists() && said.contains("your checkout is cleaned") && !said.contains("suspicious"), "{said}");
}

#[test]
fn a_run_over_several_repositories_tags_only_the_clean_one_clean() {
    let home = home("fix-held-several");
    repository_with_a_hook_in_its_submodule(&home);
    write(&home.repository("draft"), SETTINGS, &hook_starting("x.js"));
    home.repository("tidy");
    let said = saw(&home, &home.dir, &["fix", "project", "draft", "tidy"]).1;
    let tagged = |tag: &str| said.lines().filter(|line| line.contains(tag)).map(|line| line.rsplit('/').next().unwrap()).collect::<Vec<_>>();
    assert_eq!(tagged("[clean   ]"), ["tidy"], "{said}");
    let mut suspect = tagged("[suspect ]");
    suspect.sort();
    assert_eq!(suspect, ["draft", "project"], "{said}");
    assert!(said.contains("Processed 3 repositories; 2 with only suspicious findings left."), "{said}");
    assert_eq!((said.matches("your checkout is clean").count(), said.matches(ONLY_HERE).count()), (1, 2), "{said}");
}
