//! `saw fix amend` on the versions of one file the scan of the folder leaves out: each is repaired or taken out on its own.
#![cfg(unix)]

#[path = "support/amend_repository.rs"]
mod amend_repository;

use amend_repository::{Repository, loader_line, task_file};
use saw_model::fix_report::cause::Cause;

const CONFIG: &str = "vendor/postcss.config.mjs";
const LEFT_OUT: &str = "settings:\n  exclude_dirs: [vendor]\n";
const OWN: &str = "export default { plugins: {} };\n";

/// Give what each commit of the branch holds at a path, oldest first, None for no file there.
fn texts(repository: &Repository, path: &str) -> Vec<Option<String>> {
    let commits = repository.git(&["rev-list", "--reverse", "main"]);
    commits.lines().map(|commit| repository.files_at(commit).contains(path).then(|| repository.text_at(commit, path))).collect()
}

#[test]
fn a_loader_alone_leaves_history_and_your_own_config_loses_only_the_loader() {
    let repository = Repository::new("amend-each-version-of-a-left-out-file");
    repository.commit("start", &[("a.js", "1\n")]);
    repository.commit("loader", &[(CONFIG, &format!("{}\n", loader_line()))]);
    repository.commit("own config", &[(CONFIG, &format!("{}{}{}\n", OWN.trim_end(), " ".repeat(20), loader_line()))]);
    repository.commit("worm", &[("app/.vscode/tasks.json", &task_file())]);
    let ready = repository.outcome_under(LEFT_OUT).unwrap_or_else(|refusal| panic!("refused: {:?}", refusal.reasons));
    let held: Vec<Option<(bool, bool)>> = texts(&repository, CONFIG).iter().map(|text| text.as_ref().map(|text| (text.contains(OWN.trim_end()), text.contains(&loader_line())))).collect();
    assert_eq!(held, [None, None, Some((true, false)), Some((true, false))], "named: {:?}", ready.unhandled);
    assert!(ready.unhandled.is_empty(), "{:?}", ready.unhandled);
}

#[test]
fn a_loader_your_last_commit_holds_is_named_once_whatever_it_matches() {
    let repository = Repository::new("amend-named-once-left-out-file");
    repository.commit("start", &[("a.js", "1\n")]);
    repository.commit("loader", &[(CONFIG, &format!("{}\n", loader_line()))]);
    let refused = repository.outcome_under(LEFT_OUT).err().expect("rewritten");
    assert_eq!(refused.reasons.iter().map(|reason| (reason.cause, reason.detail.as_str())).collect::<Vec<_>>(), [(Cause::PayloadNeedsManualRecovery, "1")]);
}
