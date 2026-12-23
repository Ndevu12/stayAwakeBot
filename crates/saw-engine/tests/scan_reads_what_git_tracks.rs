//! Tests for what a scan reads: content git tracks wherever it sits, never ignored untracked output,
//! and the folder names alone, with a note, where git gives no answer or the config names them.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod clean_trees_shelf;
    pub mod real_repositories;
}

use std::fs;
use std::path::Path;
use std::sync::Arc;

use saw_engine::judge::Judgement;
use saw_engine::ledger::clean_trees::TreesRecord;
use saw_engine::planner::{HeldApart, PlannedTarget};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{LocalRun, ScanSession};
use saw_model::judgement::{GapKind, Outcome};
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;
use support::clean_trees_shelf::Shelf;
use support::real_repositories::{committed, git};

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const LEFT_OUT_NOTE: &str = "Folders the `exclude_dirs` setting leaves out were not scanned.";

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

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples.
fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Scan the target planned for a session's run under a config, giving the judgement.
fn judged_under(isolated: &Isolated, config: &str, switches: Switches, planned: &dyn Fn(&LocalRun<'_>) -> PlannedTarget) -> Judgement {
    let config = isolated.file("saw.yml", config.as_bytes()).unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    let run = session.local_run(&policy, false);
    run.judged(&planned(&run), &"target".into())
}

/// Scan a folder under a config, or its changes after a commit, giving the judgement.
fn scanned_with(isolated: &Isolated, folder: &Path, config: &str, switches: Switches, since: Option<(&str, &[&str])>) -> Judgement {
    judged_under(isolated, config, switches, &|run| {
        let plan = run.plan(&[folder.display().to_string()]).unwrap();
        let whole = plan.targets.first().expect("one target").clone();
        match since {
            Some((commit, files)) => whole.changes_since(commit.to_string(), files.iter().map(Into::into).collect(), Vec::new()),
            None => whole,
        }
    })
}

/// Scan a fix's copy of a repository with a payload in this folder.
fn copy_scanned(name: &str, folder: &str, config: &str) -> Judgement {
    let isolated = Isolated::new(name).unwrap();
    let repo = repository(&isolated);
    let copy = isolated.folder("copy").unwrap();
    fs::create_dir_all(copy.join(folder)).unwrap();
    fs::write(copy.join(folder).join("index.js"), loader_line()).unwrap();
    judged_under(&isolated, config, Switches::default(), &|_| PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into()))
}

fn scanned(isolated: &Isolated, folder: &Path) -> Judgement {
    scanned_with(isolated, folder, "{}\n", Switches::default(), None)
}

fn notes(judged: &Judgement) -> Vec<String> {
    judged.notes().iter().map(|note| note.with_surrogates_replaced()).collect()
}

/// Make a repository with one clean commit and a `dist` folder.
fn repository(isolated: &Isolated) -> std::path::PathBuf {
    let repo = isolated.folder("repo").unwrap();
    git(isolated, &repo, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.join("dist")).unwrap();
    committed(isolated, &repo, &[("index.js", "module.exports = 1;\n")], "first");
    repo
}

#[test]
fn a_payload_git_tracks_under_dist_is_found_by_a_whole_reading() {
    let isolated = Isolated::new("tracked-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_payload_git_tracks_in_node_modules_is_found() {
    let isolated = Isolated::new("tracked-modules").unwrap();
    let repo = repository(&isolated);
    fs::create_dir_all(repo.join("node_modules/kit")).unwrap();
    committed(&isolated, &repo, &[("node_modules/kit/index.js", &loader_line())], "vendored");
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_payload_a_later_commit_brings_under_dist_is_found_in_the_changes_since() {
    let isolated = Isolated::new("changes-dist").unwrap();
    let repo = repository(&isolated);
    let first = git(&isolated, &repo, &["rev-parse", "HEAD"]);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    let judged = scanned_with(&isolated, &repo, "{}\n", Switches::default(), Some((&first, &["dist/index.js"])));
    assert_eq!(judged.outcome(), Outcome::Infected);
}

#[test]
fn a_payload_history_holds_under_dist_is_found_by_the_history_reading() {
    let isolated = Isolated::new("history-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[("dist/index.js", &loader_line())], "bundle");
    committed(&isolated, &repo, &[("dist/index.js", "module.exports = 2;\n")], "rebuilt");
    let judged = scanned_with(&isolated, &repo, "{}\n", Switches { history: true, ..Switches::default() }, None);
    assert_eq!(judged.outcome(), Outcome::Infected, "{:?}", notes(&judged));
}

#[test]
fn ignored_untracked_output_is_not_read_and_needs_no_note() {
    let isolated = Isolated::new("ignored-dist").unwrap();
    let repo = repository(&isolated);
    committed(&isolated, &repo, &[(".gitignore", "dist/\n")], "ignore");
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    let judged = scanned(&isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(!notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert!(judged.coverage().left_out.is_empty());
}

#[test]
fn untracked_output_git_does_not_ignore_is_read() {
    let isolated = Isolated::new("untracked-dist").unwrap();
    let repo = repository(&isolated);
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    assert_eq!(scanned(&isolated, &repo).outcome(), Outcome::Infected);
}

#[test]
fn a_repository_whose_index_git_cannot_read_is_never_clean_over_a_folder_left_out() {
    let isolated = Isolated::new("unread-index").unwrap();
    let repo = repository(&isolated);
    fs::create_dir_all(repo.join("lib/node_modules/kit")).unwrap();
    committed(&isolated, &repo, &[("lib/node_modules/kit/index.js", &loader_line())], "vendored");
    fs::write(repo.join(".git/index"), "not an index").unwrap();
    let judged = scanned(&isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::NotVerified, "{:?}", notes(&judged));
    let unread = judged.coverage().gaps.iter().filter(|gap| gap.kind == GapKind::Unreadable).map(|gap| gap.detail.clone()).collect::<Vec<_>>();
    assert!(unread.iter().any(|detail| detail.contains("lib/node_modules")), "{unread:?}");
}

#[test]
fn a_folder_git_gives_no_answer_about_leaves_dist_out_and_says_so() {
    let isolated = Isolated::new("plain-dist").unwrap();
    let folder = isolated.folder("plain").unwrap();
    fs::create_dir_all(folder.join("dist")).unwrap();
    fs::write(folder.join("index.js"), "module.exports = 1;\n").unwrap();
    fs::write(folder.join("dist/index.js"), loader_line()).unwrap();
    let judged = scanned(&isolated, &folder);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert_eq!(judged.coverage().left_out, vec!["dist".to_string()]);
}

#[test]
fn a_payload_in_a_copy_of_a_commit_is_found_wherever_it_sits() {
    for (count, folder) in ["dist", "build/js", "node_modules/kit", "web/dist"].iter().enumerate() {
        let judged = copy_scanned(&format!("copy-of-a-commit-{count}"), folder, "{}\n");
        assert_eq!(judged.outcome(), Outcome::Infected, "{folder}");
    }
}

#[test]
fn a_config_that_leaves_a_folder_out_of_a_copy_of_a_commit_says_so() {
    let judged = copy_scanned("copy-config-dist", "dist", "settings:\n  exclude_dirs: [dist]\n");
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
}

#[test]
fn a_config_that_leaves_out_tracked_content_says_so_and_is_not_recorded_clean() {
    let shelf = Shelf::new("config-dist", "cache");
    let repo = repository(&shelf.isolated);
    committed(&shelf.isolated, &repo, &[("dist/index.js", "module.exports = 2;\n")], "bundle");
    let judged = scanned_with(&shelf.isolated, &repo, "settings:\n  exclude_dirs: [dist]\n", Switches::default(), None);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    assert!(!judged.coverage().reads_the_whole_subject());
    let done = shelf.remember_clean(TreesRecord::ScanCache, &repo, &shelf.key('c'), &judged);
    assert!(matches!(done.written, Ok(false)), "{:?}", done.written);
}

#[test]
fn a_repository_read_in_full_is_recorded_clean_with_no_note() {
    let shelf = Shelf::new("tracked-clean", "cache");
    let repo = repository(&shelf.isolated);
    fs::create_dir_all(repo.join("node_modules/kit")).unwrap();
    fs::write(repo.join("node_modules/kit/index.js"), "module.exports = 3;\n").unwrap();
    committed(&shelf.isolated, &repo, &[(".gitignore", "node_modules/\n"), ("dist/index.js", "module.exports = 2;\n")], "bundle");
    let judged = scanned(&shelf.isolated, &repo);
    assert_eq!(judged.outcome(), Outcome::Clean);
    assert!(!notes(&judged).iter().any(|note| note == LEFT_OUT_NOTE), "{:?}", notes(&judged));
    let done = shelf.remember_clean(TreesRecord::ScanCache, &repo, &shelf.key('c'), &judged);
    assert!(matches!(done.written, Ok(true)), "{:?}", done.written);
}

/// Commit files under names a disk may hold as one, then check the commit out over the folder.
fn stored_and_checked_out(isolated: &Isolated, repo: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let held = isolated.file("content", text.as_bytes()).unwrap();
        let object = git(isolated, repo, &["hash-object", "-w", &held.display().to_string()]);
        git(isolated, repo, &["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{object},{name}")]);
    }
    git(isolated, repo, &["commit", "-q", "-m", "stored"]);
    git(isolated, repo, &["reset", "-q", "--hard"]);
}

fn paths_found(judged: &Judgement) -> Vec<String> {
    let mut paths: Vec<String> = judged.findings().iter().map(|finding| finding.path.with_surrogates_replaced()).collect();
    paths.sort();
    paths.dedup();
    paths
}

#[test]
fn a_payload_is_found_under_its_own_name_where_the_disk_shows_another_file_there() {
    let clean = "module.exports = 1;\n";
    for (at, (one, other)) in [("lib/Kit.js", "lib/kit.js"), ("Lib/kit.js", "lib/kit.js"), ("lib/KIT", "lib/kit/index.js")].into_iter().enumerate() {
        for payload in [one, other] {
            let isolated = Isolated::new(&format!("one-place-{at}")).unwrap();
            let repo = repository(&isolated);
            let text = |name: &str| if name == payload { loader_line() } else { clean.to_string() };
            stored_and_checked_out(&isolated, &repo, &[(one, &text(one)), (other, &text(other))]);
            let judged = scanned(&isolated, &repo);
            let (named, others): (Vec<String>, Vec<String>) = paths_found(&judged).into_iter().partition(|path| path == payload);
            assert_eq!((judged.outcome(), named), (Outcome::Infected, vec![payload.to_string()]), "{one} beside {other}");
            for path in others {
                assert_eq!(fs::read_to_string(repo.join(&path)).unwrap(), loader_line(), "{path} is named and holds no payload");
            }
        }
    }
}

#[test]
fn a_file_the_disk_spells_otherwise_is_found_once() {
    let isolated = Isolated::new("respelled").unwrap();
    let repo = repository(&isolated);
    stored_and_checked_out(&isolated, &repo, &[("Lib/one.js", "module.exports = 1;\n"), ("lib/kit.js", &loader_line())]);
    assert_eq!(paths_found(&scanned(&isolated, &repo)).len(), 1);
}

#[test]
fn a_file_a_fix_copy_cannot_hold_is_read_from_its_repository() {
    let isolated = Isolated::new("held-apart").unwrap();
    let repo = repository(&isolated);
    let object = git(&isolated, &repo, &["hash-object", "-w", &isolated.file("content", loader_line().as_bytes()).unwrap().display().to_string()]);
    let copy = isolated.folder("copy").unwrap();
    fs::write(copy.join("index.js"), "module.exports = 1;\n").unwrap();
    let judged = |object: &str| {
        let apart = HeldApart { path: "Index.js".into(), mode: "100644".into(), object: object.into() };
        judged_under(&isolated, "{}\n", Switches::default(), &|_| PlannedTarget::fix_copy(copy.clone(), repo.clone(), "main".into()).with_files_held_apart(vec![apart.clone()]))
    };
    assert_eq!(paths_found(&judged(&object)), ["Index.js"]);
    assert_eq!(judged(&object).hidden_on_disk(), ["Index.js".into()]);
    assert_ne!(judged(&"1".repeat(object.len())).outcome(), Outcome::Clean);
}
