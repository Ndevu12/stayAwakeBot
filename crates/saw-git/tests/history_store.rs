//! Tests for listing what a repository's history stores: the tips that keep it reachable, every
//! version at every path, its symlink targets and its Git LFS objects.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::calls::LOG_WRITTEN_VERSIONS;
use saw_git::history::GitRepo;
use saw_git::history_tips::history_tips;
use saw_git::lfs::local_object;
use saw_git::own_view::OwnView;
use saw_git::stored::{reachable_blobs, stored_entries, stored_link_targets, versions_by_path};
use saw_git::{Folders, Git, Request};

mod support;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn git_in(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().os_variables().clone())
}

fn make(git: &Git, repo: &Path, args: &[&str]) -> String {
    support::fixture_git(&git.inherited, repo, args, &[])
}

fn new_repo(isolated: &Isolated, git: &Git, name: &str) -> PathBuf {
    let repo = isolated.folder(name).unwrap();
    make(git, &repo, &["init", "-q", "-b", "main"]);
    repo
}

fn commit(git: &Git, repo: &Path, files: &[(&str, &str)]) -> String {
    for (rel, text) in files {
        fs::create_dir_all(repo.join(rel).parent().unwrap()).unwrap();
        fs::write(repo.join(rel), text).unwrap();
    }
    make(git, repo, &["add", "-A"]);
    make(git, repo, &["commit", "-q", "-m", "work"]);
    make(git, repo, &["rev-parse", "HEAD"])
}

#[test]
fn a_walk_reads_every_version_on_every_ref_and_stops_at_its_bound() {
    let isolated = Isolated::new("history-store-walk").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("a.txt", "one\n")]);
    commit(&git, &repo, &[("a.txt", "two\n")]);
    make(&git, &repo, &["checkout", "-q", "-b", "side"]);
    commit(&git, &repo, &[("b/c.txt", "side\n")]);
    make(&git, &repo, &["checkout", "-q", "main"]);
    let view = OwnView::new(&git, None, &repo);
    let (blobs, complete) = reachable_blobs(&view, 200_000, true);
    let paths: Vec<&str> = blobs.iter().map(|(_, path)| path.as_str()).collect();
    assert_eq!((paths, complete), (vec!["a.txt", "a.txt", "b/c.txt"], true));
    let (grouped, _) = versions_by_path(&view, 200_000, true);
    assert_eq!(grouped.iter().map(|(path, shas)| (path.as_str(), shas.len())).collect::<Vec<_>>(), vec![("a.txt", 2), ("b/c.txt", 1)]);
    let (cut, complete) = stored_entries(&view, 1, true);
    assert!(!complete);
    assert!(cut.len() < grouped.len());
}

#[test]
fn a_history_is_read_whole_whatever_form_its_repository_shows_it_in() {
    let isolated = Isolated::new("history-store-form").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("a.txt", "one\n"), ("b.txt", "one\n")]);
    commit(&git, &repo, &[("a.txt", "two\n")]);
    fs::write(repo.join(".git/b-first"), "b.txt\n").unwrap();
    let written = || git.run(&Request::new(Some(&repo), LOG_WRITTEN_VERSIONS.call())).unwrap().stdout;
    let as_text = written();
    let encoding = |name| ("i18n.logOutputEncoding", name);
    let forms = [encoding("UTF-16"), encoding("UTF-16LE"), encoding("UTF-32"), encoding("IBM1047"), ("diff.orderFile", ".git/b-first"), ("diff.orderFile", "gone")];
    for (setting, value) in forms {
        make(&git, &repo, &["config", setting, value]);
        let (blobs, complete) = reachable_blobs(&OwnView::new(&git, None, &repo), 200_000, true);
        assert_eq!((blobs.len(), complete), (3, true), "{setting}={value}");
        assert!(written() == as_text, "{setting}={value}");
        make(&git, &repo, &["config", "--unset", setting]);
    }
}

#[test]
fn a_renamed_files_versions_are_its_own_where_the_settings_follow_renames() {
    let isolated = Isolated::new("history-store-follow").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("before.txt", "one\n")]);
    make(&git, &repo, &["mv", "before.txt", "after.txt"]);
    make(&git, &repo, &["commit", "-q", "-m", "renamed"]);
    make(&git, &repo, &["config", "log.follow", "true"]);
    let after = SurrogateText::from("after.txt");
    let versions = GitRepo::new(&repo, &git, None).path_versions(std::slice::from_ref(&after), 100).unwrap().unwrap();
    assert_eq!(versions[&after].len(), 1);
}

#[test]
fn the_tips_name_each_stash_entry_and_each_checkout() {
    let isolated = Isolated::new("history-store-tips").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    let head = commit(&git, &repo, &[("a.txt", "one\n")]);
    for draft in ["older\n", "newer\n"] {
        fs::write(repo.join("a.txt"), draft).unwrap();
        make(&git, &repo, &["stash", "push", "-q"]);
    }
    let (tips, unsure) = history_tips(&OwnView::new(&git, None, &repo));
    let names: Vec<&str> = tips.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, vec!["refs/heads/main", "main-worktree/ORIG_HEAD", "stash@{0}", "stash@{1}", &format!("worktree {}", repo.display())]);
    assert_eq!(tips.last().map(|(_, tip)| tip.as_str()), Some(head.as_str()));
    assert!(unsure.is_empty());
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "the disk refuses names that are not UTF-8")]
fn a_checkout_whose_git_folder_name_is_not_utf8_keeps_its_own_refs_listed() {
    use std::os::unix::ffi::OsStrExt;
    let isolated = Isolated::new("history-store-tips-bytes").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    let head = commit(&git, &repo, &[("a.txt", "one\n")]);
    let other = isolated.root().join(std::ffi::OsStr::from_bytes(b"w\xff"));
    support::fixture_git(&git.inherited, &repo, &["worktree", "add", "-q", "-b", "wt", "--"], &[other.as_os_str()]);
    for named in ["refs/bisect/bad", "refs/worktree/kept", "ORIG_HEAD"] {
        make(&git, &other, &["update-ref", named, "HEAD"]);
    }
    let (tips, unsure) = history_tips(&OwnView::new(&git, None, &repo));
    for named in ["refs/bisect/bad", "refs/worktree/kept", "ORIG_HEAD"] {
        let label = format!("worktrees/w\u{FFFD}/{named}");
        assert!(tips.iter().any(|(name, tip)| *name == label && *tip == head), "{label} {tips:?}");
    }
    assert!(unsure.is_empty(), "{unsure:?}");
}

#[test]
fn a_missing_object_leaves_the_walk_incomplete() {
    let isolated = Isolated::new("history-store-missing").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("a.txt", "a\n"), ("b.txt", "b\n")]);
    let oid = make(&git, &repo, &["rev-parse", "HEAD:b.txt"]);
    fs::remove_file(repo.join(".git/objects").join(&oid[..2]).join(&oid[2..])).unwrap();
    let (blobs, complete) = reachable_blobs(&OwnView::new(&git, None, &repo), 200_000, true);
    assert_eq!((blobs.len(), complete), (2, false));
}

#[test]
fn a_symlink_reads_as_every_target_it_was_given() {
    let isolated = Isolated::new("history-store-links").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    for target in ["first.txt", "second.txt"] {
        let _ = fs::remove_file(repo.join("link"));
        std::os::unix::fs::symlink(target, repo.join("link")).unwrap();
        commit(&git, &repo, &[]);
    }
    let (targets, complete) = stored_link_targets(&OwnView::new(&git, None, &repo), 200_000, true);
    let mut read = targets.into_iter().next().unwrap();
    read.1.sort();
    assert_eq!((read, complete), (("link".to_string(), vec!["first.txt".to_string(), "second.txt".to_string()]), true));
}

#[test]
fn a_repository_that_fetches_on_demand_is_walked_only_when_it_may_be() {
    let isolated = Isolated::new("history-store-promisor").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("a.txt", "a\n")]);
    make(&git, &repo, &["config", "remote.origin.promisor", "true"]);
    let view = OwnView::new(&git, None, &repo);
    assert_eq!(stored_entries(&view, 200_000, true), (Vec::new(), false));
    assert!(stored_entries(&view, 200_000, false).1);
}

#[test]
fn a_pointer_finds_its_object_only_when_the_store_holds_it_unchanged() {
    let isolated = Isolated::new("history-store-lfs").unwrap();
    let store = isolated.folder("store").unwrap();
    let oid = "52af2756e654a2c084d3a130a13c88ad3b787332e7e7715c7dc4c02bf06835a5";
    let object = store.join(&oid[..2]).join(&oid[2..4]).join(oid);
    fs::create_dir_all(object.parent().unwrap()).unwrap();
    fs::write(&object, "the object\n").unwrap();
    let pointer = format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 11\n");
    assert_eq!(local_object(&store, pointer.as_bytes()), Some(object.clone()));
    assert_eq!(local_object(&store, pointer.replace("size 11", "size 12").as_bytes()), None);
    fs::write(&object, "THE OBJECT\n").unwrap();
    assert_eq!(local_object(&store, pointer.as_bytes()), None);
}

#[test]
fn each_commit_names_the_file_and_the_folder_it_holds_at_each_path() {
    let isolated = Isolated::new("history-store-held-at").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    let first = commit(&git, &repo, &[("a b 7/c.txt", "one\n")]);
    let second = commit(&git, &repo, &[("a b 7/c.txt", "two\n"), ("line\nbreak/c.txt", "one\n")]);
    let objects = GitRepo::new(&repo, &git, None);
    let id = |name: &str| Some(make(&git, &repo, &["rev-parse", name]));
    let paths = ["a b 7/c.txt", "a b 7", "missing blob 3"].map(SurrogateText::from);
    let commits = [first.clone(), second.clone()];
    let expected = commits.iter().map(|commit| vec![id(&format!("{commit}:a b 7/c.txt")), id(&format!("{commit}:a b 7")), None]).collect::<Vec<_>>();
    assert_eq!(objects.held_at(&commits, &paths), Some(expected));
    let broken = [SurrogateText::from("line\nbreak/c.txt")];
    assert_eq!(objects.held_at(&commits, &broken), Some(vec![vec![None], vec![id(&format!("{first}:a b 7/c.txt"))]]));
    assert_eq!(objects.held_at(&["0".repeat(40)], &paths[..1]), Some(vec![vec![None]]));
}

#[test]
fn each_commit_names_the_file_a_link_leads_to_in_that_commit() {
    let isolated = Isolated::new("history-store-led-to").unwrap();
    let git = git_in(&isolated);
    let repo = new_repo(&isolated, &git, "repo");
    commit(&git, &repo, &[("in/t.json", "one\n"), ("in/a b.json", "file\n")]);
    for (name, target) in [("in/link", "t.json"), ("in/out", "../../x"), ("in/gone", "nowhere\nat all"), ("in/loop", "loop"), ("in/folder", "../in"), ("in/below", "t.json/x")] {
        fs::write(isolated.path("target").unwrap(), target).unwrap();
        let link = make(&git, &repo, &["hash-object", "-w", isolated.path("target").unwrap().to_str().unwrap()]);
        make(&git, &repo, &["update-index", "--add", "--cacheinfo", &format!("120000,{link},{name}")]);
    }
    make(&git, &repo, &["commit", "-q", "-m", "links"]);
    let first = make(&git, &repo, &["rev-parse", "HEAD"]);
    let changed = isolated.path("changed").unwrap();
    fs::write(&changed, "two\n").unwrap();
    let two = make(&git, &repo, &["hash-object", "-w", changed.to_str().unwrap()]);
    make(&git, &repo, &["update-index", "--cacheinfo", &format!("100644,{two},in/t.json")]);
    make(&git, &repo, &["commit", "-q", "-m", "another file behind the link"]);
    let commits = [first.clone(), make(&git, &repo, &["rev-parse", "HEAD"])];
    let paths = ["in/link", "in/out", "in/gone", "in/loop", "in/folder", "in/below", "in/none", "in", "in/a b.json", "in/t.json"].map(SurrogateText::from);
    let id = |name: &str| Some(make(&git, &repo, &["rev-parse", name]));
    let expected = commits.iter().map(|commit| {
        let (linked, plain) = (id(&format!("{commit}:in/t.json")), id(&format!("{commit}:in/a b.json")));
        vec![linked.clone(), None, None, None, None, None, None, None, plain, linked]
    });
    assert_eq!(GitRepo::new(&repo, &git, None).files_led_to(&commits, &paths), Some(expected.collect::<Vec<_>>()));
}
