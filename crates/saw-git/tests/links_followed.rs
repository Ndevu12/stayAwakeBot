//! Tests for following the links one commit stores to the file or folder they lead to there.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_git::history::GitRepo;
use saw_git::history::links_followed::LedTo;
use saw_git::working_tree::listed_entries::{Entries, entries_of};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;

mod support;

/// A repository in the sandbox with the git that reads it.
struct Repository {
    _isolated: Isolated,
    git: Git,
    path: PathBuf,
}

impl Repository {
    fn new(name: &str) -> Repository {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("saw/hooks").unwrap(), neutral: isolated.folder("saw/neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        let path = isolated.folder("repo").unwrap();
        let repository = Repository { _isolated: isolated, git, path };
        repository.make(&["init", "-q", "-b", "main"]);
        repository
    }

    fn make(&self, args: &[&str]) -> String {
        support::fixture_git(&self.git.inherited, &self.path, args, &[]).trim().to_string()
    }

    /// Commit a file with its own path in it at each path, and each link given with its target.
    fn commit(&self, files: &[&str], links: &[(&str, &str)]) -> String {
        let in_its_folder = |path: &str| {
            fs::create_dir_all(self.path.join(path).parent().unwrap()).unwrap();
            self.path.join(path)
        };
        files.iter().for_each(|path| fs::write(in_its_folder(path), path).unwrap());
        for (link, target) in links {
            _ = fs::remove_file(self.path.join(link));
            symlink(target, in_its_folder(link)).unwrap();
        }
        self.make(&["add", "-A"]);
        self.make(&["commit", "-q", "-m", "work"]);
        self.make(&["rev-parse", "HEAD"])
    }

    fn led_to(&self, commit: &str, path: &str) -> LedTo {
        self.led_to_each(&[(commit, path)]).remove(0)
    }

    /// Follow each path in the commit beside it, and check that an index with the files of that commit leads to the same place.
    fn led_to_each(&self, asked: &[(&str, &str)]) -> Vec<LedTo> {
        let asked: Vec<(String, SurrogateText)> = asked.iter().map(|(commit, path)| (commit.to_string(), SurrogateText::from(*path))).collect();
        let repository = GitRepo::new(Path::new(&self.path), &self.git, None);
        let led_to = repository.led_to(&asked).unwrap();
        for ((commit, path), led_to) in asked.iter().zip(&led_to) {
            let in_an_index = repository.led_to_in_a_listing(&self.listed(commit), std::slice::from_ref(path)).unwrap().remove(0).remove(0).led_to.unwrap();
            match (led_to, &in_an_index) {
                (LedTo::Folder(place, _), LedTo::Folder(there, _)) => assert_eq!(place, there, "{path:?}"),
                _ => assert_eq!(led_to, &in_an_index, "{path:?}"),
            }
        }
        led_to
    }

    /// List the files of a commit the way an index of its own lists them.
    fn listed(&self, commit: &str) -> Entries {
        let mut env = self.git.inherited.clone();
        env.insert("GIT_INDEX_FILE".into(), self.path.with_file_name("an-index").into());
        support::fixture_git(&env, &self.path, &["read-tree", commit], &[]);
        entries_of(support::fixture_git(&env, &self.path, &["ls-files", "-s", "-z"], &[]).as_bytes(), true)
    }

    fn file(&self, commit: &str, path: &str) -> LedTo {
        LedTo::File(path.into(), self.make(&["rev-parse", &format!("{commit}:{path}")]))
    }
}

#[test]
fn a_link_leads_to_the_stored_file_however_its_target_is_written() {
    let repository = Repository::new("links-targets");
    let targets = ["../tools/t.json", ".././tools/t.json", "../tools//t.json", "../tools/e/../t.json", "../Tools/T.json", "../chain", "../folder/t.json", "../.vscode/../tools/t.json"];
    for target in targets {
        let commit = repository.commit(&["tools/t.json", "tools/e/keep"], &[("chain", "./tools/t.json"), ("folder", "tools/."), (".vscode/tasks.json", target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json"), repository.file(&commit, "tools/t.json"), "{target}");
        repository.make(&["commit", "-q", "--allow-empty", "-m", "next"]);
    }
}

#[test]
fn a_target_that_names_no_stored_file_leads_to_nothing() {
    let repository = Repository::new("links-nothing");
    for target in ["../none.json", "../../outside.json", "/elsewhere/outside.json", "../tools/t.json/more", "tasks.json"] {
        let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json"), LedTo::Nothing, "{target}");
    }
}

#[test]
fn a_target_through_a_folder_no_commit_holds_leads_where_it_leads_with_the_folder_there() {
    let repository = Repository::new("links-missing-folder");
    for target in ["../node_modules/../tools/t.json", "../a/b/../../tools/t.json", "../tools/none/../t.json"] {
        let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json"), repository.file(&commit, "tools/t.json"), "{target}");
    }
    for target in ["../node_modules/t.json", "../node_modules/..", "../tools/t.json/../t.json"] {
        let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json").file(), None, "{target}");
    }
}

#[test]
fn a_linked_folder_gives_its_files_by_its_own_name() {
    let repository = Repository::new("links-folder");
    let commit = repository.commit(&["tools/e/tasks.json"], &[(".vscode", "tools/e"), ("app/.vscode", "../.vscode")]);
    let (file, folder) = (repository.file(&commit, "tools/e/tasks.json"), repository.make(&["rev-parse", "HEAD:tools/e"]));
    let led_to = repository.led_to_each(&[(&commit, ".vscode/tasks.json"), (&commit, "app/.vscode/tasks.json"), (&commit, "app/.vscode"), (&commit, "tools/e/tasks.json")]);
    assert_eq!(led_to, [file.clone(), file.clone(), LedTo::Folder("tools/e".into(), folder), file]);
}

#[test]
fn a_path_is_matched_in_its_own_letter_case_and_a_target_in_any() {
    let repository = Repository::new("links-letter-case");
    repository.commit(&["tools/t.json"], &[("same", "tools/T.json"), ("other", "TOOLS/t.json")]);
    let blob = repository.make(&["rev-parse", "HEAD:same"]);
    repository.make(&["-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{blob},tools/T.json")]);
    repository.make(&["commit", "-q", "-m", "both letter cases"]);
    let commit = repository.make(&["rev-parse", "HEAD"]);
    let led_to = repository.led_to_each(&[(&commit, "same"), (&commit, "other"), (&commit, "Same"), (&commit, "Tools/t.json")]);
    assert_eq!(led_to, [repository.file(&commit, "tools/T.json"), repository.file(&commit, "tools/t.json"), LedTo::Nothing, LedTo::Nothing]);
}

#[test]
fn each_commit_answers_with_what_it_holds_itself() {
    let repository = Repository::new("links-commits");
    let first = repository.commit(&["a/t.json", "b/t.json", "new\nline/t.json"], &[("tools", "a"), ("t.json", "tools/t.json")]);
    let second = repository.commit(&[], &[("tools", "b")]);
    let third = repository.commit(&[], &[("tools", "new\nline")]);
    let led_to = repository.led_to_each(&[(&first, "t.json"), (&second, "t.json"), (&third, "t.json")]);
    assert_eq!(led_to, [repository.file(&first, "a/t.json"), repository.file(&second, "b/t.json"), repository.file(&third, "new\nline/t.json")]);
}

#[test]
fn a_repository_that_misses_an_object_gives_no_answer() {
    let repository = Repository::new("links-missing");
    let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", "../tools/t.json")]);
    let link = repository.make(&["rev-parse", "HEAD:.vscode/tasks.json"]);
    fs::remove_file(repository.path.join(".git/objects").join(&link[..2]).join(&link[2..])).unwrap();
    assert_eq!(GitRepo::new(&repository.path, &repository.git, None).led_to(&[(commit, ".vscode/tasks.json".into())]), None);
}

#[test]
fn a_link_out_of_the_repository_leads_back_in_by_the_name_of_its_folder() {
    let repository = Repository::new("links-out-and-in");
    let whole = |rest: &str| format!("{}/{rest}", repository.path.display());
    for target in ["../../repo/tools/t.json".to_string(), "../../else/../repo/./tools/t.json".to_string(), whole("tools/t.json"), whole("../repo/tools/t.json")] {
        let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", &target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json"), repository.file(&commit, "tools/t.json"), "{target}");
    }
    for target in ["../../repo2/tools/t.json", "../../../repo/tools/t.json", "../../repo", "../../repo/tools/t.json/", "/tools/t.json", "/", "../../../../../../../../../../../../../.."] {
        let commit = repository.commit(&["tools/t.json"], &[(".vscode/tasks.json", target)]);
        assert!(!matches!(repository.led_to(&commit, ".vscode/tasks.json"), LedTo::File(..)), "{target}");
    }
}

#[test]
fn a_link_leads_on_through_a_folder_whose_files_no_commit_holds() {
    let repository = Repository::new("links-through-unheld");
    let first = repository.commit(&["tools/t.json"], &[]);
    repository.make(&["update-index", "--add", "--cacheinfo", &format!("160000,{first},sub")]);
    fs::create_dir_all(repository.path.join("sub")).unwrap();
    for target in ["../sub/../tools/t.json", "../sub/deep/../../tools/t.json", "../.git/../tools/t.json", "../.git/refs/heads/../../../tools/t.json", "../.GIT/../tools/t.json", "../tools/.git/../t.json"] {
        let commit = repository.commit(&[], &[(".vscode/tasks.json", target), ("again", ".vscode/tasks.json")]);
        for name in [".vscode/tasks.json", "again"] {
            assert_eq!(repository.led_to(&commit, name), repository.file(&commit, "tools/t.json"), "{name} {target}");
        }
    }
    for target in ["../sub", "../sub/t.json", "../.git/config", "../tools/.git/t.json"] {
        let commit = repository.commit(&[], &[(".vscode/tasks.json", target)]);
        assert_eq!(repository.led_to(&commit, ".vscode/tasks.json"), LedTo::Nothing, "{target}");
    }
}

#[test]
fn an_entry_of_an_unusual_mode_is_read_the_way_git_reads_it() {
    let repository = Repository::new("links-modes");
    repository.commit(&["tools/t.json"], &[("link", "tools/t.json"), ("folder", "tools")]);
    let entry = |mode: &str, name: &str| {
        let id = repository.make(&["rev-parse", &format!("HEAD:{name}")]);
        let id = (0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap());
        [mode.as_bytes(), b" ", name.as_bytes(), b"\0"].concat().into_iter().chain(id).collect::<Vec<u8>>()
    };
    let written = repository.path.with_file_name("stored-folder");
    fs::write(&written, [entry("120777", "folder"), entry("120777", "link"), entry("40755", "tools")].concat()).unwrap();
    let stored = repository.make(&["hash-object", "-w", "--literally", "-t", "tree", written.to_str().unwrap()]);
    let commit = repository.make(&["commit-tree", "-m", "unusual modes", &stored]);
    let file = repository.file("HEAD", "tools/t.json");
    assert_eq!(repository.led_to_each(&[(&commit, "link"), (&commit, "folder/t.json"), (&commit, "tools/t.json")]), [file.clone(), file.clone(), file]);
}

#[test]
fn an_entry_whose_mode_has_more_digits_than_git_keeps_is_read_the_way_git_reads_it() {
    let repository = Repository::new("links-long-modes");
    repository.commit(&["tools/t.json"], &[("link", "tools/t.json")]);
    let entry = |mode: &str, name: &str| {
        let id = repository.make(&["rev-parse", &format!("HEAD:{name}")]);
        let id = (0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap());
        [mode.as_bytes(), b" ", name.as_bytes(), b"\0"].concat().into_iter().chain(id).collect::<Vec<u8>>()
    };
    let written = repository.path.with_file_name("stored-folder");
    fs::write(&written, [entry("100000120000", "link"), entry("40000", "tools")].concat()).unwrap();
    let stored = repository.make(&["hash-object", "-w", "--literally", "-t", "tree", written.to_str().unwrap()]);
    let commit = repository.make(&["commit-tree", "-m", "long modes", &stored]);
    assert_eq!(repository.make(&["ls-tree", &commit, "link"]).split_whitespace().next(), Some("120000"));
    assert_eq!(repository.led_to(&commit, "link"), repository.file("HEAD", "tools/t.json"));
}

#[test]
fn a_folder_named_in_bytes_other_than_text_is_spelled_one_way() {
    let repository = Repository::new("links-other-bytes");
    let written = repository.path.with_file_name("stored-object");
    let stored = |kind: &str, bytes: &[u8]| {
        fs::write(&written, bytes).unwrap();
        let id = repository.make(&["hash-object", "-w", "--literally", "-t", kind, written.to_str().unwrap()]);
        (0..id.len()).step_by(2).map(|at| u8::from_str_radix(&id[at..at + 2], 16).unwrap()).collect::<Vec<u8>>()
    };
    let entry = |mode: &[u8], name: &[u8], id: &[u8]| [mode, b" ", name, b"\0", id].concat();
    let commit_linking = |target: &[u8]| {
        let link = stored("blob", target);
        let tools = stored("tree", &entry(b"120000", b"tasks.json", &link));
        let held = stored("tree", &entry(b"100644", b"t.json", &stored("blob", b"{}")));
        let beside = stored("tree", &entry(b"100644", b"readme", &stored("blob", b"1")));
        let root = [entry(b"40000", b".vscode", &tools), entry(b"40000", b"x\xfe", &held), entry(b"40000", b"x\xff", &beside)].concat();
        let root: String = stored("tree", &root).iter().map(|byte| format!("{byte:02x}")).collect();
        repository.make(&["commit-tree", "-m", "other bytes", &root])
    };
    let in_each_view = |commit: &str| {
        let objects = GitRepo::new(&repository.path, &repository.git, None);
        objects.with_and_without_missing_folders(|objects| objects.led_to_where_held(&[(commit.to_string(), SurrogateText::from(".vscode/tasks.json"))])).unwrap()
    };
    let other = commit_linking(b"../x\xff/t.json");
    assert!(in_each_view(&other).iter().all(|led_to| matches!(led_to[..], [Ok(LedTo::Nothing)])));
    let same = commit_linking(b"../x\xfe/t.json");
    assert!(in_each_view(&same).iter().all(|led_to| matches!(&led_to[..], [Ok(LedTo::File(..))])));
}

#[test]
fn a_name_that_ends_in_a_carriage_return_is_told_from_the_one_without() {
    let repository = Repository::new("links-carriage-return");
    let commit = repository.commit(&["d/t.json", "d\r/t.json"], &[("link", "d\r/t.json"), ("other", "d/t.json"), ("last", "d\r")]);
    let led_to = repository.led_to_each(&[(&commit, "link"), (&commit, "other"), (&commit, "last/t.json")]);
    let (with, without) = (repository.file(&commit, "d\r/t.json"), repository.file(&commit, "d/t.json"));
    assert_eq!(led_to, [with.clone(), without, with]);
}

#[test]
fn a_link_out_of_the_repository_leads_back_in_by_the_name_of_any_of_its_checkouts() {
    let mut repository = Repository::new("links-other-checkouts");
    let commit = repository.commit(&["tools/t.json"], &[("main", "../repo/tools/t.json"), ("linked", "../feature/tools/t.json"), ("cloned", "../Project/tools/t.json"), ("tool", "/proc/self/cwd/tools/t.json"), ("none", "../elsewhere/tools/t.json")]);
    let feature = repository.path.with_file_name("feature");
    repository.make(&["worktree", "add", "-q", "--detach", feature.to_str().unwrap()]);
    let file = repository.file(&commit, "tools/t.json");
    let main = repository.path.clone();
    for address in ["https://example.invalid/owner/project.git", "git@example.invalid:owner/project", "ssh://example.invalid/project/.git", "../project/"] {
        repository.make(&["config", "remote.origin.url", address]);
        for checkout in [&main, &feature] {
            repository.path = checkout.clone();
            let led_to = repository.led_to_each(&["main", "linked", "cloned", "tool", "none"].map(|name| (commit.as_str(), name)));
            assert_eq!(led_to, [file.clone(), file.clone(), file.clone(), file.clone(), LedTo::Nothing], "{address} {}", checkout.display());
        }
    }
}

#[test]
fn a_version_of_a_conflict_is_kept_while_another_spelling_is_read() {
    let repository = Repository::new("links-versions-spellings");
    let commit = repository.commit(&["a1", "a2", "t.json", "readme"], &[("link", "Tools/x/t.json")]);
    let listed = repository.listed(&commit);
    let version = |path: &str| listed[&SurrogateText::from(path)][0].clone();
    let stored = [("link", vec!["link"]), ("Tools/readme", vec!["readme"]), ("Tools/x", vec!["a1", "a2"]), ("tools/x/t.json", vec!["t.json"])];
    let held: Entries = stored.into_iter().map(|(path, versions)| (SurrogateText::from(path), versions.into_iter().map(version).collect())).collect();
    let objects = GitRepo::new(&repository.path, &repository.git, None);
    let in_each_view = objects.with_and_without_missing_folders(|objects| objects.led_to_in_a_listing(&held, &["link".into()])).unwrap();
    let ways = &in_each_view[0][0];
    assert_eq!(ways.len(), 2);
    assert!(ways.iter().all(|way| matches!(&way.led_to, Ok(LedTo::File(file, _)) if file.with_surrogates_replaced() == "tools/x/t.json")));
}

#[test]
fn a_path_of_an_index_is_followed_to_each_end_the_versions_of_a_conflict_give_it() {
    let repository = Repository::new("links-versions");
    let commit = repository.commit(&["a/t.json", "b/t.json", "c/other", "e/t.json"], &[("to-a", "a"), ("to-b", "b"), ("to-c", "c"), ("to-link", "folder/t.json")]);
    let listed = repository.listed(&commit);
    let version = |path: &str| listed[&SurrogateText::from(path)][0].clone();
    let follow = |entries: Vec<(&str, Vec<&str>)>| {
        let mut held = listed.clone();
        held.extend(entries.into_iter().map(|(path, versions)| (SurrogateText::from(path), versions.into_iter().map(version).collect())));
        let ends = GitRepo::new(&repository.path, &repository.git, None).led_to_in_a_listing(&held, &["link".into()])?;
        let mut files: Vec<String> = ends[0].iter().filter_map(|way| if let Ok(LedTo::File(file, _)) = &way.led_to { Some(file.with_surrogates_replaced().to_string()) } else { None }).collect();
        files.sort();
        Some(files)
    };
    let conflict = vec![("link", vec!["to-link", "a/t.json"]), ("folder", vec!["to-a", "to-b", "to-c"])];
    assert_eq!(follow(conflict).unwrap(), ["a/t.json", "b/t.json", "link"]);
    let link_beside_its_own_folder = vec![("link", vec!["to-link"]), ("folder", vec!["to-a"]), ("folder/t.json", vec!["e/t.json"])];
    assert_eq!(follow(link_beside_its_own_folder).unwrap(), ["a/t.json", "folder/t.json"]);
    let without_an_end = vec![("link", vec!["to-link"; 3]), ("folder", vec!["to-link"; 3])];
    assert_eq!(follow(without_an_end), None);
}
