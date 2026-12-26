//! Tests for picking the changes of an update that git runs as hooks, also behind links.

#[path = "support/landing_folder.rs"]
mod landing_folder;
mod support;

use landing_folder::Folder;
use saw_git::governed::runs_from_the_folder::{hook_files, hooks_folder};
use saw_platform::sandbox::paths::real_path;

const OWN: &str = "#!/bin/sh\n# own\n";
const NEW: &str = "#!/bin/sh\n# new\n";

/// A repository that runs its hooks from a folder, with these files committed.
fn with_hooks_in(hooks: &str, files: &[(&str, &str)]) -> Folder {
    let folder = Folder::new("hooks");
    folder.commit(files);
    support::fixture_git(&folder.git.inherited, &folder.repo, &["config", "core.hooksPath", &hooks.replace("REPO", &folder.repo.to_string_lossy())], &[]);
    folder
}

fn picked(folder: &Folder, files: &[(&str, &str)]) -> Vec<String> {
    hook_files(&folder.git, &folder.repo, &folder.landing_of(files)).unwrap()
}

#[test]
fn a_hook_that_changes_or_arrives_counts_and_one_that_goes_does_not() {
    for hooks in [".hk", "REPO/.hk", "sub/../.hk"] {
        let folder = with_hooks_in(hooks, &[(".hk/pre-push", OWN), ("a.txt", "one\n")]);
        assert_eq!(picked(&folder, &[(".hk/pre-push", NEW), (".hk/post-commit", NEW), ("a.txt", "two\n")]), [".hk/pre-push", ".hk/post-commit"], "{hooks}");
        assert!(picked(&folder, &[("a.txt", "two\n")]).is_empty(), "{hooks}");
    }
}

#[test]
fn a_file_beside_the_hooks_folder_is_no_hook() {
    let folder = with_hooks_in(".hk", &[(".hk/pre-push", OWN)]);
    assert!(picked(&folder, &[(".hk/pre-push", OWN), (".hk2/pre-push", NEW), ("x/.hk/pre-push", NEW)]).is_empty());
}

#[cfg(unix)]
mod through_links {
    use super::*;

    #[test]
    fn a_link_to_the_hooks_folder_that_leads_elsewhere_counts() {
        let folder = with_hooks_in(".hk", &[(".hk", "-> dot"), ("dot/post-commit", OWN)]);
        assert_eq!(picked(&folder, &[(".hk", "-> e"), ("dot/post-commit", OWN), ("e/post-commit", NEW)]), [".hk", "e/post-commit"]);
        assert_eq!(picked(&folder, &[(".hk/post-commit", NEW), ("dot/post-commit", OWN)]), [".hk/post-commit"]);
        assert_eq!(picked(&folder, &[(".hk", "-> dot"), ("dot/post-commit", NEW), ("e/post-commit", NEW)]), ["dot/post-commit"]);
    }

    #[test]
    fn a_link_further_up_the_way_counts() {
        let folder = with_hooks_in("tools/hooks", &[("tools", "-> one"), ("one/hooks/post-commit", OWN)]);
        assert_eq!(picked(&folder, &[("tools", "-> two"), ("one/hooks/post-commit", OWN), ("two/hooks/post-commit", NEW)]), ["tools", "two/hooks/post-commit"]);
    }

    #[test]
    fn the_file_a_linked_hook_leads_to_counts() {
        let folder = with_hooks_in(".hk", &[(".hk/post-commit", "-> ../scripts/run"), ("scripts/run", OWN), ("scripts/other", OWN)]);
        assert_eq!(picked(&folder, &[(".hk/post-commit", "-> ../scripts/run"), ("scripts/run", NEW), ("scripts/other", NEW)]), ["scripts/run"]);
        assert_eq!(picked(&folder, &[(".hk/post-commit", "-> ../scripts/new"), ("scripts/new", NEW)]), [".hk/post-commit", "scripts/new"]);
    }

    #[test]
    fn a_hook_of_the_git_folder_that_leads_into_the_files_counts() {
        let folder = Folder::new("git-hooks");
        folder.commit(&[("scripts/run", OWN)]);
        folder.link(&folder.repo.join(".git/hooks/pre-push"), "../../scripts/run");
        assert_eq!(picked(&folder, &[("scripts/run", NEW), ("scripts/other", NEW)]), ["scripts/run"]);
    }

    #[test]
    fn a_way_that_ends_in_the_folder_above_or_the_same_counts() {
        for (hooks, link) in [("sub/..", None), (".hk", Some("-> .")), ("dot/hk", Some("-> ..")), ("./", None)] {
            let mut files = vec![("sub/s.txt", "s\n"), ("dot/d.txt", "d\n"), ("a.txt", "one\n")];
            files.extend(link.map(|link| (hooks, link)));
            let folder = with_hooks_in(hooks, &files);
            files.push(("post-commit", NEW));
            assert!(picked(&folder, &files).contains(&"post-commit".to_string()), "{hooks}");
        }
        let folder = with_hooks_in(".hk/sub/..", &[(".hk/sub/s.txt", "s\n"), ("a.txt", "one\n")]);
        assert_eq!(picked(&folder, &[(".hk/sub/s.txt", "s\n"), ("a.txt", "two\n"), (".hk/post-commit", NEW)]), [".hk/post-commit"]);
    }

    #[test]
    fn a_folder_that_holds_the_repository_counts_every_file() {
        let files = [("a.txt", "one\n"), ("up", "-> .."), ("lib/run", OWN)];
        for hooks in ["..", "../..", "/", "up", "lib/../.."] {
            let folder = with_hooks_in(hooks, &files);
            assert_eq!(picked(&folder, &[("a.txt", "one\n"), ("up", "-> .."), ("lib/run", NEW)]), ["lib/run"], "{hooks}");
        }
        for beside in ["../beside", "../../beside"] {
            let folder = with_hooks_in(beside, &files);
            assert!(picked(&folder, &[("a.txt", "one\n"), ("up", "-> .."), ("lib/run", NEW)]).is_empty(), "{beside}");
        }
    }

    #[test]
    fn a_link_of_your_own_that_the_update_puts_a_folder_over_counts() {
        let folder = with_hooks_in(".hk", &[(".gitignore", "/.hk\n"), ("mine/post-commit", OWN)]);
        let landing = folder.landing_of(&[(".gitignore", "\n"), ("mine/post-commit", OWN), (".hk/post-commit", NEW)]);
        folder.link(&folder.repo.join(".hk"), "mine");
        assert_eq!(hook_files(&folder.git, &folder.repo, &landing).unwrap(), [".hk/post-commit"]);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_name_that_only_looks_the_same_hides_no_link() {
        let folder = with_hooks_in("Kit/hk", &[("a.txt", "one\n")]);
        for twin in ["text\n", "-> a.txt"] {
            let update = [("a.txt", "one\n"), ("Kit", "-> e"), ("e/hk/post-commit", NEW), ("\u{212A}it", twin)];
            assert!(picked(&folder, &update).contains(&"e/hk/post-commit".to_string()), "{twin}");
        }
    }
}

#[test]
fn a_linked_working_tree_runs_the_hooks_of_the_repository() {
    let folder = Folder::new("worktree");
    folder.commit(&[("a.txt", "one\n")]);
    let beside = folder.beside("trees").join("second");
    support::fixture_git(&folder.git.inherited, &folder.repo, &["worktree", "add", "-q", "--detach", &beside.to_string_lossy()], &[]);
    let hooks = hooks_folder(&folder.git, &beside).unwrap();
    assert_eq!(real_path(&hooks), real_path(&folder.repo.join(".git/hooks")));
}

#[test]
fn a_whole_path_in_other_letters_counts_where_the_disk_reads_it_the_same() {
    let folder = Folder::new("letters");
    folder.commit(&[(".hk/post-commit", OWN)]);
    let hooks = folder.repo.join(".hk").to_string_lossy().to_uppercase();
    support::fixture_git(&folder.git.inherited, &folder.repo, &["config", "core.hooksPath", &hooks], &[]);
    let expected: &[&str] = if folder.repo.join(".HK").exists() { &[".hk/post-commit"] } else { &[] };
    assert_eq!(hook_files(&folder.git, &folder.repo, &folder.landing_of(&[(".hk/post-commit", NEW)])).unwrap(), expected);
}
