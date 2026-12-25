//! Tests that the files of an update get each name a link gives them, tracked or not, and no other name.

#![cfg(unix)]

#[allow(dead_code)]
mod support {
    pub mod clean_trees_shelf;
    pub mod judged_scans;
    pub mod real_repositories;
}

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_engine::scan::with_names_through_links;
use saw_git::{Folders, Git};
use saw_git::repository_queries::RepositoryQueries;
use saw_platform::sandbox::Isolated;
use support::judged_scans::repository;
use support::real_repositories::git;

/// Write files with their text and links with their targets, and have git track all that is not ignored.
fn holding(isolated: &Isolated, repo: &Path, files: &[&str], links: &[(&str, &str)]) {
    let made = |name: &str| {
        fs::create_dir_all(repo.join(name).parent().unwrap()).unwrap();
        repo.join(name)
    };
    files.iter().for_each(|file| fs::write(made(file), "x").unwrap());
    links.iter().for_each(|(link, target)| symlink(target, made(link)).unwrap());
    git(isolated, repo, &["add", "-A"]);
}

/// Name the files of an update that changed one file, by every name.
fn named(isolated: &Isolated, repo: &Path, changed: &str) -> Vec<String> {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let names = with_names_through_links(&RepositoryQueries::new(&git, None, repo), repo, BTreeSet::from([PathBuf::from(changed)])).unwrap();
    names.iter().map(|name| name.display().to_string()).collect()
}

#[test]
fn a_changed_file_gets_the_names_of_tracked_and_ignored_links() {
    let isolated = Isolated::new("names-through-links").unwrap();
    let repo = repository(&isolated);
    fs::write(repo.join(".gitignore"), "/.vscode\n/app/.vscode\n").unwrap();
    holding(&isolated, &repo, &["tools/kept/tasks.json", "tools/other/tasks.json", "app/index.js", "lib/index.js"], &[
        (".vscode", "tools/kept"),
        ("app/.vscode/tasks.json", "../../tools/kept/tasks.json"),
        ("lib/.vscode", "../tools/kept"),
        ("lib/.claude", "../tools/kept"),
        ("docs", "tools/kept"),
        ("packages/.vscode", "../tools/other"),
    ]);
    let expected = [".vscode/tasks.json", "app/.vscode/tasks.json", "lib/.vscode/tasks.json", "tools/kept/tasks.json"];
    assert_eq!(named(&isolated, &repo, "tools/kept/tasks.json"), expected);
}

#[test]
fn a_changed_link_names_the_files_behind_it() {
    let isolated = Isolated::new("names-of-a-changed-link").unwrap();
    let repo = repository(&isolated);
    holding(&isolated, &repo, &["tools/kept/tasks.json", "tools/kept/settings.json", "tools/kept/readme.md"], &[(".vscode", "tools/kept")]);
    assert_eq!(named(&isolated, &repo, ".vscode"), [".vscode", ".vscode/settings.json", ".vscode/tasks.json"]);
}
