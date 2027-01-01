//! `saw scan <folder>` judges the files in the folder that no repository below it holds, beside
//! those repositories, and a bare run still judges repositories alone.

#![cfg(unix)]

mod support;

use std::fs;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use serde_json::Value as Json;
use support::payload_repository::{git, loader_line, ran, saw};

/// Give each target the report names with its verdict and the paths of its findings, each once.
fn judged(report: &[u8]) -> Vec<(String, String, Vec<String>)> {
    let document: Json = serde_json::from_slice(report).expect("a JSON report");
    let mut targets: Vec<(String, String, Vec<String>)> = document["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            let mut paths: Vec<String> = result["findings"].as_array().unwrap().iter().map(|finding| finding["path"].as_str().unwrap().to_string()).collect();
            paths.sort();
            paths.dedup();
            (result["target"].as_str().unwrap().to_string(), result["verdict"].as_str().unwrap().to_string(), paths)
        })
        .collect();
    targets.sort();
    targets
}

/// Make a repository with one empty commit in a folder.
fn empty_repository(sandbox: &Isolated, folder: &Path) {
    fs::create_dir_all(folder).unwrap();
    git(sandbox, folder, &["init", "-q", "-b", "main"]);
    git(sandbox, folder, &["commit", "-q", "--allow-empty", "-m", "first"]);
}

fn verdicts(targets: &[(String, String, Vec<String>)]) -> Vec<&str> {
    targets.iter().map(|(_, verdict, _)| verdict.as_str()).collect()
}

#[test]
fn a_folder_inside_a_repository_is_judged_beside_the_repository_below_it() {
    let sandbox = Isolated::new("own-files-inside").unwrap();
    let app = fs::canonicalize(sandbox.root()).unwrap().join("app");
    fs::create_dir_all(app.join("lib")).unwrap();
    git(&sandbox, &app, &["init", "-q", "-b", "main"]);
    fs::write(app.join("lib/bad.js"), loader_line()).unwrap();
    empty_repository(&sandbox, &app.join("lib/nested"));
    git(&sandbox, &app, &["add", "lib/bad.js"]);
    git(&sandbox, &app, &["commit", "-q", "-m", "app"]);
    let done = saw(&sandbox, &app, &["scan", "lib", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    assert!(targets.iter().any(|(_, verdict, paths)| verdict == "infected" && paths == &["lib/bad.js".to_string()]), "{targets:?} {}", done.said());
    assert!(targets.iter().any(|(target, verdict, _)| target.ends_with("lib/nested") && verdict == "clean"), "{targets:?}");
}

#[test]
fn a_loose_file_beside_a_repository_is_judged_and_the_repository_once() {
    let sandbox = Isolated::new("own-files-plain").unwrap();
    let plain = fs::canonicalize(sandbox.root()).unwrap().join("plain");
    empty_repository(&sandbox, &plain.join("repo"));
    fs::write(plain.join("repo/inner.js"), loader_line()).unwrap();
    fs::write(plain.join("loose.js"), loader_line()).unwrap();
    let done = saw(&sandbox, &plain, &["scan", ".", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    let mut found: Vec<&String> = targets.iter().flat_map(|(_, _, paths)| paths).collect();
    found.sort();
    assert_eq!(found, vec!["inner.js", "loose.js"], "{targets:?} {}", done.said());
    assert_eq!(verdicts(&targets), vec!["infected", "infected"], "{targets:?}");
}

#[test]
fn a_folder_of_clean_repositories_and_clean_files_stays_clean() {
    let sandbox = Isolated::new("own-files-clean").unwrap();
    let plain = fs::canonicalize(sandbox.root()).unwrap().join("plain");
    empty_repository(&sandbox, &plain.join("one"));
    empty_repository(&sandbox, &plain.join("two"));
    fs::write(plain.join("notes.md"), "# notes\n").unwrap();
    let done = saw(&sandbox, &plain, &["scan", ".", "--json", "--no-advisories"], None);
    let targets = judged(&done.stdout);
    assert_eq!(verdicts(&targets), vec!["clean", "clean", "clean"], "{targets:?} {}", done.said());
}

#[test]
fn a_bare_run_judges_the_repositories_under_the_home_folder_alone() {
    let sandbox = Isolated::new("own-files-bare").unwrap();
    let home = fs::canonicalize(sandbox.root()).unwrap().join("home");
    empty_repository(&sandbox, &home.join("dev/one"));
    fs::write(home.join("dev/notes.md"), "# notes\n").unwrap();
    let done = saw(&sandbox, &home, &["scan", "--json", "--no-advisories"], None);
    let targets: Vec<String> = judged(&done.stdout).into_iter().map(|(target, _, _)| target).collect();
    assert_eq!(targets, vec!["~/dev/one".to_string()], "{}", done.said());
}

/// Give each target the report names with its error, none for a target that was read.
fn errors(report: &[u8]) -> Vec<(String, Option<String>)> {
    let document: Json = serde_json::from_slice(report).expect("a JSON report");
    let results = document["results"].as_array().unwrap().iter();
    results.map(|result| (result["target"].as_str().unwrap().to_string(), result["error"].as_str().map(str::to_string))).collect()
}

#[test]
fn a_folder_that_holds_only_repositories_gives_those_alone() {
    let sandbox = Isolated::new("only-repositories").unwrap();
    let projects = fs::canonicalize(sandbox.root()).unwrap().join("projects");
    empty_repository(&sandbox, &projects.join("one"));
    empty_repository(&sandbox, &projects.join("team/two"));
    fs::create_dir_all(projects.join("empty/inner")).unwrap();
    let done = saw(&sandbox, &projects, &["scan", ".", "--json", "--no-advisories"], None);
    let mut targets = errors(&done.stdout);
    targets.sort();
    assert_eq!(targets.len(), 2, "{targets:?} {}", done.said());
    assert!(targets[0].0.ends_with("projects/one") && targets[1].0.ends_with("projects/team/two"), "{targets:?}");
    assert!(targets.iter().all(|(_, error)| error.is_none()) && done.success(), "{targets:?} {}", done.said());
}

#[test]
fn a_folder_with_no_file_to_read_beside_its_repositories_is_not_a_failed_scan() {
    let sandbox = Isolated::new("beside-repositories").unwrap();
    let root = fs::canonicalize(sandbox.root()).unwrap();
    for (name, placing) in [("linked", "ln -s one current"), ("installed", "mkdir -p node_modules/left"), ("pipe", "mkfifo pipe")] {
        let folder = root.join(name);
        empty_repository(&sandbox, &folder.join("one"));
        assert!(ran(&sandbox, Path::new("/bin/sh"), &["-c", placing], &folder, None).success(), "{placing}");
        let done = saw(&sandbox, &folder, &["scan", ".", "--json", "--no-advisories"], None);
        let targets = errors(&done.stdout);
        assert!(targets.len() == 2 && targets.iter().all(|(_, error)| error.is_none()) && done.success(), "{name}: {targets:?} {}", done.said());
    }
    let app = root.join("app");
    empty_repository(&sandbox, &app);
    empty_repository(&sandbox, &app.join("lib/one"));
    let done = saw(&sandbox, &app, &["scan", "lib", "--json", "--no-advisories"], None);
    assert!(errors(&done.stdout).iter().all(|(_, error)| error.is_none()) && done.success(), "{}", done.said());
}

#[test]
fn a_folder_with_a_star_in_its_name_is_judged_whatever_lies_in_the_folder_its_name_starts_with() {
    let sandbox = Isolated::new("star-in-the-name").unwrap();
    let root = fs::canonicalize(sandbox.root()).unwrap().join("work");
    empty_repository(&sandbox, &root.join("a/one"));
    fs::create_dir_all(root.join("a*b/c")).unwrap();
    fs::create_dir_all(root.join("a*empty")).unwrap();
    fs::write(root.join("a*b/c/index.js"), loader_line()).unwrap();
    empty_repository(&sandbox, &root.join("a*repo"));
    fs::write(root.join("a*repo/index.js"), loader_line()).unwrap();
    std::os::unix::fs::symlink("a*b", root.join("a*link")).unwrap();
    for named in ["a*b", "a*b/c", "a*repo", "a*link"] {
        let done = saw(&sandbox, &root, &["scan", named, "--json", "--no-advisories"], None);
        assert!(judged(&done.stdout).iter().any(|(_, verdict, paths)| verdict == "infected" && !paths.is_empty()), "{named}: {}", done.said());
    }
    let empty = saw(&sandbox, &root, &["scan", "a*empty", "--json", "--no-advisories"], None);
    assert!(errors(&empty.stdout).iter().any(|(target, error)| target.ends_with("a*empty") && error.is_some()), "{}", empty.said());
}

#[test]
fn a_folder_that_cannot_be_opened_beside_the_repositories_keeps_the_scan_from_being_clean() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Isolated::new("closed-beside-repositories").unwrap();
    let projects = fs::canonicalize(sandbox.root()).unwrap().join("projects");
    empty_repository(&sandbox, &projects.join("one"));
    let closed = projects.join("closed");
    fs::create_dir_all(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let opened_anyway = fs::read_dir(&closed).is_ok();
    let done = saw(&sandbox, &projects, &["scan", ".", "--json", "--no-advisories"], None);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    let targets = errors(&done.stdout);
    assert!(opened_anyway || (!done.success() && targets.iter().any(|(_, error)| error.is_some())), "{targets:?} {}", done.said());
}

#[test]
fn a_folder_with_a_star_in_its_name_is_judged_beside_a_closed_folder_its_name_matches() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Isolated::new("star-beside-a-closed-folder").unwrap();
    for (case, repository_beside) in [("alone", false), ("repository", true)] {
        let root = fs::canonicalize(sandbox.root()).unwrap().join(case);
        let closed = root.join("qXl");
        fs::create_dir_all(&closed).unwrap();
        fs::create_dir_all(root.join("q*l")).unwrap();
        fs::write(root.join("q*l/index.js"), loader_line()).unwrap();
        if repository_beside {
            empty_repository(&sandbox, &root.join("one"));
        }
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        let opened_anyway = fs::read_dir(&closed).is_ok();
        let done = saw(&sandbox, &root, &["scan", "q*l", "--json", "--no-advisories"], None);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(judged(&done.stdout).iter().any(|(_, verdict, paths)| verdict == "infected" && !paths.is_empty()), "{case}: {}", done.said());
        assert!(opened_anyway || errors(&done.stdout).iter().any(|(target, error)| target.ends_with("qXl") && error.is_some()), "{case}: {}", done.said());
    }
}
