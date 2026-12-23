#![cfg(unix)]
//! Settings and repositories that git tells apart, by a name's case or by a line break in a folder's
//! name, start no program through the stand-in.

mod support;

use std::fs;

use saw_platform::sandbox::Isolated;
use saw_present::standin_messages;
use support::kept::Home;

#[test]
fn two_filters_whose_names_differ_in_case_alone_both_start_nothing() {
    let home = Home::new(Isolated::new("standin-filters-alike").unwrap());
    let repo = home.repository("repo");
    let (upper, lower) = (home.dir.join("clean-upper.sh"), home.dir.join("clean-lower.sh"));
    home.filter(&upper, "clean-upper");
    home.filter(&lower, "clean-lower");
    fs::write(repo.join(".gitattributes"), "upper.txt filter=A\nlower.txt filter=a\n").unwrap();
    home.real(&repo, &["config", "filter.A.clean", &upper.display().to_string()]);
    home.real(&repo, &["config", "filter.a.clean", &lower.display().to_string()]);
    fs::write(repo.join("upper.txt"), "one\n").unwrap();
    fs::write(repo.join("lower.txt"), "two\n").unwrap();
    home.standin(&repo, &["add", "upper.txt", "lower.txt"]);
    assert_eq!(home.ran(), "", "a filter the repository's settings name started");
}

#[test]
fn a_submodule_whose_folder_name_starts_with_a_line_break_starts_nothing() {
    let home = Home::new(Isolated::new("standin-submodule-line-break").unwrap());
    let source = home.repository("source");
    let repo = home.repository("repo");
    home.real(&repo, &["clone", "-q", &source.display().to_string(), "\nsub"]);
    home.real(&repo, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", "--name", "sub", &source.display().to_string(), "\nsub"]);
    home.real(&repo, &["commit", "-q", "-m", "sub"]);
    let sub = repo.join("\nsub");
    let program = home.dir.join("fsmonitor.sh");
    home.program(&program, "submodule-fsmonitor");
    home.real(&sub, &["config", "core.fsmonitor", &program.display().to_string()]);
    home.real(&sub, &["config", "core.untrackedCache", "false"]);
    fs::write(sub.join("new"), "y\n").unwrap();
    let done = home.standin(&repo, &["status", "--short"]);
    assert_eq!(home.ran(), "", "the submodule's program started");
    assert!(done.said().contains(standin_messages::ran_without_settings_not_checked()), "{}", done.said());
}
