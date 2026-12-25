//! A pager is handed the whole text through the shell, with saw's environment, its PATH kept off the
//! folder saw runs in. saw learns whether the pager took the text from how it ended and what it read.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_platform::programs::pager::{Pager, SystemPager, names_a_program, pager_took_it};
use saw_platform::sandbox::Isolated;
use saw_platform::search_paths::SearchRules;

const SHORT: &str = "line\n";

fn long_text() -> String {
    "line\n".repeat(100_000)
}

/// A pager started in a sandbox, PATH holding a relative folder before the system's own.
fn system_pager(isolated: &Isolated) -> SystemPager {
    let variables = BTreeMap::from([("PATH".to_string(), "bin:/usr/bin:/bin".to_string()), ("HOME".to_string(), isolated.root().join("home").display().to_string())]);
    let rules = SearchRules { working_folder: Some(isolated.root().to_path_buf()), home: isolated.root().join("home"), windows: false };
    SystemPager::new(&Environment::from_variables(variables), rules)
}

fn record(isolated: &Isolated) -> PathBuf {
    isolated.path("record").unwrap()
}

#[test]
fn a_pager_that_reads_everything_took_the_text() {
    let isolated = Isolated::new("pager-reads").unwrap();
    let pager = system_pager(&isolated);
    let record = record(&isolated);
    for text in [SHORT.to_string(), long_text()] {
        assert!(pager.took(&format!("cat > '{}'", record.display()), &text));
        assert_eq!(fs::read_to_string(&record).unwrap(), text);
    }
}

#[test]
fn a_pager_that_reads_part_and_ends_on_its_own_took_the_text() {
    let isolated = Isolated::new("pager-part").unwrap();
    let record = record(&isolated);
    assert!(system_pager(&isolated).took(&format!("head -c 10 > '{}'", record.display()), &long_text()));
    assert_eq!(fs::read_to_string(&record).unwrap(), "line\nline\n");
}

#[test]
fn a_pager_that_reads_nothing_fails_to_start_or_is_killed_did_not_take_the_text() {
    let isolated = Isolated::new("pager-left").unwrap();
    let pager = system_pager(&isolated);
    for command in ["exit 0", "exit 1", "/no/such/pager", "kill -9 $$", "read -r first; kill -9 $$"] {
        for text in [SHORT.to_string(), long_text()] {
            assert!(!pager.took(command, &text), "{command} with {} bytes", text.len());
        }
    }
}

#[test]
fn a_pager_command_that_does_not_split_into_words_is_never_started() {
    let isolated = Isolated::new("pager-unsplit").unwrap();
    let record = record(&isolated);
    assert!(!system_pager(&isolated).took(&format!("cat > '{}' \"", record.display()), SHORT));
    assert!(!record.exists());
    for (command, windows, names) in [("less -R", false, true), ("less \"-R", false, false), ("less \\", false, false), ("", false, false), (" ", false, false), ("\"C:\\Program Files\\less.exe\" -R", true, true), ("\"less -R", true, false), ("", true, false)] {
        assert_eq!(names_a_program(command, windows), names, "{command:?} by Windows' rules: {windows}");
    }
}

#[test]
fn the_pager_sees_saws_path_without_its_relative_folders() {
    let isolated = Isolated::new("pager-path").unwrap();
    let record = record(&isolated);
    assert!(system_pager(&isolated).took(&format!("cat > /dev/null; printf '%s' \"$PATH\" > '{}'", record.display()), SHORT));
    assert_eq!(fs::read_to_string(&record).unwrap(), "/usr/bin:/bin");
}

#[test]
fn how_a_pager_ended_and_what_it_read_say_whether_it_took_the_text() {
    let cases = [
        (Some(0), 100, 0, true),
        (Some(1), 100, 40, true),
        (Some(0), 100, 100, false),
        (None, 100, 0, false),
        (Some(126), 100, 0, false),
        (Some(127), 100, 0, false),
        (Some(128), 100, 0, true),
        (Some(137), 100, 0, false),
    ];
    for (code, went_in, left_unread, took) in cases {
        assert_eq!(pager_took_it(code, went_in, left_unread), took, "{code:?} {went_in} {left_unread}");
    }
}
