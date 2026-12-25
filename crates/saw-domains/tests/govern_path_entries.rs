//! What a terminal runs is told from the entries of the system's PATH and the user's own, and an entry
//! that names no full folder makes the answer not known.

use saw_domains::govern::path_entries::{Entry, TerminalRuns, entries, files_run_for, found_outside, stored_variable, terminal_runs, with_variables};
use saw_domains::govern::users_path::as_a_terminal_gets;
use saw_platform::registry_value::{PLAIN_TEXT, RawValue, TEXT_WITH_VARIABLES};

const SAWS: &str = r"C:\Users\me\.config\saw\govern\bin";
const GIT: &str = r"C:\Program Files\Git\cmd";

fn stored(kind: u32, text: &str) -> RawValue {
    RawValue { kind, data: text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() }
}

fn holds(folder: &str) -> bool {
    folder.contains("Git")
}

fn runs(systems: &str, users: &str) -> TerminalRuns {
    terminal_runs(&entries(systems), &entries(users), SAWS, &holds)
}

#[test]
fn the_first_folder_that_holds_the_program_is_named() {
    let saws = format!(r"{SAWS};{GIT}");
    assert_eq!(runs(r"C:\Windows", &saws), TerminalRuns::TheStandin, "a git after saw's folder is passed over");
    assert_eq!(runs(&format!(r"{GIT}\;{GIT};D:\Git"), &saws), TerminalRuns::TheSystems(vec![format!(r"{GIT}\"), r"D:\Git".into()]));
    assert_eq!(runs("", &format!("{GIT};{}", SAWS.to_uppercase())), TerminalRuns::TheUsers(vec![GIT.into()]));
    assert_eq!(runs(GIT, r"C:\mine"), TerminalRuns::NoStandin);
    assert_eq!(runs(&format!("{SAWS};{GIT}"), GIT), TerminalRuns::TheStandin);
}

#[test]
fn spaces_and_quotes_around_an_entry_hide_no_git() {
    for entry in [format!(" {GIT}"), format!("\"{GIT}\""), format!(" \"{GIT}\" ")] {
        assert_eq!(runs(&format!(r"C:\Windows;{entry}"), SAWS), TerminalRuns::TheSystems(vec![GIT.into()]), "{entry:?}");
    }
}

#[test]
fn an_entry_that_names_no_full_folder_before_saws_makes_the_answer_not_known() {
    let quoted = [r#""C:\Program Files"\Git\cmd"#, r#"C:\"Program Files"\Git"#, r#""C:\Git"#, r#"C:\Git""#];
    for entry in [r"%UNSET%\Git", r"C:\%UNSET%\Git", r"\Git", r"~\Git", "Git", ".", r"C:Git"].into_iter().chain(quoted) {
        let not_known = TerminalRuns::NotKnown(vec![entry.into()]);
        assert_eq!(runs(&format!(r"C:\Windows;{entry}"), SAWS), not_known);
        assert_eq!(runs("", &format!("{entry};{SAWS}")), not_known);
        assert_eq!(runs("", &format!("{SAWS};{entry}")), TerminalRuns::TheStandin, "{entry} comes after saw's folder");
        assert_eq!(runs(&format!("{entry};{GIT}"), SAWS), TerminalRuns::TheSystems(vec![GIT.into()]), "a git before saw's folder decides");
    }
    assert_eq!(runs(";;", SAWS), TerminalRuns::TheStandin);
}

#[test]
fn a_tool_outside_saws_folder_is_found_missing_or_not_known() {
    let found = |path: &str| found_outside(&entries(path), SAWS, &|folder| holds(folder) || folder == SAWS);
    assert_eq!(found(&format!("{SAWS};{GIT}")), Some(true));
    assert_eq!(found(&format!(r"{SAWS};C:\Windows")), Some(false));
    assert_eq!(found(&format!(r"{SAWS};%UNSET%\Git")), None);
}

#[test]
fn a_variable_is_read_from_the_stored_ones_and_then_from_this_process() {
    let (systems, users) = ([("Tools".to_string(), r"%Drive%\Git".to_string())], [("DRIVE".to_string(), "D:".to_string())]);
    let variable = |name: &str| stored_variable(&[&systems, &users], name, &|name| (name == "HERE").then(|| r"C:\here".to_string()));
    assert_eq!(with_variables(r"%TOOLS%\cmd;%HERE%;%NONE%\x", &variable), r"D:\Git\cmd;C:\here;%NONE%\x");
    let itself = |name: &str| (name == "A").then(|| "%A%%A%".to_string());
    assert!(with_variables("%A%", &itself).len() < 100, "a variable that names itself ends");
    let read = |kind| as_a_terminal_gets(Some(&stored(kind, r"%HERE%\bin")), &variable).unwrap();
    assert_eq!((read(TEXT_WITH_VARIABLES), read(PLAIN_TEXT)), (r"C:\here\bin".to_string(), r"%HERE%\bin".to_string()));
    assert_eq!(entries(&read(PLAIN_TEXT)), [Entry::NoFullFolder(r"%HERE%\bin".into())]);
    assert_eq!(as_a_terminal_gets(None, &variable).as_deref(), Ok(""));
}

#[test]
fn a_script_counts_for_a_tool_whatever_endings_this_process_has() {
    for endings in [".EXE", "", ".EXE;.PY"] {
        let files = files_run_for("git", endings);
        assert!(["git.EXE", "git.CMD", "git.BAT", "git.COM", "git.ps1"].iter().all(|name| files.iter().any(|file| file == name)), "{endings}: {files:?}");
    }
    assert!(files_run_for("git", ".PY").contains(&"git.PY".to_string()));
}
