//! Tests the PATH saw looks the programs it starts up on, without entries that name no absolute
//! folder or lie in a folder saw or a command runs in that holds no system program folder.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::own_search_path::{LeftOut, entries_to_tell, program_path, split};
use saw_platform::sandbox::Isolated;
use saw_platform::search_paths::SearchRules;

fn path_of(entries: &[&Path]) -> OsString {
    env::join_paths(entries).unwrap()
}

fn shown(folder: &Path) -> String {
    folder.to_string_lossy().into_owned()
}

fn rules(working: &Path, home: &Path) -> SearchRules {
    SearchRules { working_folder: Some(working.to_path_buf()), home: home.to_path_buf(), windows: cfg!(windows) }
}

#[test]
fn a_folder_in_the_project_saw_runs_in_is_left_out_and_the_others_stay() {
    let isolated = Isolated::new("own-path-project").unwrap();
    let home = isolated.folder("home").unwrap();
    let project = isolated.folder("home/project").unwrap();
    let tools = isolated.folder("home/project/tools/bin").unwrap();
    let mine = isolated.folder("home/.local/bin").unwrap();
    let system = isolated.folder("system/bin").unwrap();
    let relative = PathBuf::from("relative-bin");
    let (kept, left_out) = split(&path_of(&[&tools, &relative, &system, &project, &mine]), &rules(&project, &home), &[]);
    assert_eq!(kept, vec![system, mine]);
    assert_eq!(left_out, LeftOut { not_absolute: vec!["relative-bin".into()], in_a_working_folder: vec![shown(&tools), shown(&project)] });
}

#[test]
fn a_folder_in_the_project_a_command_acts_on_is_left_out() {
    let isolated = Isolated::new("own-path-command-folder").unwrap();
    let home = isolated.folder("home").unwrap();
    let elsewhere = isolated.folder("home/elsewhere").unwrap();
    let project = isolated.folder("home/project").unwrap();
    let tools = isolated.folder("home/project/tools/bin").unwrap();
    let system = isolated.folder("system/bin").unwrap();
    let (kept, left_out) = split(&path_of(&[&tools, &system]), &rules(&elsewhere, &home), &[&project]);
    assert_eq!(kept, vec![system]);
    assert_eq!(left_out.in_a_working_folder, vec![shown(&tools)]);
}

#[test]
fn a_folder_in_the_project_named_in_other_letters_is_left_out_where_letters_are_one() {
    let isolated = Isolated::new("own-path-respelled").unwrap();
    let home = isolated.folder("home").unwrap();
    let project = isolated.folder("home/project").unwrap();
    isolated.folder("home/project/tools/bin").unwrap();
    let respelled = home.join("PROJECT").join("tools").join("bin");
    if !respelled.exists() {
        return;
    }
    let (kept, left_out) = split(&path_of(&[&respelled]), &rules(&project, &home), &[]);
    assert!(kept.is_empty(), "{kept:?}");
    assert_eq!(left_out.in_a_working_folder, vec![shown(&respelled)]);
}

#[test]
fn from_the_home_folder_only_the_home_folder_itself_is_left_out() {
    let isolated = Isolated::new("own-path-home").unwrap();
    let home = isolated.folder("home").unwrap();
    let mine = isolated.folder("home/.local/bin").unwrap();
    let relative = PathBuf::from("relative-bin");
    let (kept, left_out) = split(&path_of(&[&mine, &relative, &home]), &rules(&home, &home), &[]);
    assert_eq!(kept, vec![mine]);
    assert_eq!(left_out, LeftOut { not_absolute: vec!["relative-bin".into()], in_a_working_folder: vec![shown(&home)] });
}

#[test]
fn a_folder_in_a_project_outside_the_home_folder_is_left_out() {
    let isolated = Isolated::new("own-path-outside-home").unwrap();
    let home = isolated.folder("home").unwrap();
    let project = isolated.folder("elsewhere/project").unwrap();
    let tools = isolated.folder("elsewhere/project/tools/bin").unwrap();
    let (kept, left_out) = split(&path_of(&[&tools]), &rules(&project, &home), &[]);
    assert!(kept.is_empty(), "{kept:?}");
    assert_eq!(left_out.in_a_working_folder, vec![shown(&tools)]);
}

#[cfg(unix)]
#[test]
fn from_a_folder_that_holds_the_system_programs_every_absolute_folder_stays() {
    let isolated = Isolated::new("own-path-system").unwrap();
    let home = isolated.folder("home").unwrap();
    let system = Path::new("/usr");
    let folders = [Path::new("/usr/bin"), Path::new("/usr/local/bin")];
    let (kept, left_out) = split(&path_of(&folders), &rules(system, &home), &[system]);
    assert_eq!(kept, folders.map(Path::to_path_buf));
    assert!(left_out.is_empty(), "{left_out:?}");
}

#[test]
fn an_empty_entry_is_told_where_it_names_the_current_folder_and_handed_on_nowhere() {
    let isolated = Isolated::new("own-path-empty-entry").unwrap();
    let home = isolated.folder("home").unwrap();
    let system = isolated.folder("system/bin").unwrap();
    let path = path_of(&[&system, Path::new(""), Path::new("."), Path::new("")]);
    let told = |windows| entries_to_tell(&path, &SearchRules { windows, ..rules(&home, &home) }).not_absolute;
    assert_eq!(told(false), ["", ".", ""]);
    assert_eq!(told(true), ["."]);
    assert_eq!(program_path(&path_of(&[&system, Path::new("")]), &[]), Some(system.into_os_string()));
}
