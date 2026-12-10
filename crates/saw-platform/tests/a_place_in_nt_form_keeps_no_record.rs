//! Tests that a Windows place written in its NT form, `\??\`, is never resolved, lies inside a
//! repository, and keeps no record, while the same place written plainly resolves.

#![cfg(windows)]

use std::path::{Path, PathBuf};

use saw_platform::programs::git::inside_a_repository::{placement_of, resolved_place, Placement};
use saw_platform::programs::git::{Folders, Git};
use saw_platform::records::{NotKept, Records};
use saw_platform::sandbox::Isolated;

/// Write a path in its NT form. Takes the path. Returns it starting `\??\`.
fn in_nt_form(path: &Path) -> PathBuf {
    let plain = path.to_string_lossy();
    PathBuf::from(format!(r"\??\{}", plain.trim_start_matches(r"\\?\")))
}

/// Give a git handle for a sandbox. Takes the sandbox. Returns the handle.
fn git_for(isolated: &Isolated) -> Git {
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    Git::new(folders, isolated.sandbox().env().variables().clone())
}

#[test]
fn a_place_in_nt_form_is_never_resolved_and_lies_inside() {
    let isolated = Isolated::new("nt-form").unwrap();
    let plain = isolated.root().join("cache");
    let written = in_nt_form(&plain);
    assert!(written.to_string_lossy().starts_with(r"\??\"), "{written:?}");
    assert_eq!(resolved_place(&written), None);
    assert!(matches!(placement_of(&git_for(&isolated), None, &written), Placement::Inside));
    assert!(resolved_place(&plain).is_some());
}

#[test]
fn a_record_folder_in_nt_form_keeps_nothing() {
    let isolated = Isolated::new("nt-records").unwrap();
    let git = git_for(&isolated);
    let folder = in_nt_form(&isolated.root().join("cache").join("saw"));
    let records = Records::new(&folder, &git);
    assert_eq!(records.kept(), Err(NotKept::default()));
    assert_eq!(records.kept_for(&folder.join("push-record").join("key.json")), Err(NotKept::default()));
}
