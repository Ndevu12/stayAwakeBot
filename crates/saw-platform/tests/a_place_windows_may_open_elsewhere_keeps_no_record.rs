//! Tests that a Windows place Windows may open somewhere other than where it resolves is never
//! resolved, lies inside a repository and keeps no record: a place in its NT form, `\??\`, one with a
//! folder name ending in a space or a dot, and one that passes through a link. A place written with
//! its drive is judged on that drive.

#![cfg(windows)]

use std::path::{Component, Path, PathBuf, Prefix};

use saw_platform::programs::git::inside_a_repository::{placement_of, resolved_place, Placement};
use saw_platform::programs::git::{Folders, Git};
use saw_platform::records::{NotKept, Records};
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::Isolated;

/// Write a path in its NT form. Takes the path. Returns it starting `\??\`.
fn in_nt_form(path: &Path) -> PathBuf {
    let plain = path.to_string_lossy();
    PathBuf::from(format!(r"\??\{}", plain.trim_start_matches(r"\\?\")))
}

/// Write a path under its own drive letter, without the verbatim prefix. Takes the path. Returns it.
fn with_its_drive(path: &Path) -> PathBuf {
    let letter = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => panic!("the sandbox lies on a drive: {path:?}"),
        },
        _ => panic!("the sandbox lies on a drive: {path:?}"),
    };
    let folders: PathBuf = path.components().skip_while(|part| matches!(part, Component::Prefix(_))).collect();
    PathBuf::from(format!("{}:", letter as char)).join(folders)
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
    assert_eq!(resolved_place(&plain), Some(real_path(&plain)));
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

#[test]
fn a_record_folder_written_with_its_drive_is_judged_on_that_drive() {
    let isolated = Isolated::new("drive-records").unwrap();
    let git = git_for(&isolated);
    let root = with_its_drive(isolated.root());
    let outside = root.join("cache").join("saw");
    let repository = root.join("repository");
    let inside = repository.join("cache").join("saw");
    for folder in [&outside, &inside, &repository.join(".git")] {
        std::fs::create_dir_all(folder).unwrap();
    }
    assert_eq!(Records::new(&outside, &git).kept(), Ok(()));
    assert_eq!(Records::new(&inside, &git).kept(), Err(NotKept::default()));
    assert!(matches!(placement_of(&git, None, &inside), Placement::Inside));
}

#[test]
fn a_folder_name_windows_keeps_ending_in_a_space_or_a_dot_is_never_resolved_outside_the_verbatim_form() {
    let isolated = Isolated::new("trailing").unwrap();
    let git = git_for(&isolated);
    let root = with_its_drive(isolated.root());
    assert!(keeps_a_trailing_name(&root.join("c ").join("cache")));
    assert!(!keeps_a_trailing_name(&root.join("c.").join("cache")));
    for trailing in ["c ", "c.", "c. ", "c.."] {
        let written = root.join(trailing).join("cache");
        if keeps_a_trailing_name(&written) {
            assert_eq!(resolved_place(&written), None, "{written:?}");
            assert!(matches!(placement_of(&git, None, &written), Placement::Inside), "{written:?}");
            assert_eq!(Records::new(&written.join("saw"), &git).kept(), Err(NotKept::default()), "{written:?}");
        } else {
            let opened = std::path::absolute(&written).unwrap();
            assert_eq!(resolved_place(&written), Some(real_path(&opened)), "{written:?}");
        }
        let verbatim = PathBuf::from(format!(r"\\?\{}", written.display()));
        assert_eq!(resolved_place(&verbatim), Some(real_path(&verbatim)), "{verbatim:?}");
    }
    for dotted in [r"\\?\{}\work\..\cache", r"\\?\{}\.\cache"] {
        let written = PathBuf::from(dotted.replace("{}", &root.display().to_string()));
        assert_eq!(resolved_place(&written), None, "{written:?}");
    }
    let last = root.join("cache.");
    assert_eq!(resolved_place(&last), Some(real_path(&last)));
}

#[test]
fn a_place_through_a_link_is_never_resolved_and_keeps_no_record() {
    let isolated = Isolated::new("through-a-link").unwrap();
    let git = git_for(&isolated);
    let root = with_its_drive(isolated.root());
    let repository = root.join("repository");
    std::fs::create_dir_all(repository.join(".git")).unwrap();
    std::fs::create_dir_all(root.join("work")).unwrap();
    std::os::windows::fs::symlink_dir(&repository, root.join("work").join("absolute")).expect("a folder link needs Developer Mode or an administrator");
    std::os::windows::fs::symlink_dir(Path::new("..").join("repository"), root.join("work").join("relative")).expect("a folder link needs Developer Mode or an administrator");
    for link in ["absolute", "relative"] {
        let written = root.join("work").join(link).join("cache");
        assert_eq!(resolved_place(&written), None, "{written:?}");
        assert!(matches!(placement_of(&git, None, &written), Placement::Inside), "{written:?}");
        assert_eq!(Records::new(&written.join("saw"), &git).kept(), Err(NotKept::default()), "{written:?}");
    }
    let plain = root.join("work").join("cache");
    assert_eq!(resolved_place(&plain), Some(real_path(&plain)));
}

/// Tell whether Windows keeps a folder name ending in a space or a dot in the place it opens for a
/// path. Takes the path. Returns the answer.
fn keeps_a_trailing_name(path: &Path) -> bool {
    std::path::absolute(path).unwrap().components().any(|part| matches!(part, Component::Normal(name) if name.to_string_lossy().ends_with([' ', '.'])))
}
