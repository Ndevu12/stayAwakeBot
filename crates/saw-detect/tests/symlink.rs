//! The symlink matcher's path rules: write sinks, git's own folders and stored-link walks.

use std::collections::BTreeMap;

use saw_detect::matchers::symlink::{landings, normalised};
use saw_detect::write_sinks::{control_exec_sink, sink_label};
use saw_utils::encodings::surrogate_text::SurrogateText;

#[test]
fn a_link_into_a_system_unit_folder_names_startup() {
    assert_eq!(sink_label("x", "/etc/systemd/system/evil.service"), Ok(Some("startup/persistence")));
    assert_eq!(sink_label("x", "/etc/systemd/systemx"), Ok(None));
    assert_eq!(sink_label("../../.SSH/id", "/repo/x"), Ok(Some("SSH keys/config (~/.ssh)")));
}

#[test]
fn git_runs_code_from_hooks_settings_and_nested_control_folders() {
    let exec_sink = |landing: &str, known: &[&str]| control_exec_sink(&landing.into(), &known.iter().map(|named| SurrogateText::from(*named)).collect::<Vec<_>>());
    assert!(exec_sink("/r/.git", &[]));
    assert!(exec_sink("/r/.GIT/Hooks/pre-commit", &[]));
    assert!(exec_sink("/r/.git/config", &[]));
    assert!(!exec_sink("/r/.git/config/x", &[]));
    assert!(exec_sink("/r/.git/modules/a/b", &[]));
    assert!(!exec_sink("/r/.git/objects", &[]));
    assert!(exec_sink("/elsewhere/hooks/x", &["/elsewhere/hooks"]));
    assert!(!exec_sink("/elsewhere/hooksx", &["/elsewhere/hooks"]));
}

#[cfg(unix)]
#[test]
fn a_folder_git_runs_from_is_named_by_every_byte_of_its_name() {
    let points = |text: &str, escaped: u32| SurrogateText::from_code_points(text.chars().map(u32::from).map(|point| if point == u32::from('#') { escaped } else { point }).collect());
    let hooks = [points("/e/hooks#", 0xDCFF)];
    assert!(control_exec_sink(&points("/e/hooks#/x", 0xDCFF), &hooks));
    assert!(!control_exec_sink(&points("/e/hooks#/x", 0xDCFE), &hooks));
    assert!(!control_exec_sink(&points("/e/hooks#/x", 0xFFFD), &hooks));
}

#[test]
fn paths_normalise_as_posix_paths_do() {
    assert_eq!(normalised(""), ".");
    assert_eq!(normalised("//a/../b/./c/"), "//b/c");
    assert_eq!(normalised("///a/.."), "/");
    assert_eq!(normalised("../a/../../b"), "../../b");
}

#[test]
fn a_stored_link_follows_the_links_beside_it() {
    let stored: BTreeMap<String, Vec<String>> =
        [("c/x", "y"), ("c/y", "../../.bashrc")].into_iter().map(|(path, target)| (path.to_string(), vec![target.to_string()])).collect();
    let landed: Vec<(String, bool)> = landings("c/x", "y", &stored).into_iter().collect();
    assert_eq!(landed, vec![("/.bashrc".to_string(), true)]);
}

#[cfg(unix)]
#[test]
fn a_link_on_disk_counts_one_character_for_each_byte_that_is_not_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use saw_detect::write_sinks::link_sink_label;
    let folder = |tail: &[u8]| {
        let mut bytes = b"/home/someone/.".to_vec();
        bytes.extend(std::iter::repeat_n(b'a', 62));
        bytes.extend_from_slice(tail);
        bytes.extend_from_slice(b"/bin/tool");
        bytes
    };
    let three_bytes = folder(b"\xf0\x9f\x98");
    let resolved = Path::new("/repo/x");
    assert_eq!(link_sink_label(Path::new(OsStr::from_bytes(&three_bytes)), resolved), Ok(None));
    assert_eq!(link_sink_label(Path::new(OsStr::from_bytes(&folder(b"\xff"))), resolved), Ok(Some("PATH executable dir")));
}
