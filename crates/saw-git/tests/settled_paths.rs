//! Tests for settling a settings path into the one path every process opens.

#![cfg(unix)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use saw_git::operator_settings::file_settings_with_origin;
use saw_git::settled_paths::{names_per_process_path, settled_path};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

const HELPER: &[u8] = b"[credential]\n\thelper = !evil-helper\n";

#[test]
fn per_process_paths_are_named() {
    for named in ["/proc/self/cwd/g", "/proc/thread-self/cwd", "/proc/123/root/x", "/dev/fd/3", "/dev/stdin", "/dev/stderr"] {
        assert!(names_per_process_path(Path::new(named)), "{named}");
    }
    for plain in ["/proc/sys/x", "/dev/null", "/home/proc/self", "proc/self/cwd"] {
        assert!(!names_per_process_path(Path::new(plain)), "{plain}");
    }
}

#[test]
fn a_path_is_settled_through_its_links_with_a_missing_tail_kept() {
    let isolated = Isolated::new("settled-links").unwrap();
    let real = isolated.folder("real").unwrap();
    symlink(&real, isolated.root().join("link")).unwrap();
    assert_eq!(settled_path(&isolated.root().join("link/sub/../config")), Some(real.join("config")));
    assert_eq!(settled_path(&isolated.root().join("link/missing/config")), Some(real.join("missing/config")));
    assert_eq!(settled_path(Path::new("relative/config")), None);
}

#[test]
fn a_path_through_a_per_process_link_does_not_settle() {
    let isolated = Isolated::new("settled-per-process").unwrap();
    for (name, target) in [("cwd", "/proc/self/cwd/cfg"), ("fd", "/dev/fd/0"), ("stdin", "/dev/stdin")] {
        let link = isolated.root().join(name);
        symlink(target, &link).unwrap();
        assert_eq!(settled_path(&link), None, "{target}");
        assert_eq!(settled_path(&link.join("below")), None, "{target}");
    }
    let chained = isolated.root().join("chained");
    symlink(isolated.root().join("cwd"), &chained).unwrap();
    assert_eq!(settled_path(&chained), None);
}

#[test]
fn a_settings_file_linked_through_the_process_folder_is_unknown() {
    let isolated = Isolated::new("settled-settings").unwrap();
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
    let file: PathBuf = isolated.root().join("config");
    symlink("/proc/self/cwd/cfg", &file).unwrap();
    assert_eq!(file_settings_with_origin(&git, &file, &["--get-regexp", "credential"]), None);
    let readable = isolated.file("plain/config", HELPER).unwrap();
    assert_eq!(file_settings_with_origin(&git, &readable, &["--get-regexp", "credential"]).map(|found| found.len()), Some(1));
}
