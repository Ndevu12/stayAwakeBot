//! The immutable flag is changed only on a folder itself, by the exact `chattr` command, and counts
//! as changed when `lsattr` reads it back changed. Neither is ever run as root.

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::ffi::OsString;

use saw_platform::host_denial::{clear_immutable_with, set_immutable_with};
use saw_platform::programs::{Finished, Invocation, RunError};
use saw_platform::sandbox::Isolated;

/// Answers each command with the next scripted exit code and output, and keeps every command asked.
struct Scripted {
    answers: RefCell<Vec<(Option<i32>, &'static str)>>,
    asked: RefCell<Vec<Vec<OsString>>>,
}

impl Scripted {
    fn new(answers: &[(Option<i32>, &'static str)]) -> Scripted {
        Scripted { answers: RefCell::new(answers.iter().rev().copied().collect()), asked: RefCell::new(Vec::new()) }
    }

    fn run(&self, invocation: &Invocation) -> Result<Finished, RunError> {
        let command = std::iter::once(invocation.program.clone().into_os_string()).chain(invocation.arguments().map(OsString::from)).collect();
        self.asked.borrow_mut().push(command);
        let (code, stdout) = self.answers.borrow_mut().pop().expect("a scripted answer");
        Ok(Finished { code, stdout: stdout.as_bytes().to_vec(), stderr: Vec::new() })
    }

    fn tools_asked(&self) -> Vec<String> {
        self.asked.borrow().iter().map(|command| format!("{} {}", command[0].to_string_lossy().rsplit('/').next().unwrap_or_default(), command[1].to_string_lossy())).collect()
    }
}

fn chattr_is_installed() -> bool {
    ["/usr/bin/chattr", "/bin/chattr", "/usr/sbin/chattr"].iter().any(|path| std::path::Path::new(path).is_file())
}

#[test]
fn the_flag_is_set_by_chattr_on_the_folder_itself_and_read_back() {
    if !chattr_is_installed() {
        return;
    }
    let isolated = Isolated::new("host-denial-set").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let script = Scripted::new(&[(Some(0), ""), (Some(0), "----i--------- x\n")]);
    assert!(set_immutable_with(&folder, &|invocation| script.run(invocation)));
    let asked = script.asked.borrow();
    assert_eq!(asked[0][1..], [OsString::from("+i"), "--".into(), folder.clone().into_os_string()]);
    assert_eq!(asked[1][1..], [OsString::from("-d"), "--".into(), folder.clone().into_os_string()]);
    assert_eq!(script.tools_asked(), ["chattr +i", "lsattr -d"]);
}

#[test]
fn a_refused_chattr_or_a_flag_left_unchanged_is_a_failure() {
    if !chattr_is_installed() {
        return;
    }
    let isolated = Isolated::new("host-denial-refused").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let refused = Scripted::new(&[(Some(1), "")]);
    assert!(!set_immutable_with(&folder, &|invocation| refused.run(invocation)));
    assert_eq!(refused.tools_asked(), ["chattr +i"]);
    let not_read_back = Scripted::new(&[(Some(0), ""), (Some(0), "-------------- x\n")]);
    assert!(!set_immutable_with(&folder, &|invocation| not_read_back.run(invocation)));
    let stopped = Scripted::new(&[(None, "")]);
    assert!(!set_immutable_with(&folder, &|invocation| stopped.run(invocation)));
}

#[test]
fn the_flag_is_cleared_by_chattr_and_counts_only_when_it_reads_back_clear() {
    if !chattr_is_installed() {
        return;
    }
    let isolated = Isolated::new("host-denial-clear").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let cleared = Scripted::new(&[(Some(0), ""), (Some(0), "-------------- x\n")]);
    assert!(clear_immutable_with(&folder, &|invocation| cleared.run(invocation)));
    assert_eq!(cleared.tools_asked(), ["chattr -i", "lsattr -d"]);
    let still_set = Scripted::new(&[(Some(0), ""), (Some(0), "----i--------- x\n")]);
    assert!(!clear_immutable_with(&folder, &|invocation| still_set.run(invocation)));
}

#[test]
fn nothing_is_run_for_a_link_a_file_or_a_missing_path() {
    let isolated = Isolated::new("host-denial-refuse").expect("sandbox");
    let folder = isolated.folder("folder").expect("folder");
    let file = isolated.file("file", b"x").expect("file");
    let link = isolated.root().join("link");
    std::os::unix::fs::symlink(&folder, &link).expect("link");
    let script = Scripted::new(&[]);
    for path in [&link, &file, &isolated.root().join("missing")] {
        assert!(!set_immutable_with(path, &|invocation| script.run(invocation)));
        assert!(!clear_immutable_with(path, &|invocation| script.run(invocation)));
    }
    assert!(script.asked.borrow().is_empty());
}
