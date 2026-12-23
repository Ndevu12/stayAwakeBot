//! Tests that a path on saw's command line names the file it was given, whatever bytes its name holds,
//! and that an argument that names no path must be text.

#![cfg(target_os = "linux")]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use saw_platform::sandbox::Isolated;
use support::Output;
use support::payload_repository::{commit_the_payload, ran, repository_named};

/// Run a shell line in the sandbox's folder, `$SAW` the built saw and `$E` a byte that is not UTF-8.
fn typed(sandbox: &Isolated, line: &str) -> Output {
    let script = format!("SAW=$0; E=$(printf '\\351'); {line}");
    ran(sandbox, Path::new("/bin/sh"), &["-c", &script, env!("CARGO_BIN_EXE_saw")], sandbox.root(), None)
}

/// Make `caf\xe9`, which holds the payload, beside `caf\xff`, which is clean.
fn two_names_alike(name: &str) -> Isolated {
    let sandbox = Isolated::new(name).unwrap();
    repository_named(&sandbox, OsStr::from_bytes(b"caf\xff"));
    let infected = repository_named(&sandbox, OsStr::from_bytes(b"caf\xe9"));
    commit_the_payload(&sandbox, &infected);
    sandbox
}

#[test]
fn every_way_to_name_a_target_scans_the_folder_it_names() {
    let sandbox = two_names_alike("bytes-target");
    for named in ["\"caf$E\"", "-p \"caf$E\"", "-p\"caf$E\"", "--path=\"caf$E\"", "\"caf$E*\"", "\"$PWD/caf$E\"", "-- \"caf$E\""] {
        let done = typed(&sandbox, &format!("\"$SAW\" scan {named}"));
        let report = String::from_utf8_lossy(&done.stdout).into_owned();
        assert_eq!(done.code, Some(1), "{named}: {report}{}", done.said());
        assert!(report.contains("1 targets"), "{named}: {report}");
    }
}

#[test]
fn a_fix_and_an_installed_hook_reach_the_repository_named() {
    let sandbox = two_names_alike("bytes-act");
    let fixed = typed(&sandbox, "\"$SAW\" fix \"caf$E\"");
    assert!(fixed.said().contains("removed dist"), "{}", fixed.said());
    assert!(!sandbox.root().join(OsStr::from_bytes(b"caf\xe9/dist")).exists());
    let installed = typed(&sandbox, "\"$SAW\" hook install \"caf$E\"");
    assert!(!installed.said().contains("does not exist"), "{}", installed.said());
    let absent = typed(&sandbox, "\"$SAW\" fix \"gone$E\"");
    assert!(absent.said().contains("no such path: gone"), "{}", absent.said());
}

#[test]
fn a_report_and_a_config_are_read_and_written_at_the_path_named() {
    let sandbox = two_names_alike("bytes-files");
    fs::write(sandbox.root().join(OsStr::from_bytes(b"saw\xe9.yml")), "settings:\n  exclude_dirs: [caf]\n").unwrap();
    let done = typed(&sandbox, "\"$SAW\" scan --config \"saw$E.yml\" --sarif \"out$E.sarif\" --reports-dir=\"reports$E\" \"caf$E\"");
    assert_eq!(done.code, Some(1), "{}", done.said());
    assert!(sandbox.root().join(OsStr::from_bytes(b"out\xe9.sarif")).is_file());
    assert!(sandbox.root().join(OsStr::from_bytes(b"reports\xe9/latest.json")).is_file());
    let missing = typed(&sandbox, "\"$SAW\" scan --config \"none$E.yml\" \"caf$E\"");
    assert_eq!(missing.code, Some(2), "{}", missing.said());
}

#[test]
fn an_argument_that_names_no_path_must_be_text() {
    let sandbox = Isolated::new("bytes-refused").unwrap();
    for (line, why) in [
        ("fix --branch \"caf$E\"", "saw fix: error: argument --branch: 'caf\\udce9' is not UTF-8 text"),
        ("search \"caf$E\"", "'caf\\udce9' is not UTF-8 text"),
        ("\"sc${E}n\"", "invalid choice: 'sc\\udce9n'"),
        ("scan \"--caf$E\"", "saw: error: unrecognized arguments: --caf\\udce9"),
    ] {
        let done = typed(&sandbox, &format!("\"$SAW\" {line}"));
        assert_eq!(done.code, Some(2), "{line}: {}", done.said());
        assert!(done.said().contains(why), "{line}: {}", done.said());
    }
}
