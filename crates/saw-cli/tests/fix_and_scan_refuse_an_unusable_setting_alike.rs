//! `saw fix` refuses a config setting it cannot use exactly as `saw scan` does, before it reads or
//! changes anything.

#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use support::{Output, sandbox_path, sandbox_variables, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");

fn saw(sandbox: &Isolated, args: &[&str], folder: &Path) -> Output {
    let mut environment: BTreeMap<_, _> = sandbox_variables(sandbox).into_iter().collect();
    environment.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input: None, timeout: Duration::from_secs(120) };
    let argv: Vec<String> = std::iter::once(SAW.to_string()).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("saw ran and finished in time");
    Output { code: done.code, stdout: done.stdout, stderr: done.stderr }
}

#[test]
fn fix_refuses_an_unusable_setting_as_scan_does_and_changes_nothing() {
    let sandbox = Isolated::new("fix-unusable-setting").unwrap();
    let folder = sandbox.folder("work").unwrap();
    let repo = folder.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("README.md"), "readme\n").unwrap();
    let config = folder.join("bad.yml");
    fs::write(&config, "settings:\n  max_file_bytes: lots\n").unwrap();
    let config = config.to_string_lossy().into_owned();
    let path = repo.to_string_lossy().into_owned();

    let scanned = saw(&sandbox, &["scan", "-c", &config, &path, "--no-stream"], &folder);
    let fixed = saw(&sandbox, &["fix", "-c", &config, "-p", &path, "--no-stream"], &folder);

    let refusal = |output: &Output| String::from_utf8_lossy(&output.stderr).lines().find(|line| line.contains("max_file_bytes")).map(str::to_string);
    assert!(refusal(&scanned).is_some(), "scan did not refuse the setting: {}", String::from_utf8_lossy(&scanned.stderr));
    assert_eq!(refusal(&fixed), refusal(&scanned), "fix refused otherwise than scan");
    assert_ne!(fixed.code, Some(0));
    assert_eq!(fixed.code, scanned.code);
    assert_eq!(fs::read_dir(&repo).unwrap().count(), 1, "fix changed the repository");
}
