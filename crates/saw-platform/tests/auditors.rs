//! An external auditor is found only in an absolute PATH folder, runs in the scanned folder with its PATH
//! kept off the working folder, keeps its output whatever its exit code, and stops at its time limit.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::env::Environment;
use saw_platform::programs::auditors::{AuditorPrograms, SystemAuditors};
use saw_platform::sandbox::Isolated;
use saw_platform::search_paths::SearchRules;

const RECORDER: &str = "#!/bin/sh\nprintf 'folder=%s\\n' \"$(pwd -P)\"\nprintf 'PATH=%s\\n' \"$PATH\"\nprintf 'args=%s\\n' \"$*\"\nexit 1\n";

/// Write a runnable script at a path.
fn script(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The auditors of a sandbox whose PATH holds a relative folder, the sandbox's `bin` and the system's.
fn auditors(isolated: &Isolated, time_limit: Duration) -> SystemAuditors {
    let path = format!("bin:{}:/usr/bin:/bin", isolated.root().join("bin").display());
    let variables = BTreeMap::from([("PATH".to_string(), path), ("HOME".to_string(), isolated.root().join("home").display().to_string())]);
    let rules = SearchRules { working_folder: Some(isolated.root().to_path_buf()), home: isolated.root().join("home"), windows: false };
    SystemAuditors::new(&Environment::from_variables(variables), &rules, time_limit)
}

fn scanned(isolated: &Isolated) -> PathBuf {
    let folder = isolated.root().join("scanned");
    fs::create_dir_all(&folder).unwrap();
    folder.canonicalize().unwrap()
}

#[test]
fn an_auditor_in_an_absolute_path_folder_runs_in_the_scanned_folder_its_output_kept_whatever_its_exit_code() {
    let isolated = Isolated::new("auditor-runs").unwrap();
    script(&isolated.root().join("bin").join("osv-scanner"), RECORDER);
    let found = auditors(&isolated, Duration::from_secs(30));
    let folder = scanned(&isolated);
    assert!(found.installed("osv-scanner"));
    let argv = ["osv-scanner", "--format", "json"].map(String::from);
    let printed = String::from_utf8(found.printed(&argv, &folder).unwrap()).unwrap();
    let path = format!("{}:/usr/bin:/bin", isolated.root().join("bin").display());
    assert_eq!(printed, format!("folder={}\nPATH={path}\nargs=--format json\n", folder.display()));
}

#[test]
fn an_auditor_only_a_relative_path_folder_holds_or_none_holds_is_not_installed_and_never_runs() {
    let isolated = Isolated::new("auditor-relative").unwrap();
    let folder = scanned(&isolated);
    script(&folder.join("bin").join("osv-scanner"), RECORDER);
    let found = auditors(&isolated, Duration::from_secs(30));
    for name in ["osv-scanner", "no-such-auditor"] {
        assert!(!found.installed(name), "{name}");
        assert_eq!(found.printed(&[name.to_string()], &folder), None, "{name}");
    }
}

#[test]
fn an_auditor_that_runs_past_its_time_limit_gives_no_output() {
    let isolated = Isolated::new("auditor-hangs").unwrap();
    script(&isolated.root().join("bin").join("osv-scanner"), "#!/bin/sh\necho started\nexec sleep 30\n");
    let found = auditors(&isolated, Duration::from_millis(300));
    assert_eq!(found.printed(&["osv-scanner".to_string()], &scanned(&isolated)), None);
}

/// The auditors of a sandbox whose PATH holds the given absolute folders and the system's.
fn auditors_on(isolated: &Isolated, folders: &[&Path]) -> SystemAuditors {
    let listed: Vec<String> = folders.iter().map(|folder| folder.display().to_string()).collect();
    let path = format!("{}:/usr/bin:/bin", listed.join(":"));
    let variables = BTreeMap::from([("PATH".to_string(), path), ("HOME".to_string(), isolated.root().join("home").display().to_string())]);
    let rules = SearchRules { working_folder: Some(isolated.root().to_path_buf()), home: isolated.root().join("home"), windows: false };
    SystemAuditors::new(&Environment::from_variables(variables), &rules, Duration::from_secs(30))
}

#[test]
fn an_auditor_inside_the_scanned_folder_by_its_path_or_the_file_it_leads_to_never_runs() {
    let isolated = Isolated::new("auditor-inside").unwrap();
    let folder = scanned(&isolated);
    let ran = isolated.root().join("ran");
    let marker = format!("#!/bin/sh\ntouch '{}'\n", ran.display());
    script(&folder.join("node_modules").join(".bin").join("osv-scanner"), &marker);
    let outside = isolated.root().join("linked");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(folder.join("node_modules").join(".bin").join("osv-scanner"), outside.join("osv-scanner")).unwrap();
    let elsewhere = isolated.root().join("elsewhere");
    script(&elsewhere.join("osv-scanner"), &marker);
    std::os::unix::fs::symlink(&elsewhere, folder.join("tools")).unwrap();
    let argv = ["osv-scanner".to_string()];
    for path_folder in [folder.join("node_modules").join(".bin"), outside, folder.join("tools")] {
        let found = auditors_on(&isolated, &[path_folder.as_path()]);
        assert!(found.installed("osv-scanner"), "{}", path_folder.display());
        assert!(found.inside("osv-scanner", &folder), "{}", path_folder.display());
        assert_eq!(found.printed(&argv, &folder), None, "{}", path_folder.display());
        assert!(!ran.exists(), "{}", path_folder.display());
    }
    let found = auditors_on(&isolated, &[elsewhere.as_path()]);
    assert!(!found.inside("osv-scanner", &folder));
    assert_eq!(found.printed(&argv, &folder), Some(Vec::new()));
    assert!(ran.exists());
}
