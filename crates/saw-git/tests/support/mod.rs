//! Builds test repositories with the git on PATH, apart from the calls saw makes.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::time::Duration;

use saw_platform::programs::{self, Invocation};

const FIXTURE_ENVIRONMENT: [(&str, &str); 5] = [
    ("GIT_AUTHOR_NAME", "t"),
    ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
    ("GIT_COMMITTER_NAME", "t"),
    ("GIT_COMMITTER_EMAIL", "t@example.invalid"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
];
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(60);
const NO_UPKEEP: [&str; 4] = ["-c", "maintenance.auto=false", "-c", "gc.auto=0"];

/// Run git in a folder to build a fixture, with no upkeep of its own, paths after the arguments, and
/// read its trimmed output.
pub fn fixture_git(
    inherited: &BTreeMap<OsString, OsString>,
    folder: &Path,
    args: &[&str],
    paths: &[&OsStr],
) -> String {
    let mut env = inherited.clone();
    env.extend(
        FIXTURE_ENVIRONMENT
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value))),
    );
    let invocation = Invocation {
        program: saw_git::real_git(&env).expect("git is on PATH"),
        args: NO_UPKEEP.iter().chain(args).map(|arg| arg.to_string()).collect(),
        paths: paths.iter().map(|path| path.to_os_string()).collect(),
        env,
        cwd: Some(folder.to_path_buf()),
        timeout: FIXTURE_TIMEOUT,
        ..Invocation::default()
    };
    let done = programs::run(&invocation).expect("git ran");
    assert!(
        done.succeeded(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}
