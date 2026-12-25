//! Builds real repositories for the tests with the sandbox's git.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_git::real_git;
use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;

/// Run the sandbox's git in a repository with no system or global config, giving what it wrote.
pub fn git(isolated: &Isolated, repo: &Path, args: &[&str]) -> String {
    let inherited = isolated.sandbox().env().os_variables();
    let mut environment: BTreeMap<OsString, OsString> = inherited.clone();
    environment.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    environment.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    let asker = FolderAsker { folder: repo.to_path_buf(), environment, input: None, timeout: Duration::from_secs(120) };
    let program = real_git(inherited).expect("a git on the sandbox's PATH").display().to_string();
    let settings = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
    let argv: Vec<String> = std::iter::once(program).chain(settings.iter().chain(args).map(|arg| arg.to_string())).collect();
    let out = asker.ask(&argv).expect("git ran and finished in time");
    assert!(out.code == Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Give a sandbox folder the way a person names it on Windows, without the `\\?\` git cannot open.
pub fn as_typed(folder: PathBuf) -> PathBuf {
    folder.to_str().and_then(|text| text.strip_prefix(r"\\?\")).map_or_else(|| folder.clone(), PathBuf::from)
}

/// Store a content in a repository, giving its object's id.
pub fn stored(isolated: &Isolated, repo: &Path, content: &str) -> String {
    fs::write(repo.join(".git/content"), content).unwrap();
    git(isolated, repo, &["hash-object", "-w", "--no-filters", ".git/content"])
}

/// Write files into a folder and commit them.
pub fn committed(isolated: &Isolated, repo: &Path, files: &[(&str, &str)], message: &str) {
    for (name, text) in files {
        fs::write(repo.join(name), text).unwrap();
    }
    git(isolated, repo, &["add", "-A"]);
    git(isolated, repo, &["commit", "-q", "-m", message]);
}
