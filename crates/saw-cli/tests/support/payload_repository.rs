//! Repositories with and without a payload saw confirms, and saw and git run in them.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;

use super::{Output, real_git, sandbox_path, sandbox_variables, variable};

const SAW: &str = env!("CARGO_BIN_EXE_saw");
pub const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples.
pub fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Run a program in a folder with the sandbox's variables, fed some input.
pub fn ran(sandbox: &Isolated, program: &Path, args: &[&str], folder: &Path, input: Option<&[u8]>) -> Output {
    let mut environment: BTreeMap<_, _> = sandbox_variables(sandbox).into_iter().collect();
    environment.extend([variable("PATH", sandbox_path(sandbox)), variable("GIT_CONFIG_NOSYSTEM", "1")]);
    let asker = FolderAsker { folder: folder.to_path_buf(), environment, input: input.map(<[u8]>::to_vec), timeout: Duration::from_secs(300) };
    let argv: Vec<String> = std::iter::once(program.display().to_string()).chain(args.iter().map(|arg| arg.to_string())).collect();
    let done = asker.ask(&argv).expect("the program ran and finished in time");
    Output { code: done.code, stdout: done.stdout, stderr: done.stderr }
}

/// Run the real git in a repository with saw's hooks out of the way, giving what it printed.
pub fn git(sandbox: &Isolated, repo: &Path, args: &[&str]) -> String {
    let settings = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
    let argv: Vec<&str> = settings.iter().chain(args).copied().collect();
    let done = ran(sandbox, &real_git(sandbox), &argv, repo, None);
    assert!(done.success(), "git {args:?}: {}", done.said());
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

/// Run saw in a folder, fed some input.
pub fn saw(sandbox: &Isolated, repo: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    ran(sandbox, Path::new(SAW), args, repo, input)
}

/// Make a repository with one clean commit, giving its folder.
pub fn repository(sandbox: &Isolated) -> PathBuf {
    repository_named(sandbox, OsStr::new("repo"))
}

/// Make a repository with one clean commit in a folder of this name, giving the folder.
pub fn repository_named(sandbox: &Isolated, name: &OsStr) -> PathBuf {
    let repo = fs::canonicalize(sandbox.root()).unwrap().join(name);
    fs::create_dir_all(&repo).unwrap();
    git(sandbox, &repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("index.js"), "module.exports = 1;\n").unwrap();
    git(sandbox, &repo, &["add", "-A"]);
    git(sandbox, &repo, &["commit", "-q", "-m", "first"]);
    repo
}

/// Commit the payload under `dist/`, giving the new commit.
pub fn commit_the_payload(sandbox: &Isolated, repo: &Path) -> String {
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::write(repo.join("dist/index.js"), loader_line()).unwrap();
    git(sandbox, repo, &["add", "-A"]);
    git(sandbox, repo, &["commit", "-q", "-m", "bundle"]);
    git(sandbox, repo, &["rev-parse", "HEAD"])
}

