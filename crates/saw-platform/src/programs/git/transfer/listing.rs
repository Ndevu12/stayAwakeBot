//! Lists the objects a transfer carries: what some objects reach, which of them a repository
//! lacks, and where a repository keeps its objects.

use std::path::{Path, PathBuf};

use crate::programs::git::{Context, Git, Request};

/// Write the lines git reads as revisions: each wanted object, then each known one excluded.
/// Takes the wanted and the known object ids. Returns the bytes.
pub fn revisions(wanted: &[String], known: &[String]) -> Vec<u8> {
    let lines: Vec<String> = wanted.iter().cloned().chain(known.iter().map(|id| format!("^{id}"))).collect();
    format!("{}\n", lines.join("\n")).into_bytes()
}

/// List every object the wanted objects reach in a saw-owned repository that the known ones do
/// not. Takes the git handle, the repository, and the wanted and known object ids. Returns the
/// object ids, or None when git cannot say.
pub fn reachable_objects(git: &Git, source: &Path, wanted: &[String], known: &[String]) -> Option<Vec<String>> {
    let mut request = Request::new(Context::SawOwned, Some(source), &["rev-list", "--objects", "--no-object-names", "--stdin"]);
    request.stdin = Some(revisions(wanted, known));
    let out = git.output(&request).ok()?;
    Some(lines(&out).map(first_word).collect())
}

/// List the objects a repository does not hold. Takes the git handle, the repository and the
/// object ids. Returns the ids it lacks, or None when git cannot say.
pub fn missing_objects(git: &Git, repo: &Path, ids: &[String]) -> Option<Vec<String>> {
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut request = Request::new(Context::Untrusted, Some(repo), &["cat-file", "--batch-check=%(objectname)"]);
    request.stdin = Some(format!("{}\n", ids.join("\n")).into_bytes());
    let out = git.output(&request).ok()?;
    Some(lines(&out).filter(|line| line.trim_ascii_end().ends_with(b" missing")).map(first_word).collect())
}

/// Find the folder a repository keeps its objects in, a linked checkout's main repository's for
/// one. Takes the git handle and the repository. Returns the absolute folder, or None when git
/// cannot say or it is not a folder.
pub fn object_directory(git: &Git, repo: &Path) -> Option<PathBuf> {
    let request = Request::new(Context::Untrusted, Some(repo), &["rev-parse", "--path-format=absolute", "--git-common-dir"]);
    let out = String::from_utf8(git.output(&request).ok()?).ok()?;
    let common = out.strip_suffix('\n').unwrap_or(&out);
    if common.is_empty() || common.contains('\n') {
        return None;
    }
    let objects = Path::new(common).join("objects");
    objects.is_dir().then_some(objects)
}

fn lines(out: &[u8]) -> impl Iterator<Item = &[u8]> {
    out.split(|byte| *byte == b'\n').filter(|line| !line.trim_ascii().is_empty())
}

fn first_word(line: &[u8]) -> String {
    let word = line.split(|byte| *byte == b' ').next().unwrap_or_default();
    String::from_utf8_lossy(word).into_owned()
}
