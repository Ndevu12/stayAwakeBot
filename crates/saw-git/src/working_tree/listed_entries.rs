//! Reads what a checkout's index and current commit list for each path, and the blobs they name.

use std::collections::BTreeMap;
use std::path::Path;

use crate::calls::{CAT_FILE_BLOB, CONFIG_IGNORE_CASE, LS_FILES_STAGE, LS_TREE_ALL, REV_PARSE_ABSOLUTE_GIT_DIR, REV_PARSE_REVISION};
use crate::repository_queries::RepositoryQueries;
use crate::{Call, Git, Request};
use saw_platform::programs::Finished;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

/// A `(mode, object)` pair git lists for a path.
pub type Entry = (String, String);

/// Every entry git lists for each path, a conflict's stages among them.
pub type Entries = BTreeMap<SurrogateText, Vec<Entry>>;

/// Run one call in a repository, None when git could not run.
fn ran(git: &Git, repo: &Path, call: Call, stdin: Option<Vec<u8>>) -> Option<Finished> {
    let mut request = Request::new(Some(repo), call);
    request.stdin = stdin;
    git.run(&request).ok()
}

/// Read the output of a call that succeeded, None when git failed.
fn output(git: &Git, repo: &Path, call: Call, stdin: Option<Vec<u8>>) -> Option<Vec<u8>> {
    ran(git, repo, call, stdin).filter(Finished::succeeded).map(|done| done.stdout)
}

/// Tell whether HEAD names a commit, None when git could not run.
pub fn has_head(git: &Git, repo: &Path) -> Option<bool> {
    ran(git, repo, REV_PARSE_REVISION.with(&["HEAD^{commit}"]), None).map(|done| done.succeeded())
}

/// Tell whether git takes the folder for a repository, None when git could not run.
pub fn is_repository(git: &Git, repo: &Path) -> Option<bool> {
    ran(git, repo, REV_PARSE_ABSOLUTE_GIT_DIR.call(), None).map(|done| done.succeeded())
}

/// Name the repository's git directory, empty when git could not say.
pub fn git_dir(git: &Git, repo: &Path) -> String {
    output(git, repo, REV_PARSE_ABSOLUTE_GIT_DIR.call(), None).map(|out| String::from_utf8_lossy(&out).trim().to_string()).unwrap_or_default()
}

/// Build the key two spellings of one path meet under: composed, case-folded when the repository ignores case.
pub fn path_key(git: &Git, repo: &Path) -> impl Fn(&SurrogateText) -> SurrogateText + use<> {
    let folds = ignores_letter_case(git, repo);
    move |path: &SurrogateText| path.as_str().map_or_else(|| path.clone(), |text| SurrogateText::from(composed_path(text, folds)))
}

/// Tell whether git takes names that differ only in letter case for one file in a checkout of the repository.
pub fn ignores_letter_case(git: &Git, repo: &Path) -> bool {
    output(git, repo, CONFIG_IGNORE_CASE.call(), None).is_some_and(|out| String::from_utf8_lossy(&out).trim() == "true")
}

/// Read a stored blob's bytes, None when git could not.
pub fn blob(git: &Git, repo: &Path, object: &str) -> Option<Vec<u8>> {
    output(git, repo, CAT_FILE_BLOB.with(&[object]), None)
}

/// Split a NUL-separated listing into each record's fields and its path.
pub fn records(listed: &[u8]) -> Vec<(String, SurrogateText)> {
    listed
        .split(|byte| *byte == 0)
        .map(|record| match record.iter().position(|byte| *byte == b'\t') {
            Some(tab) => (String::from_utf8_lossy(&record[..tab]).into_owned(), decoded(&record[tab + 1..])),
            None => (String::from_utf8_lossy(record).into_owned(), SurrogateText::from("")),
        })
        .collect()
}

/// File each listed record's `(mode, object)` under its path.
pub fn entries_of(listed: &[u8], staged: bool) -> Entries {
    let mut found = Entries::new();
    for (meta, path) in records(listed) {
        let fields: Vec<&str> = meta.split_whitespace().collect();
        if path.view().is_empty() || fields.len() < 3 {
            continue;
        }
        let object = if staged { fields[1] } else { fields[2] };
        found.entry(path).or_default().push((fields[0].to_string(), object.to_string()));
    }
    found
}

/// List the index's entries, None when git failed.
pub fn index_entries(git: &Git, repo: &Path) -> Option<Entries> {
    entries_in_the_index(&RepositoryQueries::new(git, None, repo))
}

/// List the entries of the index a repository's queries read, None when git failed.
pub fn entries_in_the_index(queries: &RepositoryQueries<'_>) -> Option<Entries> {
    queries.output(LS_FILES_STAGE.call(), Vec::new(), Vec::new()).map(|out| entries_of(&out, true))
}

/// List the current commit's entries, None when git failed.
pub fn head_entries(git: &Git, repo: &Path) -> Option<Entries> {
    tree_entries(git, repo, "HEAD")
}

/// List every entry a commit or tree stores, None when git failed.
pub fn tree_entries(git: &Git, repo: &Path, treeish: &str) -> Option<Entries> {
    output(git, repo, LS_TREE_ALL.with(&[treeish]), None).map(|out| entries_of(&out, false))
}

/// List the index's raw listing, None when git failed.
pub fn index_listing(git: &Git, repo: &Path) -> Option<Vec<u8>> {
    output(git, repo, LS_FILES_STAGE.call(), None)
}
