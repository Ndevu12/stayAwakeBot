//! The git a local branch of the operator's uncommitted work is built with, through an index of saw's own.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::Finished;
use saw_utils::program_text::decoded_text;

use crate::saw_settings::SawSettings;
use crate::calls::{
    COMMIT_TREE_ON_A_PARENT, COMMIT_TREE_SIGNED, CONFIG_USER_EMAIL, CONFIG_USER_NAME, DIFF_TREE_NAMES,
    HASH_OBJECT_STORED, LS_FILES_AT, READ_TREE_OF_A_COMMIT, REV_PARSE_REVISION, SHOW_REF_EXISTS,
    UPDATE_INDEX_ENTRIES, UPDATE_REF_TO, WRITE_TREE,
};
use crate::{Call, Git, Request};

/// Run one call in a repository with paths, input and an environment, None when it could not run.
fn finished(
    git: &Git,
    repo: &Path,
    call: Call,
    paths: Vec<Vec<u8>>,
    stdin: Option<Vec<u8>>,
    env: Option<&BTreeMap<OsString, OsString>>,
) -> Option<Finished> {
    let mut request = Request::new(Some(repo), call);
    request.paths = paths;
    request.stdin = stdin;
    request.env = env;
    git.run(&request).ok()
}

/// Read the output of a call that succeeded.
fn succeeded(done: Option<Finished>) -> Option<Vec<u8>> {
    done.filter(Finished::succeeded).map(|done| done.stdout)
}

/// An index file of saw's own, which a branch is staged in without touching the operator's.
pub struct PrivateIndex<'a> {
    git: &'a Git,
    repo: &'a Path,
    env: BTreeMap<OsString, OsString>,
    listing_every_path: SawSettings,
}

impl<'a> PrivateIndex<'a> {
    /// Name the index file a repository's branch is staged in.
    pub fn new(git: &'a Git, repo: &'a Path, index_file: &Path) -> PrivateIndex<'a> {
        let mut env = git.inherited.clone();
        env.insert(
            "GIT_INDEX_FILE".into(),
            index_file.as_os_str().to_os_string(),
        );
        let listing_every_path = SawSettings::new(vec![("core.splitIndex".to_string(), "false".to_string()), ("index.sparse".to_string(), "false".to_string())]);
        PrivateIndex { git, repo, env, listing_every_path }
    }

    /// Run a call on this index, every path listed in its one file, giving its output when it succeeded.
    fn answered(&self, call: Call, paths: Vec<Vec<u8>>, stdin: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let mut request = Request::new(Some(self.repo), call);
        request.paths = paths;
        request.stdin = stdin;
        request.env = Some(&self.env);
        request.saw_settings = Some(&self.listing_every_path);
        succeeded(self.git.run(&request).ok())
    }

    /// Load a commit's tree into the index, telling whether git did.
    pub fn read_tree(&self, commit: &str) -> bool {
        self.answered(READ_TREE_OF_A_COMMIT.with(&[commit]), Vec::new(), None).is_some()
    }

    /// Set the index entries the input lists, telling whether git did.
    pub fn set_entries(&self, entries: Vec<u8>) -> bool {
        self.answered(UPDATE_INDEX_ENTRIES.call(), Vec::new(), Some(entries)).is_some()
    }

    /// List which of the paths the index holds, NUL-separated, None when git failed.
    pub fn held(&self, paths: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        self.answered(LS_FILES_AT.call(), paths, Some(Vec::new()))
    }

    /// Write the index into a tree and give its id, None when git failed.
    pub fn write_tree(&self) -> Option<String> {
        self.answered(WRITE_TREE.call(), Vec::new(), None).map(|out| decoded_text(&out).trim().to_string())
    }
}

/// Name the commit HEAD points at, empty when there is none.
pub fn head_commit(git: &Git, repo: &Path) -> String {
    succeeded(finished(
        git,
        repo,
        REV_PARSE_REVISION.with(&["HEAD"]),
        Vec::new(),
        None,
        None,
    ))
    .map(|out| decoded_text(&out).trim().to_string())
    .unwrap_or_default()
}

/// Store bytes in a blob and give its id, None when git could not.
pub fn store_blob(git: &Git, repo: &Path, bytes: Vec<u8>) -> Option<String> {
    let out = succeeded(finished(
        git,
        repo,
        HASH_OBJECT_STORED.call(),
        Vec::new(),
        Some(bytes),
        None,
    ))?;
    Some(decoded_text(&out).trim().to_string()).filter(|id| !id.is_empty())
}

/// List the paths that differ between two trees, NUL-separated, empty when git failed.
pub fn tree_differences(git: &Git, repo: &Path, from: &str, to: &str) -> Vec<u8> {
    succeeded(finished(
        git,
        repo,
        DIFF_TREE_NAMES.with(&[from, to]),
        Vec::new(),
        None,
        None,
    ))
    .unwrap_or_default()
}

/// Read the name and email a repository's commits are made under, None when either is unset.
pub fn committer_identity(git: &Git, repo: &Path) -> Option<(String, String)> {
    let read = |call: Call| {
        succeeded(finished(git, repo, call, Vec::new(), None, None))
            .map(|out| decoded_text(&out).trim().to_string())
            .unwrap_or_default()
    };
    let (name, email) = (
        read(CONFIG_USER_NAME.call()),
        read(CONFIG_USER_EMAIL.call()),
    );
    (!name.is_empty() && !email.is_empty()).then_some((name, email))
}

/// Commit a tree on a parent under a name and email, giving the commit or the first line git gave for failing.
pub fn commit_tree(
    git: &Git,
    repo: &Path,
    tree: &str,
    parent: &str,
    message: &str,
    identity: (&str, &str),
) -> Result<String, String> {
    let env = identity_env(git, identity);
    committed(finished(git, repo, COMMIT_TREE_ON_A_PARENT.with(&[parent, message, tree]), Vec::new(), None, Some(&env)))
}

/// Commit a tree on a parent under a name and email with the message in a file, signed with the
/// operator's signing settings, giving the commit or the first line git gave for failing.
pub fn signed_commit_tree(
    git: &Git,
    repo: &Path,
    tree: &str,
    parent: &str,
    message_file: &Path,
    identity: (&str, &str),
    signing: &[String],
) -> Result<String, String> {
    let env = identity_env(git, identity);
    let Some(message_path) = message_file.to_str() else { return Err("the message file's path is not text".to_string()) };
    let mut request = Request::new(Some(repo), COMMIT_TREE_SIGNED.with(&[message_path, parent, tree]));
    request.env = Some(&env);
    request.commit_signing = signing.to_vec();
    committed(git.run(&request).ok())
}

/// The environment a commit is made under: the inherited one with the name and email set.
fn identity_env(git: &Git, identity: (&str, &str)) -> BTreeMap<OsString, OsString> {
    let mut env = git.inherited.clone();
    for (key, value) in [
        ("GIT_AUTHOR_NAME", identity.0),
        ("GIT_COMMITTER_NAME", identity.0),
        ("GIT_AUTHOR_EMAIL", identity.1),
        ("GIT_COMMITTER_EMAIL", identity.1),
    ] {
        env.insert(key.into(), value.into());
    }
    env
}

/// Read a commit call's outcome, giving the commit or the first line git gave for failing.
fn committed(done: Option<Finished>) -> Result<String, String> {
    let Some(done) = done else {
        return Err("git could not run".to_string());
    };
    if done.succeeded() {
        return Ok(decoded_text(&done.stdout).trim().to_string());
    }
    let reason = decoded_text(&done.stderr);
    let first = reason
        .trim()
        .lines()
        .next()
        .unwrap_or("no reason given")
        .chars()
        .take(120)
        .collect();
    Err(first)
}

/// Tell whether a branch of the name exists.
pub fn branch_exists(git: &Git, repo: &Path, name: &str) -> bool {
    succeeded(finished(
        git,
        repo,
        SHOW_REF_EXISTS.with(&[&format!("refs/heads/{name}")]),
        Vec::new(),
        None,
        None,
    ))
    .is_some()
}

/// Make a branch point at a commit, telling whether git did.
pub fn create_branch(git: &Git, repo: &Path, name: &str, commit: &str) -> bool {
    succeeded(finished(
        git,
        repo,
        UPDATE_REF_TO.with(&[&format!("refs/heads/{name}"), commit]),
        Vec::new(),
        None,
        None,
    ))
    .is_some()
}

/// Move a branch to a commit only while it still points at the commit last seen, telling whether git did.
pub fn move_branch(git: &Git, repo: &Path, name: &str, new: &str, seen: &str) -> bool {
    crate::governed::apply::after_the_index::update_refs(git, repo, &[(format!("refs/heads/{name}"), new.to_string(), seen.to_string())])
}
