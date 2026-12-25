//! Rebuilds a commit on new parents with a given tree, keeping its message, author and shape, or
//! says why a rebuilt commit could not carry what the original records.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use super::recorded_author::RecordedAuthor;
use crate::calls::{CAT_FILE_COMMIT, COMMIT_TREE_SIGNED, COMMIT_TREE_UNSIGNED, HASH_OBJECT_COMMIT};
use crate::commit_identity::CommitIdentity;
use crate::write::commit_signing::{RewriteSigning, committer_named, refusing_to_prompt};
use crate::{Git, Request};

const CARRIED_HEADERS: [&[u8]; 5] = [b"tree", b"parent", b"author", b"committer", b"gpgsig"];
const PYTHON_WHITESPACE: &[u8] = b" \t\n\r\x0b\x0c";
/// Who a commit git cannot write under its own author names until that author is put in.
const STAND_IN_AUTHOR: [(&str, &str); 3] = [("GIT_AUTHOR_NAME", "saw"), ("GIT_AUTHOR_EMAIL", "saw@localhost"), ("GIT_AUTHOR_DATE", "@0 +0000")];

/// Why a commit was not rebuilt: the kind of refusal and the reason an operator reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub kind: &'static str,
    pub reason: String,
}

/// A commit written in the place of another, and whether its author line is the one recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrittenCommit {
    pub commit: String,
    pub keeps_its_author: bool,
}

fn refused(kind: &'static str, reason: &str) -> Refused {
    Refused { kind, reason: reason.to_string() }
}

/// Rebuild `commit` on `new_parents` with `tree`, keeping its message bytes and its author line,
/// committed by `committer` when given, else the repository's configured identity.
#[allow(clippy::too_many_arguments)]
pub fn rewrite_commit(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, tree: &str, new_parents: &[String], signing: &RewriteSigning, committer: Option<(&str, &str)>) -> Result<RewrittenCommit, Refused> {
    let raw = commit_bytes(git, repo, commit).unwrap_or_default();
    if raw.is_empty() {
        return Err(refused("message", "the original commit could not be read"));
    }
    let (headers, body) = match raw.windows(2).position(|pair| pair == b"\n\n") {
        Some(at) => (&raw[..at], &raw[at + 2..]),
        None => (raw.as_slice(), &[][..]),
    };
    let uncarried = uncarried_headers(headers);
    if !uncarried.is_empty() {
        return Err(Refused { kind: "headers", reason: format!("this commit records {}, which a replacement cannot carry", uncarried.join(", ")) });
    }
    if std::str::from_utf8(body).is_err() {
        return Err(refused("message-encoding", "this commit's message is not UTF-8 and a replacement cannot reproduce it"));
    }
    let author = RecordedAuthor::of(headers);
    let Some((author, given)) = author.and_then(|author| author.given_to_git().map(|given| (author, given))) else {
        return Err(refused("message", "the original author could not be read"));
    };
    let committer = committer_named(git, repo, committer);
    let written_as = |author: CommitIdentity| write_commit(git, scratch, repo, body, tree, new_parents, signing, [author, committer.clone()].concat()).filter(|id| !id.is_empty());
    let own_form = written_as(given);
    let stand_in = || written_as(STAND_IN_AUTHOR.map(|(variable, value)| (variable, value.into())).to_vec());
    let written = own_form.clone().or_else(|| if signing.signs { None } else { stand_in() }).and_then(|commit| commit_bytes(git, repo, &commit));
    let recorded = written.as_ref().and_then(|written| author.put_into(written));
    if let Some(commit) = own_form.as_ref().filter(|_| recorded.is_some() && recorded == written) {
        return Ok(RewrittenCommit { commit: commit.clone(), keeps_its_author: true });
    }
    let restored = recorded.filter(|_| !signing.signs && author.is_well_formed()).and_then(|bytes| stored_commit(git, repo, bytes));
    if let Some(commit) = restored {
        return Ok(RewrittenCommit { commit, keeps_its_author: true });
    }
    own_form.map(|commit| RewrittenCommit { commit, keeps_its_author: false }).ok_or_else(|| refused("write", "the replacement commit could not be written"))
}

/// Read a commit's raw headers and message, None when git could not.
fn commit_bytes(git: &Git, repo: &Path, commit: &str) -> Option<Vec<u8>> {
    git.run(&Request::new(Some(repo), CAT_FILE_COMMIT.with(&[commit]))).ok().filter(|done| done.succeeded()).map(|done| done.stdout)
}

/// Store a commit's bytes and give its id, None when git refused them.
fn stored_commit(git: &Git, repo: &Path, bytes: Vec<u8>) -> Option<String> {
    let mut storing = Request::new(Some(repo), HASH_OBJECT_COMMIT.call());
    storing.stdin = Some(bytes);
    let stored = git.run(&storing).ok().filter(|done| done.succeeded())?;
    Some(String::from_utf8_lossy(&stored.stdout).trim().to_string()).filter(|id| !id.is_empty())
}

/// Write the commit with its message from a private file, giving its id, None when git did not.
#[allow(clippy::too_many_arguments)]
fn write_commit(git: &Git, scratch: &Scratch, repo: &Path, body: &[u8], tree: &str, parents: &[String], signing: &RewriteSigning, identity: CommitIdentity) -> Option<String> {
    let env = refusing_to_prompt(git.inherited.clone());
    let message = scratch.new_file("a commit message", "", 0o600).ok()?;
    let written = fs::write(&message, body).ok().and_then(|_| {
        let message_path = message.to_str()?;
        let values: Vec<&str> = std::iter::once(message_path).chain(parents.iter().map(String::as_str)).chain(std::iter::once(tree)).collect();
        let shape = if signing.signs { &COMMIT_TREE_SIGNED } else { &COMMIT_TREE_UNSIGNED };
        let mut request = Request::new(Some(repo), shape.with(&values));
        request.env = Some(&env);
        request.identity = identity;
        request.commit_signing = signing.settings_given();
        let done = git.run(&request).ok().filter(|done| done.succeeded())?;
        Some(String::from_utf8_lossy(&done.stdout).trim().to_string())
    });
    scratch.release_path(&message);
    written
}

/// Name the headers of a commit a rebuilt one cannot reproduce, its signature excepted.
fn uncarried_headers(headers: &[u8]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for line in headers.split(|byte| *byte == b'\n') {
        if line.starts_with(b" ") || line.iter().all(|byte| PYTHON_WHITESPACE.contains(byte)) {
            continue;
        }
        let name = line.split(|byte| *byte == b' ').next().unwrap_or_default();
        if !name.is_empty() && !CARRIED_HEADERS.contains(&name) {
            seen.insert(name.iter().map(|byte| if byte.is_ascii() { char::from(*byte) } else { '\u{FFFD}' }).collect::<String>());
        }
    }
    seen.into_iter().collect()
}
