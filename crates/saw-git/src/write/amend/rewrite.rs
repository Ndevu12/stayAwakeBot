//! Rebuilds a commit on new parents with a given tree, keeping its message, author and shape, or
//! says why a rebuilt commit could not carry what the original records.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use saw_platform::os_text::os_string_of_text;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::decoded;

use crate::calls::{CAT_FILE_COMMIT, COMMIT_TREE_SIGNED, COMMIT_TREE_UNSIGNED};
use crate::commit_identity::CommitIdentity;
use crate::write::commit_signing::{RewriteSigning, committer_named, refusing_to_prompt};
use crate::{Git, Request};

const CARRIED_HEADERS: [&[u8]; 5] = [b"tree", b"parent", b"author", b"committer", b"gpgsig"];
const PYTHON_WHITESPACE: &[u8] = b" \t\n\r\x0b\x0c";

/// Why a commit was not rebuilt: the kind of refusal and the reason an operator reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub kind: &'static str,
    pub reason: String,
}

fn refused(kind: &'static str, reason: &str) -> Refused {
    Refused { kind, reason: reason.to_string() }
}

/// Rebuild `commit` on `new_parents` with `tree`, keeping its message bytes and its author exactly,
/// committed by `committer` when given, else the repository's configured identity.
#[allow(clippy::too_many_arguments)]
pub fn rewrite_commit(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, tree: &str, new_parents: &[String], signing: &RewriteSigning, committer: Option<(&str, &str)>) -> Result<String, Refused> {
    let raw = git.run(&Request::new(Some(repo), CAT_FILE_COMMIT.with(&[commit]))).ok().filter(|done| done.succeeded()).map(|done| done.stdout).unwrap_or_default();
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
    let Some(mut identity) = author_named(headers) else { return Err(refused("message", "the original author could not be read")) };
    identity.extend(committer_named(git, repo, committer));
    let written = write_commit(git, scratch, repo, body, tree, new_parents, signing, identity);
    written.filter(|id| !id.is_empty()).ok_or_else(|| refused("write", "the replacement commit could not be written"))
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

/// Give the author of the commit as recorded, every field set even when empty and the date as
/// written, None when its author line cannot be read.
fn author_named(headers: &[u8]) -> Option<CommitIdentity> {
    let line = headers.split(|byte| *byte == b'\n').find(|line| line.starts_with(b"author "))?;
    let rest = &line[b"author ".len()..];
    let open_at = rest.windows(2).rposition(|pair| pair == b" <")?;
    let close_at = open_at + 1 + rest[open_at + 1..].iter().position(|byte| *byte == b'>')?;
    let date = trimmed(&rest[close_at + 1..]);
    let variable = |bytes: &[u8]| os_string_of_text(&decoded(bytes));
    Some(vec![
        ("GIT_AUTHOR_NAME", variable(&rest[..open_at])?),
        ("GIT_AUTHOR_EMAIL", variable(&rest[open_at + 2..close_at])?),
        ("GIT_AUTHOR_DATE", variable(date)?),
    ])
}

fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| !PYTHON_WHITESPACE.contains(byte)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !PYTHON_WHITESPACE.contains(byte)).map_or(start, |at| at + 1);
    &bytes[start..end]
}
