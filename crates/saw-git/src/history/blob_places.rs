//! Where a blob is held: every path it was written or removed at, a commit and path holding it, and
//! the objects some commits reach.

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{LOG_BLOB_CHANGES_ON_EVERY_BRANCH, LOG_LATEST_BLOB_CHANGE, REV_LIST_OBJECTS_REACHED};
use crate::history::GitRepo;
use crate::history::reads::ObjectReads;
use crate::merge::Unread;
use crate::transfer::listing::revisions;

/// The most commits a walk for a blob's paths reads.
pub const MOST_BLOB_COMMITS: usize = 100_000;

impl GitRepo<'_> {
    /// List every path a blob was written or removed at on every branch, None when the history is
    /// longer than the walk reads, or the blob named unread when git could not walk it.
    pub fn blob_paths(&self, oid: &str) -> Result<Option<Vec<SurrogateText>>, Unread> {
        let out = self
            .listing(LOG_BLOB_CHANGES_ON_EVERY_BRANCH.with(&[oid]), Vec::new())
            .ok_or_else(|| Unread(format!("the copies of {}", &oid[..oid.len().min(12)])))?;
        let (mut commits, mut paths): (BTreeSet<Vec<u8>>, Vec<SurrogateText>) = (BTreeSet::new(), Vec::new());
        let (mut expected, mut matched) = (0, false);
        for token in out.split(|byte| *byte == 0) {
            if expected > 0 {
                let name = decoded(token);
                if matched && !token.is_empty() && !paths.contains(&name) {
                    paths.push(name);
                }
                expected -= 1;
                continue;
            }
            let (head, meta) = match token.iter().position(|byte| *byte == b':') {
                Some(at) => (&token[..at], Some(&token[at + 1..])),
                None => (token, None),
            };
            if let Some(sha) = commit_header(head) {
                commits.insert(sha.to_vec());
            }
            if let Some(meta) = meta {
                let fields: Vec<&[u8]> = meta.split(|byte| byte.is_ascii_whitespace()).filter(|field| !field.is_empty()).collect();
                let status = fields.last().copied().unwrap_or_default();
                expected = if matches!(status.first(), Some(b'R' | b'C')) { 2 } else { 1 };
                matched = fields.iter().any(|field| *field == oid.as_bytes());
            }
        }
        Ok((commits.len() < MOST_BLOB_COMMITS).then_some(paths))
    }

    /// Find a commit and a path that hold a blob, from the latest commit the tips reach that brings
    /// it in or takes it out, None when no such commit holds it.
    pub fn blob_holder(&self, oid: &str, tips: &[String]) -> Option<(String, SurrogateText)> {
        let out = self.bytes_fed(LOG_LATEST_BLOB_CHANGE.with(&[oid]), revisions(tips, &[]))?;
        let text = String::from_utf8_lossy(&out);
        let latest = text.split_whitespace().next()?.to_string();
        let mut commits = vec![latest.clone()];
        commits.extend(self.parents(&latest).unwrap_or_default());
        for commit in commits {
            let mut held: Vec<SurrogateText> =
                self.entries_at(&commit, None).unwrap_or_default().into_iter().filter(|(_, entry)| entry.oid == oid).map(|(path, _)| path).collect();
            held.sort();
            if let Some(first) = held.into_iter().next() {
                return Some((commit, first));
            }
        }
        None
    }

    /// List the objects the tips reach that the excluded commits do not, None when git could not answer.
    pub fn objects_reached(&self, tips: &[String], exclude: &[String]) -> Option<BTreeSet<String>> {
        if tips.is_empty() {
            return Some(BTreeSet::new());
        }
        let out = self.bytes_fed(REV_LIST_OBJECTS_REACHED.call(), revisions(tips, exclude))?;
        Some(String::from_utf8_lossy(&out).lines().filter_map(|line| line.split_whitespace().next()).map(String::from).collect())
    }
}

/// The commit id a log header token names, None when the token is not one.
fn commit_header(token: &[u8]) -> Option<&[u8]> {
    let start = token.iter().position(|byte| *byte != b'\n').unwrap_or(token.len());
    let end = token.iter().rposition(|byte| *byte != b'\n').map_or(start, |at| at + 1);
    let line = &token[start..end.max(start)];
    (matches!(line.len(), 40 | 64) && line.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))).then_some(line)
}
