//! Every version written at some paths by any ref's history, any stash entry or another checkout's own refs.

use std::collections::BTreeMap;

use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::GitRepo;
use crate::calls::{LOG_PATH_VERSIONS, REV_LIST_ANY_COMMIT_AT};
use crate::own_view::OwnView;
use saw_platform::programs::Finished;
use crate::stored::commits_beyond_the_refs;

/// Each path mapped to each blob id written there and the commits that wrote it, newest first.
pub type PathVersions = BTreeMap<SurrogateText, BTreeMap<String, Vec<String>>>;

impl GitRepo<'_> {
    /// Find every version written at the paths, walking at most `limit` commits: None when the history is longer, or what could not be read.
    pub fn path_versions(&self, paths: &[SurrogateText], limit: usize) -> Result<Option<PathVersions>, String> {
        let mut found: PathVersions = paths.iter().map(|path| (path.clone(), BTreeMap::new())).collect();
        let Some(first) = paths.first() else { return Ok(Some(found)) };
        let unread = || format!("every copy of {}", first.with_surrogates_replaced());
        let (beyond, _not_commits, listed) = commits_beyond_the_refs(&OwnView::new(self.git, self.pass, &self.repo));
        if !listed {
            return Err("the stash entries and the other checkouts".to_string());
        }
        let wanted: Option<Vec<Vec<u8>>> = paths.iter().map(encoded).collect();
        let wanted = wanted.ok_or_else(unread)?;
        let feed: String = beyond.iter().map(|commit| format!("{commit}\n")).collect();
        let done = self.finished(LOG_PATH_VERSIONS.with(&[&limit.to_string()]), wanted, Some(feed.into_bytes()));
        let out = done.filter(Finished::succeeded).map(|done| done.stdout).ok_or_else(unread)?;
        let mut commits: std::collections::HashSet<String> = std::collections::HashSet::new();
        let (mut commit, mut blob, mut expect_path) = (String::new(), String::new(), false);
        for token in out.split(|byte| *byte == 0) {
            if expect_path {
                let name = saw_utils::encodings::surrogate_escape::decoded(token);
                let Some(versions) = found.get_mut(&name) else {
                    if !paths.iter().any(|path| is_below(&name, path)) {
                        return Err(unread());
                    }
                    expect_path = false;
                    continue;
                };
                if !blob.is_empty() {
                    let writers = versions.entry(blob.clone()).or_default();
                    if writers.last() != Some(&commit) {
                        writers.push(commit.clone());
                    }
                }
                expect_path = false;
                continue;
            }
            let (head, meta) = match token.iter().position(|byte| *byte == b':') {
                Some(colon) => (&token[..colon], Some(&token[colon + 1..])),
                None => (token, None),
            };
            let line = trim_newlines(head);
            if is_object_id(line) {
                commit = String::from_utf8_lossy(line).into_owned();
                commits.insert(commit.clone());
            } else if !line.is_empty() {
                return Err(unread());
            }
            if let Some(meta) = meta {
                blob = raw_record(meta).filter(|_| !commit.is_empty()).ok_or_else(unread)?;
                expect_path = true;
            }
        }
        if expect_path {
            return Err(unread());
        }
        Ok((commits.len() < limit).then_some(found))
    }

    /// Tell whether any commit a ref reaches holds a path, true when git could not say.
    pub fn committed_anywhere(&self, path: &SurrogateText) -> bool {
        let Some(named) = encoded(path) else { return true };
        self.answer_at(REV_LIST_ANY_COMMIT_AT.call(), vec![named]).is_none_or(|listed| !listed.trim().is_empty())
    }
}

/// Tell whether a path lies in the folder another path names.
fn is_below(path: &SurrogateText, folder: &SurrogateText) -> bool {
    path.view().starts_with(SurrogateText::surrounded("", folder, "/").view())
}

fn trim_newlines(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != b'\n').unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| *byte != b'\n').map_or(start, |at| at + 1);
    &bytes[start..end.max(start)]
}

fn is_object_id(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 40 | 64) && bytes.iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// The blob a one-parent raw record writes, empty when it writes none, None when the record has another form.
fn raw_record(meta: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(meta).ok()?;
    let fields: Vec<&str> = text.split_ascii_whitespace().collect();
    let modes_ok = fields.len() == 5 && fields[..2].iter().all(|mode| mode.len() == 6 && mode.bytes().all(|byte| byte.is_ascii_digit()));
    if !modes_ok || meta.starts_with(b":") || !matches!(fields[4], "A" | "M" | "D" | "T") || !fields[2..4].iter().all(|oid| is_object_id(oid.as_bytes())) {
        return None;
    }
    Some(if fields[3].bytes().all(|byte| byte == b'0') { String::new() } else { fields[3].to_string() })
}
