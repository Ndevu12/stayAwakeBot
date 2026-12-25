//! Where a blob is held: every path it was written or removed at, a commit and path holding it, what
//! some commits hold at some paths, and the objects some commits reach.

use std::collections::{BTreeSet, VecDeque};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{CAT_FILE_BATCH_CHECK, CAT_FILE_BATCH_CHECK_THROUGH_LINKS, LOG_BLOB_CHANGES_ON_EVERY_BRANCH, LOG_BLOB_CHANGES_REACHED, LOG_LATEST_BLOB_CHANGE, REV_LIST_OBJECTS_REACHED};
use crate::history::GitRepo;
use crate::history::reads::{Entry, ObjectReads, SYMLINK_MODE};
use crate::merge::Unread;
use crate::object_batch::batch_header;
use crate::transfer::listing::revisions;

/// The most commits a walk for a blob's paths reads.
pub const MOST_BLOB_COMMITS: usize = 100_000;

/// What one commit holds at each path asked, in that order.
pub type HeldAt = Vec<Option<String>>;

impl GitRepo<'_> {
    /// List every path a blob was written or removed at on every branch, with the other name of a file renamed then.
    /// None when the history is longer than the walk reads, or the blob named unread when git could not walk it.
    pub fn blob_paths(&self, oid: &str) -> Result<Option<Vec<SurrogateText>>, Unread> {
        let named = paths_named(oid, self.listing(LOG_BLOB_CHANGES_ON_EVERY_BRANCH.with(&[oid]), Vec::new()))?;
        Ok(named.map(|paths| paths.into_iter().map(|(path, _)| path).collect()))
    }

    /// List every path that held a blob in the history the tips reach, None and unread as `blob_paths` answers.
    pub fn paths_that_held(&self, oid: &str, tips: &[String]) -> Result<Option<Vec<SurrogateText>>, Unread> {
        let named = paths_named(oid, self.bytes_fed(LOG_BLOB_CHANGES_REACHED.with(&[oid]), revisions(tips, &[])))?;
        Ok(named.map(|paths| paths.into_iter().filter(|(_, held)| *held).map(|(path, _)| path).collect()))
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

    /// Name the file or folder each commit holds at each of the paths, by its id, None when git could not answer for every one.
    pub fn held_at(&self, commits: &[String], paths: &[SurrogateText]) -> Option<Vec<HeldAt>> {
        if commits.is_empty() || paths.is_empty() {
            return Some(vec![Vec::new(); commits.len()]);
        }
        let named: Vec<Vec<u8>> = paths.iter().map(encoded).collect::<Option<_>>()?;
        if named.iter().any(|path| path.contains(&b'\n')) {
            return commits.iter().map(|commit| paths.iter().map(|path| Some(self.entry_at(commit, path)?.map(|entry| entry.oid))).collect()).collect();
        }
        let asked: Vec<Vec<u8>> = commits.iter().flat_map(|commit| named.iter().map(move |path| [commit.as_bytes(), b":", path].concat())).collect();
        let answered = self.bytes_fed(CAT_FILE_BATCH_CHECK.call(), asked.join(&b'\n'))?;
        let ids: Vec<Option<String>> = answered.strip_suffix(b"\n")?.split(|byte| *byte == b'\n').map(id_answered).collect();
        (ids.len() == asked.len()).then(|| ids.chunks(paths.len()).map(<[_]>::to_vec).collect())
    }

    /// Name the file each commit holds at each of the paths, or that a link there leads to in the same commit, None when git could
    /// not answer for every one.
    pub fn files_led_to(&self, commits: &[String], paths: &[SurrogateText]) -> Option<Vec<HeldAt>> {
        if commits.is_empty() || paths.is_empty() {
            return Some(vec![Vec::new(); commits.len()]);
        }
        let named: Vec<Vec<u8>> = paths.iter().map(encoded).collect::<Option<_>>()?;
        if named.iter().any(|path| path.contains(&b'\n')) {
            let file = |entry: Option<Entry>| entry.filter(|entry| entry.is_blob() && entry.mode != SYMLINK_MODE).map(|entry| entry.oid);
            return commits.iter().map(|commit| paths.iter().map(|path| self.entry_at(commit, path).map(file)).collect()).collect();
        }
        let asked: Vec<Vec<u8>> = commits.iter().flat_map(|commit| named.iter().map(move |path| [commit.as_bytes(), b":", path].concat())).collect();
        let ids = files_answered(&self.bytes_fed(CAT_FILE_BATCH_CHECK_THROUGH_LINKS.call(), asked.join(&b'\n'))?)?;
        (ids.len() == asked.len()).then(|| ids.chunks(paths.len()).map(<[_]>::to_vec).collect())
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

/// Read each path a raw log of a blob's changes names and whether it held the blob, None past the most commits a walk reads.
fn paths_named(oid: &str, logged: Option<Vec<u8>>) -> Result<Option<Vec<(SurrogateText, bool)>>, Unread> {
    let unread = || Unread(format!("the copies of {}", &oid[..oid.len().min(12)]));
    let out = logged.ok_or_else(unread)?;
    let (mut commits, mut paths): (BTreeSet<Vec<u8>>, Vec<(SurrogateText, bool)>) = (BTreeSet::new(), Vec::new());
    let mut names_held: VecDeque<bool> = VecDeque::new();
    for token in out.split(|byte| *byte == 0) {
        if let Some(held) = names_held.pop_front() {
            let name = decoded(token);
            match paths.iter_mut().find(|(known, _)| *known == name) {
                Some((_, known_held)) => *known_held |= held,
                None if !token.is_empty() => paths.push((name, held)),
                None => {}
            }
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
            let [_, _, before, after, status] = fields.as_slice() else { return Err(unread()) };
            let (was, is) = (*before == oid.as_bytes(), *after == oid.as_bytes());
            names_held = match status.first() {
                _ if !was && !is => return Err(unread()),
                Some(b'R' | b'C') => [was, is].into(),
                _ => [true].into(),
            };
        }
    }
    Ok((commits.len() < MOST_BLOB_COMMITS).then_some(paths))
}

/// The object one line of a `cat-file --batch-check` answer names, None when git found none.
fn id_answered(line: &[u8]) -> Option<String> {
    batch_header(line).filter(|(oid, _, _)| !oid.contains(':')).map(|(oid, _, _)| oid)
}

/// The file each answer of a `cat-file --batch-check --follow-symlinks` names, None for a link that leads to none in the commit: a word and the size of the path on the next line.
fn files_answered(mut answered: &[u8]) -> Option<Vec<Option<String>>> {
    let mut files = Vec::new();
    while !answered.is_empty() {
        let end = answered.iter().position(|byte| *byte == b'\n')?;
        let (line, rest) = (&answered[..end], &answered[end + 1..]);
        let mut words = line.split(|byte| *byte == b' ');
        let (Some(_), Some(size), None) = (words.next(), words.next().and_then(whole_number), words.next()) else {
            files.push(batch_header(line).filter(|(oid, kind, _)| !oid.contains(':') && kind == "blob").map(|(oid, _, _)| oid));
            answered = rest;
            continue;
        };
        answered = rest.get(size..)?.strip_prefix(b"\n")?;
        files.push(None);
    }
    Some(files)
}

fn whole_number(digits: &[u8]) -> Option<usize> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The commit id a log header token names, None when the token is not one.
fn commit_header(token: &[u8]) -> Option<&[u8]> {
    let start = token.iter().position(|byte| *byte != b'\n').unwrap_or(token.len());
    let end = token.iter().rposition(|byte| *byte != b'\n').map_or(start, |at| at + 1);
    let line = &token[start..end.max(start)];
    (matches!(line.len(), 40 | 64) && line.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))).then_some(line)
}
