//! Reads the entries a commit or tree stores, as the repository stores them: each name read as
//! main reads it, with every byte that is not UTF-8 kept, and named back to git byte for byte.

use std::collections::HashMap;

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::matchers::git_history::git::GitRepo;
use crate::matchers::git_history::reads::{Entry, GITLINK_MODE};

/// The most characters of paths one command line carries.
const ARGUMENTS_BUDGET: usize = 32_768;

/// Split paths, in order, into batches whose total length in characters, as Python counts them,
/// stays within one command line. Takes the paths. Returns the batches.
fn batches(paths: &[SurrogateText]) -> Vec<Vec<SurrogateText>> {
    let mut batches = Vec::new();
    let mut batch: Vec<SurrogateText> = Vec::new();
    let mut size = 0;
    for path in paths {
        let length = path.code_points().len();
        if !batch.is_empty() && size + length > ARGUMENTS_BUDGET {
            batches.push(std::mem::take(&mut batch));
            size = 0;
        }
        batch.push(path.clone());
        size += length + 1;
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

/// List the folders above a path, shallowest first. Takes the path. Returns them.
fn folders_above(path: &str) -> Vec<SurrogateText> {
    let parts: Vec<&str> = path.split('/').collect();
    (1..parts.len()).map(|depth| SurrogateText::Text(parts[..depth].join("/"))).collect()
}

/// Read the entries `git ls-tree -z --full-tree` names. Takes the repository, the arguments before
/// `--` and the paths after it. Returns each entry by name in git's order, or None when git could
/// not answer or a path cannot be written as bytes.
fn listed(repo: &GitRepo<'_>, args: &[&str], paths: &[SurrogateText]) -> Option<Vec<(SurrogateText, Entry)>> {
    let mut full = vec!["ls-tree", "-z", "--full-tree"];
    full.extend_from_slice(args);
    let named: Option<Vec<Vec<u8>>> = paths.iter().map(encoded).collect();
    let raw = repo.listing(&full, named?)?;
    let mut found: Vec<(SurrogateText, Entry)> = Vec::new();
    let mut position: HashMap<SurrogateText, usize> = HashMap::new();
    for record in raw.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t')?;
        let head: String = record[..tab].iter().map(|byte| if byte.is_ascii() { char::from(*byte) } else { '\u{fffd}' }).collect();
        let fields: Vec<&str> = head.split(saw_utils::characters::is_space).filter(|field| !field.is_empty()).collect();
        if fields.len() < 3 {
            return None;
        }
        let name = decoded(&record[tab + 1..]);
        let entry = Entry { mode: fields[0].to_string(), oid: fields[2].to_string() };
        match position.get(&name) {
            Some(at) => found[*at].1 = entry,
            None => {
                position.insert(name.clone(), found.len());
                found.push((name, entry));
            }
        }
    }
    Some(found)
}

/// Read the entry a commit or tree holds at a path. Takes the repository, the commit or tree and
/// the path. Returns None when git could not answer, else the path's own entry, the submodule's
/// entry when a submodule holds the path, or None when nothing is there.
pub fn entry_at(repo: &GitRepo<'_>, treeish: &str, path: &str) -> Option<Option<Entry>> {
    let asked = SurrogateText::Text(path.to_string());
    let found = listed(repo, &[treeish, "--"], std::slice::from_ref(&asked))?;
    if let Some((_, entry)) = found.iter().find(|(name, _)| *name == asked) {
        return Some(Some(entry.clone()));
    }
    let above = folders_above(path);
    if above.is_empty() {
        return Some(None);
    }
    for batch in batches(&above) {
        let parents = listed(repo, &["-d", treeish, "--"], &batch)?;
        for folder in &batch {
            if let Some((_, entry)) = parents.iter().find(|(name, _)| name == folder)
                && entry.mode == GITLINK_MODE
            {
                return Some(Some(entry.clone()));
            }
        }
    }
    Some(None)
}

/// Read the entries a commit or tree holds at several paths. Takes the repository, the commit or
/// tree and the paths, None for every file. Returns each path with an entry of its own there, in
/// the order asked, or None when git could not answer.
pub fn entries_at(repo: &GitRepo<'_>, treeish: &str, paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
    let Some(paths) = paths else { return listed(repo, &["-r", treeish], &[]) };
    let mut unique: Vec<SurrogateText> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in paths {
        if seen.insert(path.clone()) {
            unique.push(path.clone());
        }
    }
    let mut found = Vec::new();
    for batch in batches(&unique) {
        let listed: HashMap<SurrogateText, Entry> = listed(repo, &["-r", "-t", treeish, "--"], &batch)?.into_iter().collect();
        found.extend(batch.into_iter().filter_map(|path| listed.get(&path).cloned().map(|entry| (path, entry))));
    }
    Some(found)
}
