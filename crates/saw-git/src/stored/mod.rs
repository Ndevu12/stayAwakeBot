//! Walks a repository's reachable history and collects what it stores at every path: every ref,
//! every stash entry and what each checkout keeps.

mod beyond;
pub(crate) use beyond::commits_beyond_the_refs;
mod by_path;
mod links;
mod readable;
mod trees;
mod walk;

use std::collections::BTreeMap;

use saw_utils::program_text::{decoded_text, split_lines, stripped, words};

use crate::calls::{CAT_FILE_BATCH_CHECK, FOR_EACH_REF_NAMES, REV_LIST_ALL_TREES};
use crate::own_view::OwnView;

pub use by_path::StoredEntry;
pub use links::{MAX_LINK_TARGET_BYTES, link_targets, stored_as_links, stored_link_targets};
pub use readable::holds_its_objects;
pub use trees::{EntryKind, entry_kind, tree_entries};

pub const DEFAULT_LIMIT: usize = 200_000;

/// The type of an object a tree stores at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryType {
    File,
    Link,
    Gitlink,
}

impl EntryType {
    /// Return the type bits git writes in an entry's mode.
    pub fn bits(self) -> u32 {
        match self {
            EntryType::File => 0o100000,
            EntryType::Link => 0o120000,
            EntryType::Gitlink => 0o160000,
        }
    }

    /// Read the type bits of an entry's mode. Takes the bits. Returns the type, or None for a tree
    /// or bits that name no type.
    pub fn from_bits(bits: u32) -> Option<EntryType> {
        [EntryType::File, EntryType::Link, EntryType::Gitlink].into_iter().find(|kind| kind.bits() == bits)
    }
}

/// Each path, in the order the walk met it, with the versions stored there.
pub type StoredEntries = Vec<(String, Vec<StoredEntry>)>;

/// Read a command's output as words per line. Takes the output. Returns the words of each line.
fn rows(output: &[u8]) -> Vec<Vec<String>> {
    let text = String::from_utf8_lossy(output);
    split_lines(&text).into_iter().map(|line| words(line).into_iter().map(String::from).collect()).collect()
}

/// Walk a repository's reachable history and collect what it stores at every path: every ref, every
/// stash entry and what each checkout holds. Takes the view, a bound on the trees visited and
/// whether the read must stay local. Returns each path with the versions stored there, and whether
/// the whole history was read.
pub fn stored_entries(view: &OwnView, limit: usize, offline: bool) -> (StoredEntries, bool) {
    if offline && !holds_its_objects(view) {
        return (Vec::new(), false);
    }
    let roots = view.run(REV_LIST_ALL_TREES.call(), &BTreeMap::new()).filter(|done| done.succeeded());
    let refs = view.run(FOR_EACH_REF_NAMES.call(), &BTreeMap::new()).filter(|done| done.succeeded());
    let (Some(roots), Some(refs)) = (roots, refs) else { return (Vec::new(), false) };
    let mut complete = stripped(&decoded_text(&roots.stderr)).is_empty();
    let root_text = decoded_text(&roots.stdout);
    let mut named: Vec<String> = split_lines(&root_text).into_iter().filter(|line| !line.starts_with("commit ")).map(|line| stripped(line).to_string()).collect();
    let ref_text = decoded_text(&refs.stdout);
    let mut wanted: Vec<String> = split_lines(&ref_text).into_iter().map(stripped).filter(|line| !line.is_empty()).map(String::from).collect();
    let (beyond, reached) = beyond::tips_beyond_the_refs(view);
    complete = complete && reached;
    let of_the_refs = wanted.len();
    wanted.extend(beyond.others);
    let peeled = view.fed(CAT_FILE_BATCH_CHECK.call(), wanted.iter().map(|name| format!("{name}^{{tree}}\n")).collect::<String>().into_bytes());
    let targets = view.fed(CAT_FILE_BATCH_CHECK.call(), wanted.iter().map(|name| format!("{name}^{{}}\n")).collect::<String>().into_bytes());
    let (Some(peeled), Some(targets)) = (peeled, targets) else { return (Vec::new(), false) };
    let (lines, kinds) = (rows(&peeled), rows(&targets));
    complete = complete && lines.len() == wanted.len() && wanted.len() == kinds.len();
    let trees: Vec<String> = lines.iter().map(|parts| if parts.len() == 3 && parts[1] == "tree" { parts[0].clone() } else { String::new() }).collect();
    let aligned = lines.len() == wanted.len();
    let mut later = beyond.trees;
    if aligned {
        named.extend_from_slice(&trees[..of_the_refs]);
        later.extend_from_slice(&trees[of_the_refs..]);
    } else {
        named.extend(trees);
    }
    let mut out = by_path::ByPath::default();
    for (name, parts) in wanted.iter().zip(&kinds) {
        if parts.len() == 3 && parts[1] == "blob" {
            out.push(&format!("/{name}"), (parts[0].clone(), EntryType::File));
        }
    }
    if !walk::walk_trees(view, [&named, &later], limit, &mut out, &mut complete) {
        return (out.into_entries(), false);
    }
    let readable = complete && readable::all_readable(view, out.entries());
    (out.into_entries(), readable)
}

/// Collect every blob a repository's reachable history stores, at every path it stores it at. Takes
/// the view, a bound on the trees visited and whether the read must stay local. Returns the object
/// id and path of each stored version, by path, and whether the whole history was read.
pub fn reachable_blobs(view: &OwnView, limit: usize, offline: bool) -> (Vec<(String, String)>, bool) {
    let (mut at_path, complete) = stored_entries(view, limit, offline);
    at_path.sort_by(|a, b| a.0.cmp(&b.0));
    let blobs = at_path
        .into_iter()
        .flat_map(|(path, entries)| {
            entries.into_iter().filter(|(_, kind)| matches!(kind, EntryType::File | EntryType::Link)).map(move |(sha, _)| (sha, path.clone()))
        })
        .collect();
    (blobs, complete)
}

/// Group the blobs a repository's reachable history stores by the path they are stored at. Takes
/// the view, a bound on the trees visited and whether the read must stay local. Returns each path,
/// in order, with its blob ids, and whether the whole history was read.
pub fn versions_by_path(view: &OwnView, limit: usize, offline: bool) -> (Vec<(String, Vec<String>)>, bool) {
    let (blobs, complete) = reachable_blobs(view, limit, offline);
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for (sha, path) in blobs {
        match grouped.last_mut() {
            Some((last, shas)) if *last == path => shas.push(sha),
            _ => grouped.push((path, vec![sha])),
        }
    }
    (grouped, complete)
}
