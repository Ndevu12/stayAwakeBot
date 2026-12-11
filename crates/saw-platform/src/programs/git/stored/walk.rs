//! Walks trees level by level from their roots and collects every file, link and gitlink below.

use std::collections::HashSet;

use crate::programs::git::own_view::OwnView;
use crate::programs::git::stored::by_path::ByPath;
use crate::programs::git::stored::trees::{EntryKind, entry_kind, read_trees};

/// A tree to read and the path it is stored at, empty for a root.
type Level = Vec<(String, String)>;

/// Keep the first of each pair, in order. Takes the pairs. Returns them without repeats.
fn first_of_each(pairs: Level) -> Level {
    let mut met = HashSet::new();
    pairs.into_iter().filter(|pair| met.insert(pair.clone())).collect()
}

/// Walk the trees below each round of roots, one round after the other, and collect what every
/// path stores. Takes the view, the rounds of root trees, the most trees to visit, what is already
/// collected and whether every earlier read was whole, which it clears on a part not read. Returns
/// whether the walk stayed within the bound.
pub fn walk_trees(view: &OwnView, rounds: [&[String]; 2], limit: usize, out: &mut ByPath, complete: &mut bool) -> bool {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for roots in rounds {
        let mut level: Level = first_of_each(roots.iter().filter(|tree| !tree.is_empty()).map(|tree| (tree.clone(), String::new())).collect());
        while !level.is_empty() {
            level = first_of_each(level).into_iter().filter(|pair| !seen.contains(pair)).collect();
            if level.is_empty() {
                break;
            }
            if seen.len() + level.len() > limit {
                return false;
            }
            seen.extend(level.iter().cloned());
            let mut ids: Vec<String> = level.iter().map(|(tree, _)| tree.clone()).collect::<HashSet<_>>().into_iter().collect();
            ids.sort();
            let (entries_of, read_all) = read_trees(view, &ids);
            *complete = *complete && read_all;
            let mut deeper: Level = Vec::new();
            for (tree, base) in &level {
                for (mode, name, id) in entries_of.get(tree).map(Vec::as_slice).unwrap_or_default() {
                    let rel = String::from_utf8_lossy(name);
                    let path = if base.is_empty() { rel.into_owned() } else { format!("{base}/{rel}") };
                    match entry_kind(mode) {
                        EntryKind::Tree => deeper.push((id.clone(), path)),
                        EntryKind::Unknown => *complete = false,
                        EntryKind::Stored(kind) => out.add_new(&path, (id.clone(), kind)),
                    }
                }
            }
            level = deeper;
        }
    }
    true
}
