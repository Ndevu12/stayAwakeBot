//! The folders that the files of a listing lie in, looked up by name. git's index is such a listing.

use std::collections::{BTreeMap, HashMap};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};

use super::folders::folded;
use super::links_followed::{Held, Name, NameIn, NamesWanted};
use super::reads::TREE_MODE;
use crate::working_tree::listed_entries::Entries;

/// What the folders of a listing hold, by a made-up id for each, the root's first.
pub(super) struct ListedFolders(Vec<BTreeMap<Vec<u8>, Held>>);

impl ListedFolders {
    /// Build the folders of some listed files, each by the first version listed. None for a path git cannot write.
    pub(super) fn of(listed: &Entries) -> Option<ListedFolders> {
        let mut folders = ListedFolders(vec![BTreeMap::new()]);
        for (path, versions) in listed {
            let path = encoded(path)?;
            let mut names: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
            let (name, (mode, id)) = names.pop().zip(versions.first())?;
            let holder = names.into_iter().fold(0, |folder, name| folders.folder_in(folder, name));
            folders.0[holder].insert(name.to_vec(), Held { name: name.to_vec(), mode: mode.clone(), id: id.clone() });
        }
        Some(folders)
    }

    /// Name the folder all others lie in.
    pub(super) fn root() -> String {
        0.to_string()
    }

    /// Give the place of a folder in another, made where it is new.
    fn folder_in(&mut self, holder: usize, name: &[u8]) -> usize {
        if let Some(there) = self.0[holder].get(name).filter(|held| held.mode == TREE_MODE).and_then(|held| held.id.parse().ok()) {
            return there;
        }
        let new = self.0.len();
        self.0.push(BTreeMap::new());
        self.0[holder].insert(name.to_vec(), Held { name: name.to_vec(), mode: TREE_MODE.to_string(), id: new.to_string() });
        new
    }

    /// Look some names up in the folders they are asked of, None for a folder that is not of this listing.
    pub(super) fn read_names(&self, wanted: NamesWanted, held: &mut HashMap<NameIn, Option<Held>>) -> Option<()> {
        for (folder, names) in wanted {
            let holds = self.0.get(folder.parse::<usize>().ok()?)?;
            held.extend(names.into_iter().map(|name| ((folder.clone(), name.clone()), named(holds, &name))));
        }
        Some(())
    }
}

/// Find a name in a folder, one a link gives in other letter case where none is the same.
fn named(holds: &BTreeMap<Vec<u8>, Held>, (name, in_any_case): &Name) -> Option<Held> {
    let in_other_letters = || holds.values().find(|held| folded(&decoded(&held.name)) == folded(&decoded(name)));
    holds.get(name).or_else(|| if *in_any_case { in_other_letters() } else { None }).cloned()
}
