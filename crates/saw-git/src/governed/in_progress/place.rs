//! Writes the files an operation in progress keeps into the open folder's git directory, and puts
//! back what each name held before.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::write::{self, AtALink, Mode};

use crate::attributes::regular_file;
use saw_platform::files::presence::anything_at;

use super::LARGEST_STATE_FILE;

const UNDER_WAY: [&str; 6] = ["MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer"];

/// The operation's files written into a git directory, what each name held before, and the
/// folders made for them.
pub struct Placed {
    git_dir: PathBuf,
    previous: BTreeMap<String, Option<Vec<u8>>>,
    made: Vec<String>,
}

impl Placed {
    /// Restore each name's earlier contents and remove each name that did not exist. Tells whether
    /// every one is restored.
    pub fn take_back(&self) -> bool {
        let mut whole = true;
        for (place, data) in &self.previous {
            let target = self.git_dir.join(place);
            whole = match data {
                Some(data) => write::replace(&target, data, Mode::AsAPlainWrite, AtALink::Refuse).is_ok() && whole,
                None => (!anything_at(&target) || write::remove_file(&target).is_ok()) && whole,
            };
        }
        for folder in &self.made {
            let _ = fs::remove_dir_all(self.git_dir.join(folder));
            whole = whole && !anything_at(&self.git_dir.join(folder));
        }
        whole
    }
}

/// Write the files an operation in progress keeps into a git directory, None with every name put
/// back when another operation is under way there or a file could not be written.
pub fn place(git_dir: &Path, files: &BTreeMap<String, Vec<u8>>) -> Option<Placed> {
    if UNDER_WAY.iter().any(|name| anything_at(&git_dir.join(name))) {
        return None;
    }
    let made: Vec<String> = files.keys().filter_map(|name| name.split_once('/').map(|(folder, _)| folder.to_string())).collect::<BTreeSet<_>>().into_iter().collect();
    let mut previous = BTreeMap::new();
    for name in files.keys() {
        let earlier = if !name.contains('/') && anything_at(&git_dir.join(name)) { Some(regular_file(&git_dir.join(name), LARGEST_STATE_FILE)?) } else { None };
        previous.insert(name.clone(), earlier);
    }
    let placed = Placed { git_dir: git_dir.to_path_buf(), previous, made };
    if placed.made.iter().any(|folder| write::make_folder(&git_dir.join(folder), None).is_err()) {
        placed.take_back();
        return None;
    }
    for (name, data) in files {
        if write::replace(&git_dir.join(name), data, Mode::AsAPlainWrite, AtALink::Refuse).is_err() {
            placed.take_back();
            return None;
        }
    }
    Some(placed)
}
