//! Collects what a history stores at each path, in the order the paths were first met.

use std::collections::{HashMap, HashSet};

use crate::programs::git::stored::EntryType;

/// One version a path stores: the object's id and its entry type.
pub type StoredEntry = (String, EntryType);

/// Each path met, in order, with the versions stored there.
#[derive(Debug, Default)]
pub struct ByPath {
    paths: Vec<(String, Vec<StoredEntry>)>,
    at: HashMap<String, usize>,
    held: HashSet<(usize, String, EntryType)>,
}

impl ByPath {
    /// Find a path's place, adding it when it is new. Takes the path. Returns its index.
    fn place(&mut self, path: &str) -> usize {
        if let Some(index) = self.at.get(path) {
            return *index;
        }
        self.paths.push((path.to_string(), Vec::new()));
        self.at.insert(path.to_string(), self.paths.len() - 1);
        self.paths.len() - 1
    }

    /// Add a version at a path, even one already there. Takes the path and the version.
    pub fn push(&mut self, path: &str, entry: StoredEntry) {
        let index = self.place(path);
        self.held.insert((index, entry.0.clone(), entry.1));
        self.paths[index].1.push(entry);
    }

    /// Add a version at a path unless the path already holds it. Takes the path and the version.
    pub fn add_new(&mut self, path: &str, entry: StoredEntry) {
        let index = self.place(path);
        if self.held.insert((index, entry.0.clone(), entry.1)) {
            self.paths[index].1.push(entry);
        }
    }

    /// Return each path with its versions, in the order the paths were met.
    pub fn entries(&self) -> &[(String, Vec<StoredEntry>)] {
        &self.paths
    }

    /// Give up the paths with their versions. Returns them in the order they were met.
    pub fn into_entries(self) -> Vec<(String, Vec<StoredEntry>)> {
        self.paths
    }
}
