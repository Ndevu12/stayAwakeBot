//! The marks tomllib keeps on keys: a namespace frozen by an inline table or array, and a table
//! declared explicitly, which neither a header nor a dotted key may open again.

use std::collections::{HashMap, HashSet};

/// A namespace frozen by an inline table or array.
pub const FROZEN: u8 = 1;
/// A table declared explicitly.
pub const EXPLICIT_NEST: u8 = 2;

/// The marks of one key and of the keys under it.
#[derive(Default)]
struct Marks {
    own: HashSet<u8>,
    inherited: HashSet<u8>,
    nested: HashMap<String, Marks>,
}

/// Every key's marks, and the marks a dotted key leaves until the next header.
#[derive(Default)]
pub struct Flags {
    marks: HashMap<String, Marks>,
    pending: HashSet<(Vec<String>, u8)>,
}

impl Flags {
    /// Hold a mark until the next header. Takes the key and the mark.
    pub fn add_pending(&mut self, key: Vec<String>, flag: u8) {
        self.pending.insert((key, flag));
    }

    /// Set every held mark.
    pub fn finalize_pending(&mut self) {
        for (key, flag) in std::mem::take(&mut self.pending) {
            self.set(&key, flag, false);
        }
    }

    /// Clear the marks of a key and every key under it. Takes the key.
    pub fn unset_all(&mut self, key: &[String]) {
        let Some((stem, parents)) = key.split_last() else { return };
        let mut marks = &mut self.marks;
        for part in parents {
            match marks.get_mut(part) {
                Some(found) => marks = &mut found.nested,
                None => return,
            }
        }
        marks.remove(stem);
    }

    /// Mark a key, and with `inherited` every key under it. Takes the key, the mark and whether the
    /// keys under it inherit it.
    pub fn set(&mut self, key: &[String], flag: u8, inherited: bool) {
        let Some((stem, parents)) = key.split_last() else { return };
        let mut marks = &mut self.marks;
        for part in parents {
            marks = &mut marks.entry(part.clone()).or_default().nested;
        }
        let stem_marks = marks.entry(stem.clone()).or_default();
        if inherited { stem_marks.inherited.insert(flag) } else { stem_marks.own.insert(flag) };
    }

    /// Tell whether a key carries a mark, its own or one a key above it passes down. Takes the key
    /// and the mark. Returns the answer, false for the document's root.
    pub fn is(&self, key: &[String], flag: u8) -> bool {
        let Some((stem, parents)) = key.split_last() else { return false };
        let mut marks = &self.marks;
        for part in parents {
            let Some(found) = marks.get(part) else { return false };
            if found.inherited.contains(&flag) {
                return true;
            }
            marks = &found.nested;
        }
        marks.get(stem).is_some_and(|found| found.own.contains(&flag) || found.inherited.contains(&flag))
    }
}
