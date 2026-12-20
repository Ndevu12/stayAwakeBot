//! Reads and records one repository's entry in a record of trees, whatever the entry holds.

use std::path::Path;

use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;

use super::{CleanTrees, Remembered, TreesRecord, remember, roots};
use crate::records::Records;

/// Record what a record of trees holds for a repository, reading the record afresh and writing it
/// in the same step, dropping each repository whose folder is gone.
pub fn remember_entry(records: &Records, stores: &Stores, which: TreesRecord, root: &Path, held: Value) -> Remembered {
    remember(records, stores, which, root, held)
}

/// Read what a record of trees holds for a repository, None when it holds nothing for it.
pub fn entry_for(records: &Records, stores: &Stores, which: TreesRecord, root: &Path) -> Option<Value> {
    let root = roots::written_as(root)?;
    let loaded = CleanTrees::load(records, stores, which).record;
    loaded.entries.into_iter().find(|(named, _)| roots::same_text(named, &root)).map(|(_, held)| held)
}
