//! Reads the packages an npm `package-lock.json` or `npm-shrinkwrap.json` locks: the `packages` map
//! of lockfile versions 2 and 3 and the nested `dependencies` tree of version 1.

use saw_utils::data_value::Value;
use saw_utils::jsonc::load_jsonc;

use super::super::reading::{LockfileError, Pinned, text_of};
use crate::dependencies::text::{after_last, holds, is_filled};

const MAX_TREE_DEPTH: usize = 100;
const INSTALL_FOLDER: &str = "node_modules/";

/// Read every package a lockfile locks. Takes its text. Returns the packages, those of the
/// `packages` map first, or the error main raises reading the JSON.
pub(super) fn npm_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let mut pinned = Vec::new();
    let Some(data @ Value::Map(_)) = load_jsonc(text)? else { return Err(LockfileError::NotParsed) };
    if let Some(Value::Map(packages)) = data.get("packages") {
        for (path, meta) in packages.iter() {
            let (Some(path), Value::Map(_)) = (path.to_surrogate_text(), &meta) else { continue };
            let Some(version) = text_of(meta.get("version").as_ref()) else { continue };
            if !holds(&path, INSTALL_FOLDER) {
                continue;
            }
            let named = meta.get("name").filter(Value::is_truthy);
            let name = match named {
                Some(named) => named.to_surrogate_text(),
                None => Some(after_last(&path, INSTALL_FOLDER)),
            };
            if let Some(name) = name.filter(is_filled) {
                pinned.push((name, version));
            }
        }
    }
    walk_tree(data.get("dependencies"), &mut pinned, 0);
    Ok(pinned)
}

/// Walk a version 1 `dependencies` tree, keeping each package with a version. Takes the tree, the
/// list it adds to and the depth reached.
fn walk_tree(tree: Option<Value>, pinned: &mut Vec<Pinned>, depth: usize) {
    let Some(Value::Map(tree)) = tree else { return };
    if depth > MAX_TREE_DEPTH {
        return;
    }
    for (name, meta) in tree.iter() {
        let (Some(name), Value::Map(_)) = (name.to_surrogate_text(), &meta) else { continue };
        if let Some(version) = text_of(meta.get("version").as_ref()) {
            pinned.push((name, version));
        }
        walk_tree(meta.get("dependencies"), pinned, depth + 1);
    }
}
