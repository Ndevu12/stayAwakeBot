//! Keeps the permissions GitHub granted each App installation token this run minted.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use saw_utils::data_value::Value;

/// A token's permissions, each a name and its level.
type Granted = Vec<(String, String)>;

/// Each minted token's permissions.
fn minted() -> &'static Mutex<BTreeMap<String, Granted>> {
    static MINTED: OnceLock<Mutex<BTreeMap<String, Granted>>> = OnceLock::new();
    MINTED.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Keep the permissions a token was minted with, when GitHub named any.
pub fn record(token: &str, permissions: Option<&Value>) {
    let Some(entries) = permissions.and_then(Value::as_map) else { return };
    let named: Vec<(String, String)> = entries.iter().map(|(name, level)| (name.display_text(), level.display_text())).collect();
    if !named.is_empty() {
        minted().lock().expect("the permissions are never poisoned").insert(token.to_string(), named);
    }
}

/// Give the permissions a token was minted with, none when this run did not mint it.
pub fn permissions_for(token: &str) -> Option<Granted> {
    minted().lock().expect("the permissions are never poisoned").get(token).cloned()
}
