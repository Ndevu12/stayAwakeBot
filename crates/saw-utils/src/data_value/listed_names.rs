//! Reads a field that holds a non-empty list of non-empty names.

use std::collections::BTreeSet;

use super::Value;

impl Value {
    /// Read a field's non-empty list of non-empty names, none for any other value.
    pub fn listed_names(&self, field: &str) -> Option<BTreeSet<String>> {
        let listed = self.get(field);
        let items: Option<Vec<String>> = listed.as_ref().and_then(Value::as_list).filter(|items| !items.is_empty()).and_then(|items| {
            items.iter().map(|name| name.as_text().filter(|name| !name.is_empty()).map(String::from)).collect()
        });
        items.map(|items| items.into_iter().collect())
    }
}
