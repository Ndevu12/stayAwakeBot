//! The ecosystems an update leaves alone, as the manifest in place records them.

use std::collections::BTreeMap;
use std::path::Path;

use saw_utils::data_value::Value;

use super::database::supported_ecosystems;
use super::manifest::{count_of, ecosystems, is_schema_compatible, read_manifest, saved_by_this_saw};
use super::manifest_writing::ManifestEntry;
use super::values::text_of;

/// The ecosystems kept, each with when it was saved, and whether an older saw saved any of them.
#[derive(Debug, Default)]
pub(super) struct KeptEcosystems {
    pub entries: BTreeMap<String, ManifestEntry>,
    pub from_an_older_saw: bool,
}

impl KeptEcosystems {
    /// Read the ecosystems a database folder holds beside the updated ones, none when it has no usable manifest.
    pub fn beside(updated: &BTreeMap<String, ManifestEntry>, cache_dir: &Path) -> KeptEcosystems {
        let Ok(Some(manifest)) = read_manifest(&cache_dir.join("manifest.json")) else { return KeptEcosystems::default() };
        if !is_schema_compatible(&manifest) {
            return KeptEcosystems::default();
        }
        let supported = supported_ecosystems();
        let entries: BTreeMap<String, ManifestEntry> = ecosystems(&manifest)
            .into_iter()
            .filter_map(|(ecosystem, entry)| Some((ecosystem.as_str()?.to_string(), entry)))
            .filter(|(ecosystem, _)| supported.contains(&ecosystem.as_str()) && !updated.contains_key(ecosystem))
            .map(|(ecosystem, entry)| (ecosystem, recorded(&entry, &manifest)))
            .collect();
        KeptEcosystems { from_an_older_saw: !entries.is_empty() && !saved_by_this_saw(&manifest), entries }
    }
}

/// Read one ecosystem's entry, saved when the whole database was unless the entry says otherwise.
fn recorded(entry: &Value, manifest: &Value) -> ManifestEntry {
    let text = |field: Option<Value>| field.filter(Value::is_truthy).map(|value| text_of(&value).with_surrogates_replaced());
    let count = |key: &str| count_of(entry.get(key)).to_i64().and_then(|count| usize::try_from(count).ok()).unwrap_or(usize::MAX);
    ManifestEntry {
        count: count("count"),
        malicious: count("malicious"),
        saved_at: text(entry.get("saved_at")).or_else(|| text(manifest.get("generated_at"))),
        sha256: text(entry.get("sha256")).unwrap_or_default(),
        source: text(entry.get("source")).unwrap_or_default(),
        vulnerabilities: count("vulnerabilities"),
    }
}
