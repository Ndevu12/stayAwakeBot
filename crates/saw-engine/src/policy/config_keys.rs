//! Finds the keys of a config that saw does not know, and says where a misplaced one belongs.

use saw_utils::data_value::Value;
use saw_utils::safe_text::plain;

const LONGEST_KEY_SHOWN: usize = 80;
/// The section of older configs that nothing reads.
const ALERTS: &str = "alerts";

/// A part of a config, by the keys that lead to it, and the keys it may hold.
type Part = (&'static [&'static str], &'static [&'static str]);

const PARTS: [Part; 4] = [
    (&[], &["settings", "targets", "allowlist", ALERTS]),
    (
        &["settings"],
        &[
            "exclude_dirs",
            "keep_dirs",
            "max_file_bytes",
            "remote_clone_depth",
            "scan_build_outputs",
            "deep",
            "history",
            "dependency_advisories",
            "external_audit",
            "require_db",
            "jobs",
            "parallel_min_files",
            "reports_dir",
            "signatures_path",
        ],
    ),
    (&["targets"], &["local", "github"]),
    (&["targets", "github"], &["users", "orgs", "include_forks", "include_archived"]),
];

/// Say which keys of a config saw does not know, where a misplaced one belongs, and to correct them. None when saw knows them all.
pub(super) fn unknown_keys(contents: &Value) -> Option<String> {
    let (mut unknown, mut belongs) = (Vec::new(), Vec::new());
    for (path, known) in PARTS {
        let part = path.iter().try_fold(contents.clone(), |value, key| value.get(key));
        let Some(entries) = part.as_ref().and_then(Value::as_map) else { continue };
        for (key, value) in entries.iter().filter(|(key, _)| !key.as_text().is_some_and(|key| known.contains(&key))) {
            unknown.push(shown(path, &key));
            belongs.extend(place_of(&key));
            belongs.extend(value.as_map().into_iter().flat_map(|held| held.iter()).filter_map(|(held, _)| place_of(&held)));
        }
    }
    let (named, them) = match unknown.len() {
        0 => return None,
        1 => ("a key saw does not know", "it"),
        _ => ("keys saw does not know", "them"),
    };
    belongs.dedup();
    let belongs: String = belongs.iter().map(|place| format!(" {place}.")).collect();
    Some(format!("has {named}: {}.{belongs} Correct {them}", unknown.join(", ")))
}

/// Say that a config's `alerts` section has no effect and what decides where alerts go, None for a config with no such section.
pub(super) fn alerts_without_effect(contents: &Value) -> Option<&'static str> {
    let entries = contents.as_map()?;
    let held = entries.iter().any(|(key, _)| key.as_text() == Some(ALERTS));
    held.then_some("has an `alerts` section, which has no effect: `saw scan --alert` sends alerts, and SLACK_WEBHOOK_URL and GITHUB_REPOSITORY say where. Remove the section.")
}

fn shown(path: &[&str], key: &Value) -> String {
    let named = path.iter().map(|part| (*part).to_string()).chain([plain(&key.display_text().as_str().into(), LONGEST_KEY_SHOWN)]);
    format!("`{}`", named.collect::<Vec<_>>().join("."))
}

/// Say where a key saw knows belongs, None for one it knows nowhere.
fn place_of(key: &Value) -> Option<String> {
    let key = key.as_text()?;
    let (path, _) = PARTS.iter().find(|(_, known)| known.contains(&key))?;
    let place = if path.is_empty() { "at the top level".to_string() } else { format!("under `{}`", path.join(".")) };
    Some(format!("`{key}` belongs {place}"))
}
