//! Reads a remote repository's workflows from GitHub and finds the SAW Guard gate in them, telling
//! a repository with no gate apart from one whose workflows could not be read.

use std::collections::BTreeMap;

use saw_platform::network::github::contents::{read_dir, read_file};
use saw_platform::network::github::{Fetch, ReadCause, ReadFailure};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::constants::WORKFLOW_DIR;
use super::local_files::ACTION_FILES;
use super::refs::{find_saw_guard, SawGuardRef};

/// What reading a repository's workflows for the SAW Guard gate found: the gate, none when no
/// workflow uses it, and the cause when the workflows could not be read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GateProbe {
    pub gate: Option<SawGuardRef>,
    pub cause: Option<ReadCause>,
}

/// Tell whether a folder entry is a workflow file. Takes the entry. Returns the answer.
fn is_workflow_file(entry: &Value) -> bool {
    let name = entry.get("name").map(|name| name.display_text()).unwrap_or_default();
    entry.as_map().is_some() && entry.get("type") == Some(Value::Text("file".into())) && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// Read a repository's workflows, each readable one's text by its path, or why the folder could
/// not be read: `not_found` for a repository with no workflows folder.
pub fn remote_workflows(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Result<BTreeMap<SurrogateText, String>, ReadFailure> {
    let entries = read_dir(fetch, owner, repo, WORKFLOW_DIR, token)?;
    let mut workflows = BTreeMap::new();
    for entry in entries.iter().filter(|entry| is_workflow_file(entry)) {
        let path = entry.get("path").unwrap_or(Value::Null).display_text();
        if let Ok(text) = read_file(fetch, owner, repo, &path, token) {
            workflows.insert(SurrogateText::from(path), text);
        }
    }
    Ok(workflows)
}

/// Find the SAW Guard gate in a remote repository's workflows. Takes the repository's
/// `OWNER/NAME`, the token, and the fetch GitHub is read through. Returns the probe.
pub fn probe_remote_gate(slug: &str, token: Option<&str>, fetch: Fetch<'_>) -> GateProbe {
    let Some((owner, name)) = slug.split_once('/') else { return GateProbe::default() };
    match remote_workflows(fetch, owner, name, token) {
        Ok(workflows) => GateProbe { gate: find_saw_guard(&workflows), cause: None },
        Err(failure) if failure.cause == ReadCause::NotFound => GateProbe::default(),
        Err(failure) => GateProbe { gate: None, cause: Some(failure.cause) },
    }
}

/// Read the definition of the local action a `uses: ./path` names in a remote repository, none when
/// it has none that can be read.
pub fn remote_action(fetch: Fetch<'_>, owner: &str, repo: &str, uses: &str, token: Option<&str>) -> Option<String> {
    let folder = uses[2..].trim_matches('/');
    ACTION_FILES.iter().find_map(|name| read_file(fetch, owner, repo, &format!("{folder}/{name}"), token).ok())
}
