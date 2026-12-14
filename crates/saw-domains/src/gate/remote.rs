//! Reads a remote repository's workflows from GitHub and finds the SAW Guard gate in them, telling
//! a repository with no gate apart from one whose workflows could not be read.

use std::collections::BTreeMap;

use saw_platform::network::github::contents::{read_dir, read_file};
use saw_platform::network::github::{Fetch, ReadCause};
use saw_utils::data_value::Value;

use super::constants::WORKFLOW_DIR;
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

/// Read a repository's workflows. Takes the fetch, the owner, the repository and the token.
/// Returns each readable workflow's text by its path, or the cause the folder could not be read.
fn remote_workflows(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Result<BTreeMap<String, String>, ReadCause> {
    let entries = match read_dir(fetch, owner, repo, WORKFLOW_DIR, token) {
        Ok(entries) => entries,
        Err(failure) if failure.cause == ReadCause::NotFound => return Ok(BTreeMap::new()),
        Err(failure) => return Err(failure.cause),
    };
    let mut workflows = BTreeMap::new();
    for entry in entries.iter().filter(|entry| is_workflow_file(entry)) {
        let path = entry.get("path").unwrap_or(Value::Null).display_text();
        if let Ok(text) = read_file(fetch, owner, repo, &path, token) {
            workflows.insert(path, text);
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
        Err(cause) => GateProbe { gate: None, cause: Some(cause) },
    }
}
