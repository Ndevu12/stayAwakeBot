//! Reads a remote repository's workflows from GitHub and finds the SAW Guard gate in them, telling
//! a repository with no gate apart from one whose workflows could not be read.

use saw_model::gate::UnreadFile;
use saw_platform::network::github::contents::{read_dir, read_file};
use saw_platform::network::github::{Fetch, ReadCause, ReadFailure};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::constants::WORKFLOW_DIR;
use super::local_files::ACTION_FILES;
use super::refs::{find_saw_guard, SawGuardRef};
use super::workflows::Workflows;

/// What reading a repository's workflows for the SAW Guard gate found: the gate, the cause when the
/// workflows could not be read, and the workflows not read where no other holds the gate.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GateProbe {
    pub gate: Option<SawGuardRef>,
    pub cause: Option<ReadCause>,
    pub unread: Vec<UnreadFile>,
}

/// Tell whether a folder entry is a workflow file. Takes the entry. Returns the answer.
fn is_workflow_file(entry: &Value) -> bool {
    let name = entry.get("name").map(|name| name.display_text()).unwrap_or_default();
    entry.as_map().is_some() && entry.get("type") == Some(Value::Text("file".into())) && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// Read a repository's workflows, or why the folder could not be read: `not_found` for a repository without one.
pub fn remote_workflows(fetch: Fetch<'_>, owner: &str, repo: &str, token: Option<&str>) -> Result<Workflows, ReadFailure> {
    let entries = read_dir(fetch, owner, repo, WORKFLOW_DIR, token)?;
    let mut workflows = Workflows::default();
    for entry in entries.iter().filter(|entry| is_workflow_file(entry)) {
        let path = entry.get("path").unwrap_or(Value::Null).display_text();
        match read_file(fetch, owner, repo, &path, token) {
            Ok(text) => {
                workflows.texts.insert(SurrogateText::from(path), text);
            }
            Err(failure) => workflows.unread.push(unread_file(path, failure.cause)),
        }
    }
    Ok(workflows)
}

/// Name a file GitHub did not give, and why.
fn unread_file(path: String, cause: ReadCause) -> UnreadFile {
    UnreadFile { path: SurrogateText::from(path), why: cause.in_words().to_string() }
}

/// Find the SAW Guard gate in the workflows of a repository on GitHub, named `OWNER/NAME`.
pub fn probe_remote_gate(slug: &str, token: Option<&str>, fetch: Fetch<'_>) -> GateProbe {
    let Some((owner, name)) = slug.split_once('/') else { return GateProbe::default() };
    match remote_workflows(fetch, owner, name, token) {
        Ok(workflows) => {
            let gate = find_saw_guard(&workflows.texts);
            let unread = if gate.is_none() { workflows.unread } else { Vec::new() };
            GateProbe { gate, cause: None, unread }
        }
        Err(failure) if failure.cause == ReadCause::NotFound => GateProbe::default(),
        Err(failure) => GateProbe { cause: Some(failure.cause), ..GateProbe::default() },
    }
}

/// Read the definition of the local action a `uses: ./path` names in a remote repository, none when
/// it has none, or the file that could not be read.
pub fn remote_action(fetch: Fetch<'_>, owner: &str, repo: &str, uses: &str, token: Option<&str>) -> Result<Option<String>, UnreadFile> {
    let folder = uses[2..].trim_matches('/');
    for name in ACTION_FILES {
        let path = format!("{folder}/{name}");
        match read_file(fetch, owner, repo, &path, token) {
            Ok(text) => return Ok(Some(text)),
            Err(failure) if failure.cause == ReadCause::NotFound => {}
            Err(failure) => return Err(unread_file(path, failure.cause)),
        }
    }
    Ok(None)
}
