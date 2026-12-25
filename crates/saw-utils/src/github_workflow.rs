//! Reads a GitHub Actions workflow's triggers and jobs.

use crate::data_value::Value;

/// Find the value a mapping holds under a key Python counts equal to `True`. Takes the mapping.
/// Returns the value, or None.
fn true_keyed(document: &Value) -> Option<Value> {
    let entries = document.as_map()?;
    entries.iter().find(|(key, _)| matches!(key, Value::Bool(true) | Value::Integer(1)) || *key == Value::Float(1.0)).map(|(_, value)| value)
}

/// Name the events a workflow runs on. Takes the parsed workflow. Returns the event names, in the
/// order the workflow writes them.
pub fn triggers(document: &Value) -> Vec<String> {
    let raw = document.get("on").filter(|raw| *raw != Value::Null).or_else(|| true_keyed(document));
    let mut names: Vec<String> = match raw {
        Some(Value::Text(name)) => vec![name],
        Some(Value::List(items)) => items.iter().filter_map(|item| item.as_text().map(String::from)).collect(),
        Some(Value::Map(entries)) => entries.iter().filter_map(|(key, _)| key.as_text().map(String::from)).collect(),
        _ => Vec::new(),
    };
    let mut seen = Vec::new();
    names.retain(|name| {
        let first = !seen.contains(name);
        seen.push(name.clone());
        first
    });
    names
}

/// List a workflow's jobs, in the order the workflow gives them. Takes the parsed workflow. Returns
/// each job that is a mapping.
pub fn jobs(document: &Value) -> Vec<Value> {
    jobs_by_id(document).into_iter().map(|(_, job)| job).collect()
}

/// List a workflow's jobs by id, in the order the workflow gives them. Takes the parsed workflow.
/// Returns each job that is a mapping, with the id it is written under.
pub fn jobs_by_id(document: &Value) -> Vec<(Value, Value)> {
    match document.get("jobs") {
        Some(Value::Map(entries)) => entries.iter().filter(|(_, job)| job.as_map().is_some()).collect(),
        _ => Vec::new(),
    }
}
