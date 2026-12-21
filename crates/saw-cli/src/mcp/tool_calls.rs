//! Runs one of saw's five tools for an agent: reads its arguments, asks the session, and writes
//! the verdict, the document and the release that answered.

use serde::Deserialize;
use serde_json::{Map, Value};

use saw_model::documents::mcp::{Text, ToolCalled};

use super::session::{Answer, Session};

#[derive(Deserialize)]
struct FolderArgs {
    path: String,
}

#[derive(Deserialize)]
struct FilesArgs {
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct AuditArgs {
    #[serde(default)]
    again: bool,
}

#[derive(Deserialize)]
struct GovernArgs {
    repo: String,
    tool: String,
    #[serde(default)]
    args: Vec<String>,
}

fn unanswered() -> ToolCalled {
    ToolCalled { content: vec![Text::new("not verified".into())], is_error: true }
}

fn answered(answer: Answer) -> ToolCalled {
    let unverified = answer.verdict == "not verified" && answer.document.is_none();
    let mut content = vec![Text::new(answer.verdict)];
    if let Some(document) = answer.document {
        content.push(Text::new(serde_json::to_value(&document).map(|value| value.to_string()).unwrap_or_default()));
    }
    if let Some(release) = answer.release {
        content.push(Text::new(format!("saw {release}")));
    }
    ToolCalled { content, is_error: unverified }
}

fn arguments<T: for<'de> Deserialize<'de>>(arguments: Map<String, Value>) -> Result<T, ToolCalled> {
    serde_json::from_value(Value::Object(arguments)).map_err(|error| ToolCalled {
        content: vec![Text::new(format!("failed to deserialize parameters: {error}"))],
        is_error: true,
    })
}

/// Run the tool an agent named with its arguments, none for a name saw has no tool by.
pub(super) fn call(session: &mut Session, name: &str, given: Map<String, Value>) -> Option<ToolCalled> {
    let outcome = match name {
        "saw_scan_folder" => arguments::<FolderArgs>(given).map(|args| {
            if args.path.is_empty() {
                return unanswered();
            }
            answered(session.scan_paths(&[args.path]))
        }),
        "saw_scan_files" => arguments::<FilesArgs>(given).map(|args| {
            if args.paths.is_empty() || args.paths.iter().any(String::is_empty) {
                return unanswered();
            }
            answered(session.scan_paths(&args.paths))
        }),
        "saw_verdict" => arguments::<FolderArgs>(given).map(|args| {
            if args.path.is_empty() {
                return unanswered();
            }
            answered(session.scan_paths(&[args.path]))
        }),
        "saw_audit_summary" => arguments::<AuditArgs>(given).map(|args| answered(session.audit(args.again))),
        "saw_govern_update" => arguments::<GovernArgs>(given).map(|args| {
            if args.repo.is_empty() || !(args.tool == "git" || args.tool == "gh") {
                return unanswered();
            }
            answered(session.govern(&args.repo, &args.tool, &args.args))
        }),
        _ => return None,
    };
    Some(outcome.unwrap_or_else(|failed| failed))
}
