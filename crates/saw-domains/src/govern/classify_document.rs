//! Builds the `govern` document `saw govern classify` prints for one command, on one line.

use saw_model::documents::govern::{GovernDocument, GovernField, RunWith, Setting};
use saw_utils::json::ordered::Ordered;
use saw_utils::json::writing::{to_string, Style};

use super::classify::Classified;

/// The version of the `govern` document.
pub const GOVERN_SCHEMA_VERSION: u32 = 1;
/// The tools classify reads.
pub const TOOLS: [&str; 2] = ["gh", "git"];

/// Write a document on one line, items parted by `, ` and every character past ASCII escaped.
pub fn written(document: &GovernDocument) -> String {
    to_string(document, Style::LINE).expect("a govern document is JSON")
}

/// Build the document that gives only a reason.
pub fn reason_only(reason: &str) -> GovernDocument {
    GovernDocument(vec![GovernField::SchemaVersion(GOVERN_SCHEMA_VERSION), GovernField::Reason(reason.to_string())])
}

/// Build the document for one command's answer.
pub fn document(answer: &Classified) -> GovernDocument {
    let mut fields = vec![
        GovernField::SchemaVersion(GOVERN_SCHEMA_VERSION),
        GovernField::Readable(answer.readable),
        GovernField::Subcommand(answer.subcommand.clone()),
        GovernField::Folder(answer.folder.clone()),
        GovernField::BringsFiles(answer.brings_files),
        GovernField::Checked(answer.checked),
    ];
    if let Some(reason) = &answer.reason {
        fields.push(GovernField::Reason(reason.clone()));
    }
    if let Some(run_with) = &answer.run_with {
        fields.push(GovernField::RunWith(RunWith {
            arguments: run_with.arguments.clone(),
            settings: run_with.settings.iter().map(|(key, value)| Setting { key: key.clone(), value: value.clone() }).collect(),
            environment: Ordered(run_with.environment.clone()),
        }));
    }
    GovernDocument(fields)
}
