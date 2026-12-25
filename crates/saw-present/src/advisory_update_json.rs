//! Writes `saw db update --json`: what an update did as one JSON object, each ecosystem with its
//! counts or the error that stopped it, the manifest written, the verdict and the command to retry.

use saw_model::advisory_update::{UpdateOutcome, UpdateStopped, UpdateVerdict};
use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::shell_words::quote;

/// What `saw db update` was asked: the ecosystems named, and the folder named, if any.
#[derive(Debug, Clone, Copy)]
pub struct UpdateAsked<'a> {
    pub ecosystems: &'a [String],
    pub named_folder: Option<&'a str>,
}

fn count(count: usize) -> Value {
    Value::Integer(i64::try_from(count).unwrap_or(i64::MAX))
}

fn fields(entries: Vec<(&str, Value)>) -> Value {
    Value::map(entries.into_iter().map(|(key, value)| (Value::plain_text(key), value)).collect())
}

/// Name a verdict in the JSON's words. Takes it. Returns the word.
pub fn update_verdict_word(verdict: UpdateVerdict) -> &'static str {
    match verdict {
        UpdateVerdict::Updated => "updated",
        UpdateVerdict::PartlyUpdated => "partly-updated",
        UpdateVerdict::Failed => "failed",
    }
}

fn error_of(stopped: &UpdateStopped) -> Value {
    let (UpdateStopped::Refused { exception, text: message } | UpdateStopped::Failed { exception, text: message }) = stopped;
    fields(vec![("kind", Value::plain_text(exception)), ("message", Value::plain_text(message))])
}

/// Write the command that runs the same update again. Takes what was asked. Returns it.
pub fn retry_command(asked: UpdateAsked) -> String {
    let mut words = vec!["saw db update".to_string()];
    for ecosystem in asked.ecosystems {
        words.push(format!("-e {}", quote(ecosystem.as_str()).with_surrogates_replaced()));
    }
    if let Some(folder) = asked.named_folder {
        words.push(format!("--cache-dir {}", quote(folder).with_surrogates_replaced()));
    }
    words.join(" ")
}

/// Write what an update did as `saw db update --json` prints it. Takes what it did, the folder
/// written, what was asked, the verdict, and whether running it again can finish it. Returns the
/// text, ending in a line end.
pub fn update_json(outcome: &UpdateOutcome, folder: &str, asked: UpdateAsked, verdict: UpdateVerdict, retry_helps: bool) -> Result<String, String> {
    let mut ecosystems: Vec<Value> = outcome
        .written
        .iter()
        .map(|update| {
            fields(vec![
                ("ecosystem", Value::plain_text(&update.ecosystem)),
                ("count", count(update.count)),
                ("malicious", count(update.malicious)),
                ("vulnerabilities", count(update.vulnerabilities)),
                ("error", Value::Null),
            ])
        })
        .collect();
    if let Some(stop) = &outcome.stop
        && let Some(ecosystem) = &stop.ecosystem
    {
        ecosystems.push(fields(vec![
            ("ecosystem", Value::plain_text(ecosystem)),
            ("count", Value::Null),
            ("malicious", Value::Null),
            ("vulnerabilities", Value::Null),
            ("error", error_of(&stop.stopped)),
        ]));
    }
    let saved = |pick: fn(&saw_model::advisory_update::SavedManifest) -> &String| outcome.saved.as_ref().map_or(Value::Null, |saved| Value::plain_text(pick(saved)));
    let document = fields(vec![
        ("cache_dir", Value::plain_text(folder)),
        ("ecosystems", Value::list(ecosystems)),
        ("snapshot", saved(|manifest| &manifest.snapshot)),
        ("generated_at", saved(|manifest| &manifest.generated_at)),
        ("error", outcome.stop.as_ref().map_or(Value::Null, |stop| error_of(&stop.stopped))),
        ("verdict", Value::plain_text(update_verdict_word(verdict))),
        ("run", if retry_helps { Value::plain_text(&retry_command(asked)) } else { Value::Null }),
    ]);
    Ok(to_string(&document, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}
