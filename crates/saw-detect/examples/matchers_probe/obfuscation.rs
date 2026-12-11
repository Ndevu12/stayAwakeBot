//! Answers requests that ask the obfuscation analysis about source texts: the file and delta
//! verdicts and the exec-sink, character-code, folding and escape-run checks under them.

use std::fmt::Display;

use serde_json::{Value as Json, json};

use saw_detect::obfuscation::exec_sink::{fold_string_concats, has_exec_sink, has_exec_sink_beyond_decoding, is_charcode_shuffler};
use saw_detect::obfuscation::{analyze_delta, analyze_file, has_escape_run};

/// Give an answer, or the error that stopped it.
fn answered<T: Into<Json>, E: Display>(answer: Result<T, E>) -> Json {
    answer.map_or_else(|error| json!({"error": error.to_string()}), Into::into)
}

/// Ask every question of one text. Takes the text and the file before it, for the delta verdict.
/// Returns the answers.
fn answers(text: &str, baseline: &str) -> Json {
    json!({
        "file": answered(analyze_file(text, ".js", false)),
        "file_constructs_only": answered(analyze_file(text, ".js", true)),
        "delta": answered(analyze_delta(text, baseline)),
        "exec_sink": answered(has_exec_sink(text, false)),
        "exec_sink_strict": answered(has_exec_sink(text, true)),
        "exec_sink_beyond_decoding": answered(has_exec_sink_beyond_decoding(text)),
        "charcode_shuffler": answered(is_charcode_shuffler(text)),
        "folded": answered(fold_string_concats(text)),
        "escape_run": answered(has_escape_run(text)),
    })
}

/// Answer one obfuscation request. Takes the request: its texts, each with a baseline. Returns the
/// answers of each text.
pub fn answer(request: &Json) -> Json {
    let cases = request["cases"].as_array().cloned().unwrap_or_default();
    Json::Array(cases.iter().map(|case| answers(case[0].as_str().unwrap_or_default(), case[1].as_str().unwrap_or_default())).collect())
}
