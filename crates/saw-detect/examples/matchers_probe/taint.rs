//! Answers requests that ask the taint analysis about source texts: the dropper, the wipe, the forms
//! that run code built at run time, the scrubbed views and the primitives under them.

use serde_json::{Value as Json, json};

use saw_detect::source_text::shannon;
use saw_detect::taint::dropper::dropper_forms;
use saw_detect::taint::flow::{decode_nested_in_exec, decoded_variable_reaches_exec, has_encoded_payload};
use saw_detect::taint::vocabulary::{is_decode_encoding, is_shell_interpreter};
use saw_detect::taint::{detect_destructive, detect_dropper, has_corroborated_dynamic_exec, scrubbed};
use saw_utils::patterns::PatternError;

/// Ask every question of one text. Takes the text. Returns the answers, or why a search stopped.
fn answers(text: &str) -> Result<Json, PatternError> {
    let wipe = detect_destructive(text)?.map(|verdict| json!({"secure": verdict.secure, "reason": verdict.reason, "gated": verdict.gated}));
    Ok(json!({
        "dropper": detect_dropper(text)?,
        "dropper_forms": dropper_forms(text)?,
        "destructive": wipe,
        "dynamic_exec": has_corroborated_dynamic_exec(text, false)?,
        "dynamic_exec_strict": has_corroborated_dynamic_exec(text, true)?,
        "scrubbed": scrubbed(text, true),
        "comments_scrubbed": scrubbed(text, false),
        "encoded_payload": has_encoded_payload(text)?,
        "decoded_variable_reaches_exec": decoded_variable_reaches_exec(text)?,
        "decode_nested_in_exec": decode_nested_in_exec(text)?,
        "shannon": shannon(text),
        "decode_encoding": is_decode_encoding(text),
        "shell_interpreter": is_shell_interpreter(text),
    }))
}

/// Answer one taint request. Takes the request: its texts. Returns the answers of each text, or the
/// error that stopped one.
pub fn answer(request: &Json) -> Json {
    let texts = request["texts"].as_array().cloned().unwrap_or_default();
    Json::Array(texts.iter().map(|text| answers(text.as_str().unwrap_or_default()).unwrap_or_else(|error| json!({"error": error.to_string()}))).collect())
}
