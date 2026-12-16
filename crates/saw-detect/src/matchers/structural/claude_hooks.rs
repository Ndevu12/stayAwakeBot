//! Judges the hooks an agent settings file declares: a hook that runs a payload, and a hook that runs
//! on its own when a session opens or closes.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::patterns::PatternError;

use super::{ByKind, emit};
use crate::matchers::{FilePath, MatchedFinding};
use crate::matchers::base::ContentCheck;
use crate::matchers::command_shape::runs_downloaded_or_decoded_code;
use crate::matchers::content::Corroborators;
use crate::matchers::editor_task::{has_key, text};
use crate::matchers::payload_command::{font_tools_of, may_run_a_font};

const OPEN_EVENTS: [&str; 4] = ["SessionStart", "SessionEnd", "Notification", "PreCompact"];

/// Tell what payload a hook's command runs. Takes the command, the known-loader check with its
/// corroborators, the font tools' names and whether a plain font tool call is let through. Returns
/// the reason, None for none, or why a search stopped.
fn hook_payload(command: SurrogateStr<'_>, loader_check: (&ContentCheck, &Corroborators), font_tools: &[String], lifts: bool) -> Result<Option<&'static str>, PatternError> {
    if runs_downloaded_or_decoded_code(command)? {
        return Ok(Some("downloads or decodes code and runs it"));
    }
    if may_run_a_font(command, font_tools, lifts)? {
        return Ok(Some("executes a font/binary"));
    }
    Ok(loader_check.0.check(command, loader_check.1)?.map(|_| "known loader fingerprint"))
}

/// List the command hooks a settings file declares, each with its event. Takes the settings. Returns
/// the events and the commands, in file order.
fn command_hooks(settings: &Value) -> Vec<(SurrogateText, SurrogateText)> {
    let Some(Value::Map(events)) = settings.get("hooks") else { return Vec::new() };
    let mut hooks = Vec::new();
    for (event, groups) in events.iter() {
        let Value::List(groups) = groups else { continue };
        for group in groups.iter() {
            let Some(Value::List(inner)) = group.get("hooks") else { continue };
            for hook in inner.iter() {
                if hook.get("type") != Some(Value::Text("command".to_string())) {
                    continue;
                }
                if let Some(command) = text(hook.get("command").as_ref()) {
                    hooks.push((text(Some(&event)).unwrap_or_else(|| SurrogateText::from("")), command));
                }
            }
        }
    }
    hooks
}

/// Judge each command hook of an agent settings file. Takes the file's path, its value, the
/// signatures by kind and the known-loader check with its corroborators. Returns the findings, or why
/// a search stopped.
pub fn hook_findings(path: &FilePath, settings: &Value, by_kind: &ByKind<'_>, loader_check: (&ContentCheck, &Corroborators)) -> Result<Vec<MatchedFinding>, PatternError> {
    let runs_payload = by_kind.get("claude-hook-runs-payload");
    let autorun = by_kind.get("claude-hook-autorun");
    let font_tools = runs_payload.map(|signature| font_tools_of(std::slice::from_ref(signature))).unwrap_or_default();
    let lifts = !has_key(settings, "env");
    let mut found = Vec::new();
    for (event, command) in command_hooks(settings) {
        let shown: String = command.with_surrogates_replaced().chars().take(70).collect();
        let payload = hook_payload(command.view(), loader_check, &font_tools, lifts)?;
        let event_shown = event.with_surrogates_replaced();
        if let (Some(payload), Some(signature)) = (payload, runs_payload) {
            found.push(emit(signature, path, format!("{event_shown} hook — {payload}: {shown}"), None));
        } else if let Some(signature) = autorun.filter(|_| event.view().is_one_of(&OPEN_EVENTS)) {
            found.push(emit(signature, path, format!("{event_shown} hook auto-runs: {shown}"), None));
        }
    }
    Ok(found)
}
