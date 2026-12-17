//! Lets in an update saw held: asks the person at a terminal, or else the editor that named a
//! questions folder, then runs the command saw names and says what became of the update.

use std::ffi::OsString;
use std::path::Path;

use saw_git::command_typing::tables::table;
use saw_platform::programs::attached::output_read;
use saw_present::standin_messages::{held_for_review, left_the_folder_unchanged, let_in_after_review, let_in_question, let_in_result, shell_word, type_the_folder_name};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::decisions::{attended, read_answer};
use super::editor_questions::{Asked, Question, LET_IN};
use super::govern::say_why_held;
use super::questions_folder::QuestionsFolder;

const HELD_FINDING_FIELDS: &str = "held_finding_fields";
const CONFIRM: &str = "--confirm";

/// Say why saw held the update, then ask whether to let it in. Gives the let-in command's exit
/// code, or the held code when the folder is left unchanged.
pub fn let_in_or_leave(saw: &Path, tool: &str, args: &[String], answer: &Value, held: i32, holding_is_temporary: bool) -> i32 {
    say_why_held(answer);
    let command = command_at(answer, "let_in");
    if command.len() < 2 {
        return held;
    }
    let typed = decision_text(answer, "confirm").as_deref() == Some("typed");
    let folder_name = decision_text(answer, "type_to_confirm").unwrap_or_default();
    if !attended() {
        if editor_lets_in(answer, &command, typed, tool, args) {
            let confirmation = if typed { vec![CONFIRM.to_string(), folder_name] } else { Vec::new() };
            return let_in(saw, &command, &confirmation, held);
        }
        let later = command_at(answer, "let_in_later");
        if !later.is_empty() {
            eprintln!("{}", held_for_review(&later.iter().map(|word| shell_word(word)).collect::<Vec<_>>().join(" ")));
        } else if !holding_is_temporary {
            eprintln!("{}", let_in_after_review(&command.join(" "), typed));
        }
        return held;
    }
    let mut confirmation = Vec::new();
    if typed {
        eprint!("{}", type_the_folder_name(&folder_name));
        confirmation.extend([CONFIRM.to_string(), read_answer()]);
    } else {
        eprint!("{}", let_in_question());
        if !matches!(read_answer().to_lowercase().as_str(), "y" | "yes") {
            eprintln!("{}", left_the_folder_unchanged());
            return held;
        }
    }
    let_in(saw, &command, &confirmation, held)
}

/// Run the command saw names to let a held update in, reading its answer and saying in one line
/// what became of the update. Gives the command's exit code, or the held code when it did not run.
fn let_in(saw: &Path, command: &[String], confirmation: &[String], held: i32) -> i32 {
    let given: Vec<OsString> = command[1..].iter().chain(confirmation).map(OsString::from).collect();
    let Ok((code, stdout)) = output_read(saw, &given) else { return held };
    let answer = loads(String::from_utf8_lossy(&stdout).trim()).unwrap_or(Value::Null);
    let applied = match answer.get("applied") {
        Some(Value::Bool(applied)) => Some(applied),
        _ => None,
    };
    let outcome = answer.get("outcome").as_ref().and_then(Value::as_text).map(String::from);
    let reason = answer.get("reason").as_ref().and_then(Value::as_text).map(String::from);
    eprintln!("{}", let_in_result(applied, outcome.as_deref(), reason.as_deref()));
    code.unwrap_or(held)
}

/// Ask the editor that named a questions folder whether to let in an update saw held. Tell
/// whether its answer lets exactly the checked commit in.
fn editor_lets_in(answer: &Value, command: &[String], infected: bool, tool: &str, args: &[String]) -> bool {
    let Some(accept) = command.iter().skip_while(|word| *word != "--accept").nth(1) else { return false };
    let Some(folder) = QuestionsFolder::named() else { return false };
    let next_steps = answer.get("next_steps").as_ref().and_then(Value::as_list).map(|steps| steps.iter().filter_map(|step| step.as_text().map(String::from)).collect()).unwrap_or_default();
    let asked = Asked::Held { accept: accept.clone(), confirm: infected, findings: held_findings(answer), next_steps };
    folder.ask(&Question::about(tool, args, asked)) == Some(LET_IN)
}

/// Read the findings of a held update, each with the fields the status record gives it.
fn held_findings(answer: &Value) -> Vec<Value> {
    let fields = table(HELD_FINDING_FIELDS);
    let result = answer.get("scan").and_then(|scan| scan.get("results")).and_then(|results| results.as_list().and_then(|listed| listed.get(0)));
    let findings = result.and_then(|result| result.get("findings")).and_then(|findings| findings.as_list().map(|listed| listed.iter().collect::<Vec<_>>()));
    findings.unwrap_or_default().into_iter().filter(|finding| matches!(finding, Value::Map(_))).map(|finding| {
        Value::map(fields.iter().map(|field| (Value::Text(field.to_string()), finding.get(field).unwrap_or(Value::Null))).collect())
    }).collect()
}

/// Read a command the answer's decision names, none when it names no command there.
fn command_at(answer: &Value, key: &str) -> Vec<String> {
    let named = answer.get("decision").and_then(|decision| decision.get(key));
    named.as_ref().and_then(Value::as_list).map(|parts| parts.iter().filter_map(|part| part.as_text().map(String::from)).collect()).unwrap_or_default()
}

fn decision_text(answer: &Value, key: &str) -> Option<String> {
    answer.get("decision").and_then(|decision| decision.get(key)).as_ref().and_then(Value::as_text).map(String::from)
}
