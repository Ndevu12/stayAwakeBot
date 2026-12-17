//! Asks `saw govern` about a command: prepare checks it in a holding folder, and apply writes an
//! update saw checked into the open folder. Never says a command succeeded when it did not run.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use saw_platform::programs::attached::output_read;
use saw_platform::programs::process_id;
use saw_present::standin_messages::{could_not_be_checked, held, left_unchanged, next_step, not_written, update_cannot_be_checked, why_not_brought_in};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::decisions::{attended, run_or_leave};
use super::let_in::let_in_or_leave;
use super::target_repo;

/// What became of a command sent to saw.
enum Checked {
    /// saw applied it, held it, or the user decided: the command ends with this code.
    Ended(i32),
    /// saw answered that it runs as typed.
    RunsAsTyped,
    /// saw could not be reached, or could not answer.
    Unanswered,
}

/// Ask saw about a command. Gives the exit code of a command saw governed, or none to run the real
/// program: saw said it runs as typed, or could not answer one it need not check.
pub fn govern(tool: &str, args: &[String], real: &Path, for_what_it_names: bool, must_check: bool) -> Option<i32> {
    let checked = match super::found_programs::real_saw().and_then(|saw| holding_dir(must_check).map(|holding| (saw, holding))) {
        Some((saw, (holding, temporary))) => {
            let checked = govern_with(&saw, tool, args, &holding, temporary, real, for_what_it_names);
            if temporary {
                let _ = fs::remove_dir_all(&holding);
            }
            checked
        }
        None => Checked::Unanswered,
    };
    match checked {
        Checked::Ended(code) => Some(code),
        Checked::RunsAsTyped => None,
        Checked::Unanswered if must_check => {
            eprintln!("{}", could_not_be_checked(tool));
            Some(2)
        }
        Checked::Unanswered => None,
    }
}

/// Pick the holding folder: a placer's `SAW_GOVERN_HOLDING` as given, else, in system mode or when
/// saw must check the command, a new folder of the stand-in's own under the system's temporary one.
fn holding_dir(must_check: bool) -> Option<(PathBuf, bool)> {
    if let Some(given) = env::var_os("SAW_GOVERN_HOLDING") {
        return Some((PathBuf::from(given), false));
    }
    if !must_check {
        env::var_os("SAW_GOVERN_SYSTEM")?;
    }
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_nanos()).unwrap_or(0);
    let temp = env::temp_dir();
    fs::create_dir_all(&temp).ok()?;
    let dir = temp.join(format!("saw-govern-{}-{nanos}", process_id()));
    fs::create_dir(&dir).ok()?;
    Some((dir, true))
}

/// Run `saw govern prepare`, then `apply` when it comes back clean.
fn govern_with(saw: &Path, tool: &str, args: &[String], holding: &Path, holding_is_temporary: bool, real: &Path, for_what_it_names: bool) -> Checked {
    let repo = target_repo(args);
    let mut asked: Vec<OsString> = ["govern", "prepare", "--json", "--repo", &repo, "--into"].map(OsString::from).to_vec();
    asked.push(holding.into());
    if for_what_it_names {
        asked.push("--brings-no-files".into());
    }
    if holding_is_temporary && !attended() {
        asked.push("--no-one-to-ask".into());
    }
    asked.extend(["--tool", tool, "--"].map(OsString::from));
    asked.extend(args.iter().map(OsString::from));
    let Ok((code, stdout)) = output_read(saw, &asked) else { return Checked::Unanswered };
    let answer = parsed(&stdout);
    if answer.get("passthrough").is_some_and(|value| matches!(value, Value::Bool(true))) {
        return Checked::RunsAsTyped;
    }
    if answer.get("refused").is_some_and(|value| matches!(value, Value::Map(_))) {
        relay_output(&answer);
    }
    if offers(&answer, "let-in") {
        let held = code.filter(|code| *code != 0).unwrap_or(1);
        return Checked::Ended(let_in_or_leave(saw, tool, args, &answer, held, holding_is_temporary));
    }
    if let Some(reason) = unchecked_reason(&answer) {
        let checked = scan_finished(&answer);
        if !offers(&answer, "run-as-typed") {
            eprintln!("{}", why_not_brought_in(&reason, checked));
            say_next_steps(&answer);
            eprintln!("{}", left_unchanged(tool));
            return Checked::Ended(2);
        }
        return Checked::Ended(run_or_leave(tool, args, &reason, checked, real, saw, &scanned_after(&answer, &repo)));
    }
    if code != Some(0) {
        if matches!(answer, Value::Map(_)) {
            say_why_held(&answer);
        } else {
            eprintln!("{}", update_cannot_be_checked(tool));
        }
        return Checked::Ended(failed(code));
    }
    apply_checked(saw, tool, &repo, holding, &answer).map_or(Checked::Unanswered, Checked::Ended)
}

/// Write the update saw checked into the folder without fetching again, and say what git said.
/// Gives the exit code, never a success when saw did not write it, or none when apply did not start.
fn apply_checked(saw: &Path, tool: &str, repo: &str, holding: &Path, answer: &Value) -> Option<i32> {
    let mut asked: Vec<OsString> = ["govern", "apply", "--json", "--repo", repo, "--into"].map(OsString::from).to_vec();
    asked.push(holding.into());
    let (code, stdout) = output_read(saw, &asked).ok()?;
    if code == Some(0) {
        relay_output(answer);
        return Some(0);
    }
    let written = parsed(&stdout);
    if !written.get("applied").is_some_and(|value| matches!(value, Value::Bool(true))) {
        let reason = written.get("reason");
        eprintln!("{}", not_written(reason.as_ref().and_then(Value::as_text), tool));
    }
    Some(failed(code))
}

/// Pick the exit code of a saw step that did not succeed: its own, never 0.
fn failed(code: Option<i32>) -> i32 {
    code.filter(|code| *code != 0).unwrap_or(2)
}

/// Read saw's answer, null for one that is not JSON.
fn parsed(stdout: &[u8]) -> Value {
    loads(String::from_utf8_lossy(stdout).trim()).unwrap_or(Value::Null)
}

/// Write what git wrote when saw ran the command, to the same streams.
fn relay_output(answer: &Value) {
    let output = answer.get("output");
    if let Some(text) = output.as_ref().and_then(|output| output.get("stdout")).as_ref().and_then(Value::as_text) {
        print!("{text}");
    }
    if let Some(text) = output.as_ref().and_then(|output| output.get("stderr")).as_ref().and_then(Value::as_text) {
        eprint!("{text}");
    }
}

/// Say saw held the update, with its verdict and what to do.
pub fn say_why_held(answer: &Value) {
    let result = answer.get("scan").and_then(|scan| scan.get("results")).and_then(|results| results.as_list().and_then(|listed| listed.get(0)));
    let verdict = result.and_then(|result| result.get("verdict")).and_then(|verdict| verdict.as_text().map(String::from));
    eprintln!("{}", held(verdict.as_deref().unwrap_or("held")));
    say_next_steps(answer);
}

fn say_next_steps(answer: &Value) {
    for step in answer.get("next_steps").and_then(|steps| steps.as_list().map(|listed| listed.iter().collect::<Vec<_>>())).unwrap_or_default() {
        if let Some(text) = step.as_text() {
            eprintln!("{}", next_step(text));
        }
    }
}

/// Name the folder to scan after a command saw could not check runs as typed: the one saw names,
/// else the open folder.
fn scanned_after(answer: &Value, repo: &str) -> String {
    let named = answer.get("decision").and_then(|decision| decision.get("scan_after"));
    let last = named.as_ref().and_then(Value::as_list).and_then(|command| command.iter().last());
    last.as_ref().and_then(Value::as_text).unwrap_or(repo).to_string()
}

/// Tell whether saw's answer offers a choice.
fn offers(answer: &Value, choice: &str) -> bool {
    let choices = answer.get("decision").and_then(|decision| decision.get("choices"));
    choices.as_ref().and_then(Value::as_list).is_some_and(|listed| listed.iter().any(|offered| offered.as_text() == Some(choice)))
}

/// Give the reason saw could not check the update and left the decision to the user, none when its
/// answer carries no decision.
fn unchecked_reason(answer: &Value) -> Option<String> {
    answer.get("decision")?;
    let reason = answer.get("reason");
    Some(reason.as_ref().and_then(Value::as_text).unwrap_or("the update could not be checked").to_string())
}

/// Tell whether saw checked the command: a finished scan with nothing left unread, or a check that
/// needed no scan.
fn scan_finished(answer: &Value) -> bool {
    answer.get("checked").is_some_and(|value| matches!(value, Value::Bool(true)))
        || (answer.get("scan").is_some()
            && answer.get("scan").and_then(|scan| scan.get("any_error")).is_some_and(|value| matches!(value, Value::Bool(false))))
}
