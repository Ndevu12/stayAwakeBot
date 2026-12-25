//! Do one thing saw's live output does on this process's own standard streams, named by the
//! JSON request in the first argument. `colour` prints the colour level and whether colour is on for
//! standard output and standard error. `live` prints whether live output is on for each. `report`
//! writes `text` with the typewriter. `spinner` covers a `seconds`-long step labelled `label` with the
//! spinner inside a `covering` run. `events` runs the progress-event operations `ops` inside a
//! `covering` run that ends with `returns`, or fails for `"raises"`. `on` and `off` say what the
//! command line asked of live output, and `progress` whether progress events are on.

use std::io::{self, Write};
use std::thread::sleep;
use std::time::Duration;

use serde_json::Value;

use saw_platform::env::Environment;
use saw_platform::terminal::{StandardStream, color_level, supports_color};
use saw_present::live_output::{environment_asked, show_status_while};
use saw_present::progress_events::{ProgressEvents, StepAt, TargetPlan, covering};
use saw_ui::live_output::{LiveOutputAsked, Typewriter, live_output_on};
use saw_utils::encodings::surrogate_text::SurrogateText;

const UNFINISHED: u8 = 2;

fn bool_word(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64()
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn run_operation(events: &ProgressEvents<'_>, operation: &[Value]) -> io::Result<()> {
    let at = |from: usize| StepAt { index: number(&operation[from]), of: number(&operation[from + 1]) };
    match operation[0].as_str() {
        Some("start") => events.start(number(&operation[1])),
        Some("step") => events.step(&text(&operation[1]), &text(&operation[2]), at(3)),
        Some("target") => events.target(&SurrogateText::from(text(&operation[1])), at(2)),
        Some("plan") => {
            let figure = |at: usize| number(&operation[at]).unwrap_or_default();
            let plan = TargetPlan { files: figure(2), bytes: figure(3), commits: figure(4), workers: figure(5), estimate_seconds: figure(6), budget_seconds: figure(7) };
            events.plan(&SurrogateText::from(text(&operation[1])), plan)
        }
        Some("progress") => events.progress(&SurrogateText::from(text(&operation[1])), &text(&operation[2]), number(&operation[3]), number(&operation[4]).unwrap_or_default()),
        Some("done") => events.done(operation[1].as_i64().unwrap_or_default()),
        other => Err(io::Error::other(format!("no such operation: {other:?}"))),
    }
}

fn main() -> Result<(), String> {
    let request: Value = serde_json::from_str(&std::env::args().nth(1).unwrap_or_default()).map_err(|error| error.to_string())?;
    let environment = Environment::from_process();
    let asked = LiveOutputAsked { on: request["on"].as_bool().unwrap_or(false), off: request["off"].as_bool().unwrap_or(false) };
    let live_on = |stream: StandardStream| live_output_on(asked, environment_asked(&environment), stream.is_terminal());
    let progress = request["progress"].as_bool().unwrap_or(false);
    let mut out = io::stdout();
    let shown = match request["action"].as_str() {
        Some("colour") => {
            let answers: Vec<String> = [StandardStream::Output, StandardStream::Error]
                .into_iter()
                .map(|stream| {
                    let on_a_terminal = stream.is_terminal();
                    format!("{} {}", color_level(&environment, on_a_terminal) as u8, bool_word(supports_color(&environment, on_a_terminal)))
                })
                .collect();
            writeln!(out, "{}", answers.join(" "))
        }
        Some("live") => writeln!(
            out,
            "{} {}",
            bool_word(live_on(StandardStream::Output)),
            bool_word(live_on(StandardStream::Error))
        ),
        Some("report") => Typewriter::new(&mut out, live_on(StandardStream::Output)).line(&text(&request["text"])),
        Some("spinner") => {
            let at = StepAt { index: number(&request["index"]), of: number(&request["of"]) };
            let live = live_on(StandardStream::Error);
            let seconds = request["seconds"].as_f64().unwrap_or_default();
            let mut spinner_out = io::stderr();
            covering("audit", progress, &mut io::stderr(), UNFINISHED, |events| {
                events.start(at.of)?;
                show_status_while(&text(&request["label"]), at, events, &mut spinner_out, live, || sleep(Duration::from_secs_f64(seconds)));
                Ok::<u8, io::Error>(0)
            })
            .and_then(|_| writeln!(out, "finished"))
        }
        Some("events") => {
            let operations = request["ops"].as_array().cloned().unwrap_or_default();
            let returned = covering(&text(&request["command"]), progress, &mut io::stderr(), UNFINISHED, |events| {
                for operation in &operations {
                    run_operation(events, operation.as_array().map(Vec::as_slice).unwrap_or_default())?;
                }
                match request["returns"].as_u64() {
                    Some(code) => Ok(u8::try_from(code).unwrap_or(u8::MAX)),
                    None => Err(io::Error::other("raised")),
                }
            });
            match returned {
                Ok(code) => writeln!(out, "returned {code}"),
                Err(_) => writeln!(out, "raised"),
            }
        }
        other => return Err(format!("no such action: {other:?}")),
    };
    shown.map_err(|error| error.to_string())
}
