//! Live output reads what saw's environment asks beside the command line, and asked off wins. A
//! silent step writes its progress event in place of the spinner when events are on.

use std::collections::BTreeMap;

use saw_platform::env::Environment;
use saw_present::live_output::{environment_asked, show_status_while};
use saw_present::progress_events::{ProgressEvents, StepAt};
use saw_ui::live_output::{LiveOutputAsked, live_output_on};

fn environment(variables: &[(&str, &str)]) -> Environment {
    Environment::from_variables(variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect::<BTreeMap<_, _>>())
}

/// Decide live output as saw's commands do, from the environment's variables.
fn live(variables: &[(&str, &str)], asked: LiveOutputAsked, on_a_terminal: bool) -> bool {
    live_output_on(asked, environment_asked(&environment(variables)), on_a_terminal)
}

const ON: LiveOutputAsked = LiveOutputAsked { on: true, off: false };
const OFF: LiveOutputAsked = LiveOutputAsked { on: false, off: true };
const NOTHING: LiveOutputAsked = LiveOutputAsked { on: false, off: false };

#[test]
fn asking_off_wins_and_a_terminal_shows_it_otherwise() {
    assert!(live(&[], NOTHING, true));
    assert!(!live(&[], NOTHING, false));
    assert!(live(&[], ON, false));
    assert!(!live(&[], LiveOutputAsked { on: true, off: true }, true));
    assert!(!live(&[("NO_STREAM", "0")], ON, true));
    assert!(live(&[("STAYAWAKE_STREAM", "1")], NOTHING, false));
    assert!(!live(&[("STAYAWAKE_STREAM", "off")], NOTHING, false));
    assert!(!live(&[], OFF, true));
}

#[test]
fn nothing_is_drawn_when_live_output_is_off_and_events_stand_in_when_on() {
    let mut drawn = Vec::new();
    show_status_while("reading…", StepAt::default(), &ProgressEvents::silent(), &mut drawn, false, || ());
    assert!(drawn.is_empty());
    let mut events_written = Vec::new();
    let events = ProgressEvents::new("audit", true, &mut events_written);
    show_status_while("reading…", StepAt { index: Some(1), of: Some(2) }, &events, &mut drawn, true, || ());
    drop(events);
    assert!(drawn.is_empty());
    assert_eq!(String::from_utf8(events_written).unwrap(), "{\"event\": \"step\", \"id\": \"reading\", \"label\": \"reading\", \"index\": 1, \"of\": 2}\n");
}
