//! Live output shows when it was asked on or the stream is a terminal, and never when it was asked
//! off. The typewriter writes its text unchanged. The spinner wipes its line however its work ends.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use saw_platform::env::Environment;
use saw_present::live_output::{LiveOutputAsked, Typewriter, live_output_on, show_status_while};
use saw_present::progress_events::{ProgressEvents, StepAt};

fn environment(variables: &[(&str, &str)]) -> Environment {
    Environment::from_variables(variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect::<BTreeMap<_, _>>())
}

const ON: LiveOutputAsked = LiveOutputAsked { on: true, off: false };
const OFF: LiveOutputAsked = LiveOutputAsked { on: false, off: true };
const NOTHING: LiveOutputAsked = LiveOutputAsked { on: false, off: false };

#[test]
fn asking_off_wins_and_a_terminal_shows_it_otherwise() {
    assert!(live_output_on(&environment(&[]), NOTHING, true));
    assert!(!live_output_on(&environment(&[]), NOTHING, false));
    assert!(live_output_on(&environment(&[]), ON, false));
    assert!(!live_output_on(&environment(&[]), LiveOutputAsked { on: true, off: true }, true));
    assert!(!live_output_on(&environment(&[("NO_STREAM", "0")]), ON, true));
    assert!(live_output_on(&environment(&[("STAYAWAKE_STREAM", "1")]), NOTHING, false));
    assert!(!live_output_on(&environment(&[("STAYAWAKE_STREAM", "off")]), NOTHING, false));
    assert!(!live_output_on(&environment(&[]), OFF, true));
}

#[test]
fn the_typewriter_writes_its_text_unchanged() {
    for live in [false, true] {
        let mut written = Vec::new();
        let mut typewriter = Typewriter::new(&mut written, live);
        typewriter.line("  two words\tapart").unwrap();
        typewriter.report("ended\n").unwrap();
        typewriter.report("unended").unwrap();
        typewriter.write("").unwrap();
        assert_eq!(written, b"  two words\tapart\nended\nunended\n");
    }
}

#[test]
fn the_spinner_turns_then_wipes_its_line() {
    let mut written = Vec::new();
    let answer = show_status_while("reading…", StepAt::default(), &ProgressEvents::silent(), &mut written, true, || {
        std::thread::sleep(Duration::from_millis(100));
        7
    });
    assert_eq!(answer, 7);
    let text = String::from_utf8(written).unwrap();
    assert!(text.starts_with("\r\x1b[K\u{280b} reading…"), "{text:?}");
    assert!(text.ends_with("\r\x1b[K"), "{text:?}");
}

#[test]
fn the_spinner_wipes_its_line_when_the_work_panics() {
    let mut written = Vec::new();
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        show_status_while("reading…", StepAt::default(), &ProgressEvents::silent(), &mut written, true, || panic!("stopped"))
    }));
    assert!(panicked.is_err());
    assert!(String::from_utf8(written).unwrap().ends_with("\r\x1b[K"));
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
