//! Live output shows when it was asked on or the stream is a terminal, and never when it was asked
//! off. The typewriter writes its text unchanged. The spinner wipes its line however its work ends.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use saw_ui::live_output::{LiveOutputAsked, SpinnerLabel, Typewriter, live_output_on, show_labelled_spinner_while, show_spinner_while};

const ON: LiveOutputAsked = LiveOutputAsked { on: true, off: false };
const OFF: LiveOutputAsked = LiveOutputAsked { on: false, off: true };
const NOTHING: LiveOutputAsked = LiveOutputAsked { on: false, off: false };
const BOTH: LiveOutputAsked = LiveOutputAsked { on: true, off: true };

#[test]
fn asking_off_wins_and_a_terminal_shows_it_otherwise() {
    assert!(live_output_on(NOTHING, NOTHING, true));
    assert!(!live_output_on(NOTHING, NOTHING, false));
    assert!(live_output_on(ON, NOTHING, false));
    assert!(live_output_on(NOTHING, ON, false));
    assert!(!live_output_on(BOTH, NOTHING, true));
    assert!(!live_output_on(ON, OFF, true));
    assert!(!live_output_on(OFF, ON, true));
    assert!(!live_output_on(NOTHING, BOTH, true));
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
    let answer = show_spinner_while("reading…", &mut written, true, || {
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
    let panicked = catch_unwind(AssertUnwindSafe(|| show_spinner_while("reading…", &mut written, true, || panic!("stopped"))));
    assert!(panicked.is_err());
    assert!(String::from_utf8(written).unwrap().ends_with("\r\x1b[K"));
}

#[test]
fn nothing_is_drawn_when_live_output_is_off() {
    let mut drawn = Vec::new();
    assert_eq!(show_spinner_while("reading…", &mut drawn, false, || 3), 3);
    assert!(drawn.is_empty());
}

#[test]
fn the_work_changes_the_words_beside_its_spinner() {
    let (mut written, label) = (Vec::new(), SpinnerLabel::new("counting…"));
    show_labelled_spinner_while(&label, &mut written, true, || {
        std::thread::sleep(Duration::from_millis(60));
        label.say("reading 7 files…");
        std::thread::sleep(Duration::from_millis(200));
    });
    let text = String::from_utf8(written).unwrap();
    assert!(text.starts_with("\r\x1b[K\u{280b} counting…") && text.contains(" reading 7 files…") && text.ends_with("\r\x1b[K"), "{text:?}");
}
