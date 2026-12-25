//! A target's estimate and budget follow main's formulas, the pace counts a phase without passing its
//! total, and the heartbeat says the pace at each interval for a run that asked for progress events.

use std::thread::sleep;
use std::time::Duration;

use saw_present::progress_events::{Pace, ProgressEvents, budget_seconds, estimate_seconds, with_heartbeat};

#[test]
fn the_estimate_and_the_budget_follow_mains_formulas() {
    assert_eq!(estimate_seconds(0, 0, 0, 0), 2);
    assert_eq!(estimate_seconds(40, 2_000, 0, 1), 3);
    assert_eq!(estimate_seconds(1_000, 8_000_000, 400, 2), 6);
    assert_eq!(estimate_seconds(500, 0, 0, 2), 3);
    assert_eq!(budget_seconds(3), 60);
    assert_eq!(budget_seconds(30), 90);
}

fn beats(pace: &Pace) -> String {
    let mut written = Vec::new();
    let events = ProgressEvents::new("scan", true, &mut written);
    pace.beat(&events).unwrap();
    drop(events);
    String::from_utf8(written).unwrap()
}

#[test]
fn the_pace_says_nothing_before_a_phase_and_never_counts_past_its_total() {
    let pace = Pace::default();
    assert_eq!(beats(&pace), "");
    pace.begin("~/project", "files", 40, false);
    pace.advance(5);
    assert_eq!(beats(&pace), "{\"event\": \"progress\", \"target\": \"~/project\", \"phase\": \"files\", \"total\": 40}\n");
    pace.begin("", "targets", 3, true);
    pace.advance(2);
    pace.advance(2);
    assert_eq!(beats(&pace), "{\"event\": \"progress\", \"target\": \"\", \"phase\": \"targets\", \"total\": 3, \"done\": 3}\n");
}

#[test]
fn the_heartbeat_beats_while_the_work_runs_and_only_when_events_were_asked_for() {
    let pace = Pace::default();
    pace.begin("", "targets", 2, true);
    for asked in [true, false] {
        let mut written = Vec::new();
        let events = ProgressEvents::new("scan", asked, &mut written);
        let answer = with_heartbeat(&events, &pace, Duration::from_millis(10), || {
            sleep(Duration::from_millis(200));
            7
        });
        drop(events);
        assert_eq!(answer, 7);
        let text = String::from_utf8(written).unwrap();
        assert_eq!(!text.is_empty(), asked, "{text}");
        assert!(text.lines().all(|line| line == "{\"event\": \"progress\", \"target\": \"\", \"phase\": \"targets\", \"total\": 2, \"done\": 0}"), "{text}");
    }
}
