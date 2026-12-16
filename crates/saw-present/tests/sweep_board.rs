//! The sweep board cuts its lines to the terminal, colours a finished target's tag and leaves the
//! finished lines, its region wiped. Writers of a shared stream keep each write whole.

use std::io::Write;
use std::thread;

use saw_present::live_output::{SharedStream, SweepBoard, fitted, painted_finished_line};

#[test]
fn a_line_is_cut_to_the_width_and_never_narrower_than_eight() {
    assert_eq!(fitted("abcdefghij", 11), "abcdefghij");
    assert_eq!(fitted("abcdefghij", 10), "abcdefgh\u{2026}");
    assert_eq!(fitted("abcdefghijkl", 2), "abcdefg\u{2026}");
}

#[test]
fn a_finished_line_colours_its_tag_when_colour_is_on() {
    let line = "  [1/2] [INFECTED]  ~/app  (3 findings)";
    assert_eq!(painted_finished_line(line, "[INFECTED]", 80, true), "  [1/2] \x1b[1;31m[INFECTED]\x1b[0m  ~/app  (3 findings)");
    assert_eq!(painted_finished_line(line, "[INFECTED]", 80, false), line);
}

#[test]
fn the_board_leaves_each_finished_line_and_wipes_its_region() {
    let board = SweepBoard::new("Scanning", 2, Box::new(|| 80), false);
    let mut written: Vec<u8> = Vec::new();
    board.drawn_while(&mut written, || {
        board.started("~/one");
        board.started("~/two");
        thread::sleep(std::time::Duration::from_millis(250));
        board.finished("~/two", "[clean   ]", "0 findings");
        board.finished("~/one", "[ERROR   ]", "");
    });
    let text = String::from_utf8(written).unwrap();
    assert!(text.contains("Scanning 2 repos \u{2014} 0 done \u{b7} 2 running"), "{text}");
    assert!(text.contains("  [1/2] [clean   ]  ~/two  (0 findings)\n  [2/2] [ERROR   ]  ~/one\n"), "{text}");
    let after_the_last_wipe = &text[text.rfind("\x1b[J").unwrap()..];
    assert!(!after_the_last_wipe.contains("repos"), "{text}");
}

#[test]
fn writers_of_a_shared_stream_keep_each_write_whole() {
    let mut written: Vec<u8> = Vec::new();
    let shared = SharedStream::new(&mut written);
    thread::scope(|scope| {
        for name in ["first", "second"] {
            let mut writer = shared.writer();
            scope.spawn(move || {
                for _ in 0..50 {
                    writer.write_all(format!("{name} line\n").as_bytes()).unwrap();
                }
            });
        }
    });
    drop(shared);
    let text = String::from_utf8(written).unwrap();
    assert!(text.lines().all(|line| line == "first line" || line == "second line"), "{text}");
    assert_eq!(text.lines().count(), 100);
}
