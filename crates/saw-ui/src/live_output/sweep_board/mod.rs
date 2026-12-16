//! Draws the live board a terminal shows while a sweep of several targets works: one drawing thread
//! writes, and the sweep only changes what it shows.

mod lines;

pub use lines::{Region, finished_line, fitted, painted_finished_line, region_lines};

use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const FRAME_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Shown {
    done: usize,
    underway: Vec<String>,
    finished: Vec<Vec<u8>>,
    step: usize,
    drawn: usize,
}

/// The board of one sweep: its verb, its count, the terminal's width and colour, and what it shows.
pub struct SweepBoard {
    verb: &'static str,
    total: usize,
    width: Box<dyn Fn() -> usize + Send + Sync>,
    colour: bool,
    shown: Mutex<Shown>,
    began: Instant,
}

impl SweepBoard {
    /// Make a board from the sweep's verb, how many targets it has, what reads the terminal's width,
    /// and whether colour is on.
    pub fn new(verb: &'static str, total: usize, width: Box<dyn Fn() -> usize + Send + Sync>, colour: bool) -> SweepBoard {
        SweepBoard { verb, total, width, colour, shown: Mutex::default(), began: Instant::now() }
    }

    /// Show a target as underway, by its name.
    pub fn started(&self, name: &str) {
        let mut shown = self.shown();
        if !shown.underway.iter().any(|underway| underway == name) {
            shown.underway.push(name.to_string());
        }
    }

    /// Show a target as finished, with its name, its tag and the detail its line gives.
    pub fn finished(&self, name: &str, tag: &str, detail: &str) {
        self.finished_with_block(name, tag, detail, b"");
    }

    /// Show a target as finished, its own rendered result left under its line when there is one, as
    /// the bytes it is written in.
    pub fn finished_with_block(&self, name: &str, tag: &str, detail: &str, block: &[u8]) {
        let mut shown = self.shown();
        if let Some(at) = shown.underway.iter().position(|underway| underway == name) {
            shown.underway.remove(at);
        }
        shown.done += 1;
        let line = finished_line(shown.done, self.total, tag, name, detail);
        let mut left = painted_finished_line(&line, tag, (self.width)(), self.colour).into_bytes();
        if !block.is_empty() {
            let kept = block.iter().rposition(|byte| *byte != b'\n').map_or(0, |last| last + 1);
            left.push(b'\n');
            left.extend_from_slice(&block[..kept]);
        }
        shown.finished.push(left);
    }

    /// Run work while a thread draws the board on a stream, then leave the finished lines and wipe
    /// the region, giving what the work gives.
    pub fn drawn_while<T>(&self, out: &mut (dyn Write + Send), work: impl FnOnce() -> T) -> T {
        let (stop_drawing, stop) = mpsc::channel::<()>();
        thread::scope(|scope| {
            scope.spawn(move || {
                loop {
                    self.draw(out, false);
                    if !matches!(stop.recv_timeout(FRAME_INTERVAL), Err(RecvTimeoutError::Timeout)) {
                        break;
                    }
                }
                self.draw(out, true);
            });
            let _stops_when_dropped = stop_drawing;
            work()
        })
    }

    fn shown(&self) -> MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn draw(&self, out: &mut (dyn Write + Send), last: bool) {
        let mut shown = self.shown();
        let mut parts = String::new();
        if shown.drawn > 0 {
            parts.push('\r');
            if shown.drawn > 1 {
                parts.push_str(&format!("\x1b[{}A", shown.drawn - 1));
            }
            parts.push_str("\x1b[J");
        } else if !shown.finished.is_empty() {
            parts.push_str("\r\x1b[J");
        }
        let mut parts = parts.into_bytes();
        for line in shown.finished.drain(..) {
            parts.extend_from_slice(&line);
            parts.push(b'\n');
        }
        let region = if last { Vec::new() } else { self.region(&mut shown) };
        parts.extend_from_slice(region.join("\n").as_bytes());
        shown.drawn = region.len();
        let _ = out.write_all(&parts).and_then(|()| out.flush());
    }

    fn region(&self, shown: &mut Shown) -> Vec<String> {
        let step = shown.step;
        shown.step += 1;
        let region = Region { verb: self.verb, total: self.total, done: shown.done, underway: &shown.underway, seconds: self.began.elapsed().as_secs(), step };
        region_lines(&region, (self.width)(), self.colour)
    }
}
