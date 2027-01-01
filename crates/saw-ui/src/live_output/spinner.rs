//! Draws a spinner over a silent step.

use std::io::Write;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use crate::icons::SPINNER_FRAMES;

use super::held_spinners::spinners_held;

const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const CLEAR_LINE: &str = "\r\x1b[K";

/// The words beside a spinner, which its work may change while it turns.
pub struct SpinnerLabel(Mutex<String>);

impl SpinnerLabel {
    /// Make a label of these words.
    pub fn new(words: &str) -> SpinnerLabel {
        SpinnerLabel(Mutex::new(words.to_string()))
    }

    /// Show these words from the next turn on.
    pub fn say(&self, words: &str) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = words.to_string();
    }

    fn words(&self) -> String {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

fn spin(out: &mut (impl Write + ?Sized), label: &SpinnerLabel, stop: &Receiver<()>) {
    let mut cleared = false;
    for frame in SPINNER_FRAMES.iter().cycle() {
        if !matches!(stop.try_recv(), Err(TryRecvError::Empty)) {
            break;
        }
        let drawn = if spinners_held() {
            let first = !cleared;
            cleared = true;
            if first { Some(CLEAR_LINE.to_string()) } else { None }
        } else {
            cleared = false;
            Some(format!("{CLEAR_LINE}{frame} {}", label.words()))
        };
        if let Some(drawn) = drawn {
            let _ = out.write_all(drawn.as_bytes()).and_then(|()| out.flush());
        }
        if !matches!(stop.recv_timeout(FRAME_INTERVAL), Err(RecvTimeoutError::Timeout)) {
            break;
        }
    }
    let _ = out.write_all(CLEAR_LINE.as_bytes()).and_then(|()| out.flush());
}

/// Run work while a spinner turns beside the label on `out`, its line wiped once the work ends.
/// Draws nothing when live output is off, and gives what the work gives.
pub fn show_spinner_while<W: Write + Send + ?Sized, T>(label: &str, out: &mut W, live: bool, work: impl FnOnce() -> T) -> T {
    show_labelled_spinner_while(&SpinnerLabel::new(label), out, live, work)
}

/// Run work while a spinner turns as `show_spinner_while` does, beside a label the work may change.
pub fn show_labelled_spinner_while<W: Write + Send + ?Sized, T>(label: &SpinnerLabel, out: &mut W, live: bool, work: impl FnOnce() -> T) -> T {
    if !live {
        return work();
    }
    let (stop_spinner, stop) = mpsc::channel::<()>();
    thread::scope(|scope| {
        scope.spawn(move || spin(out, label, &stop));
        let _stops_when_dropped = stop_spinner;
        work()
    })
}
