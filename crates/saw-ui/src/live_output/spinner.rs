//! Draws a spinner over a silent step.

use std::io::Write;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::Duration;

use crate::icons::SPINNER_FRAMES;

use super::held_spinners::spinners_held;

const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const CLEAR_LINE: &str = "\r\x1b[K";

fn spin(out: &mut (impl Write + ?Sized), label: &str, stop: &Receiver<()>) {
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
            Some(format!("{CLEAR_LINE}{frame} {label}"))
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
