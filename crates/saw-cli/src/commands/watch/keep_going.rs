//! Keeps making the `saw watch` pass until stopped, telling the operator what each pass finds and
//! running the `saw harden` step after each.

use super::pass::PassEvent;
use super::teller::RecordNotKept;

/// The pause between passes, in seconds.
pub const BETWEEN_PASSES: u64 = 30;
const NOT_TOLD: &str = "What `saw watch` found could not be recorded or shown. Run `saw watch status`.";

/// What the loop runs: the pass, the pause, where lines go, the teller and the `saw harden` step.
pub struct Loop<'a> {
    pub pass: &'a mut dyn FnMut() -> (u8, Vec<PassEvent>),
    pub pause: &'a mut dyn FnMut(),
    pub report: &'a mut dyn FnMut(&str),
    pub tell: &'a mut dyn FnMut(&[PassEvent]) -> Result<(), RecordNotKept>,
    pub harden: &'a mut dyn FnMut() -> String,
}

/// Make passes until stopped, or the given number of them, and give the status of the last.
pub fn keep_going(running: Loop<'_>, passes: Option<usize>) -> u8 {
    let Loop { pass, pause, report, tell, harden } = running;
    let mut status = 0;
    let mut made = 0;
    while passes.is_none_or(|most| made < most) {
        let (code, events) = pass();
        status = code;
        if status != 0 {
            report(&events.iter().map(|event| event.sentence()).collect::<Vec<_>>().join("\n"));
        }
        if tell(&events).is_err() {
            report(NOT_TOLD);
        }
        let written = harden();
        if !written.is_empty() {
            report(&written);
        }
        made += 1;
        if passes.is_none_or(|most| made < most) {
            pause();
        }
    }
    status
}

/// Keeps what the `saw harden` step said last: a standing note prints once.
#[derive(Default)]
pub struct SaidOnce {
    last: Option<String>,
}

impl SaidOnce {
    /// Give what the step said when it differs from the pass before, else nothing.
    pub fn changed(&mut self, said: String) -> String {
        if self.last.as_deref() == Some(said.as_str()) {
            return String::new();
        }
        self.last = Some(said.clone());
        said
    }
}
