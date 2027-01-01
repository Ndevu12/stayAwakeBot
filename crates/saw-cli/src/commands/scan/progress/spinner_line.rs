//! Tells the scan of a sole target in the words beside the spinner a terminal shows.

use saw_engine::scan::{ScanProgress, TargetWork};
use saw_present::scan_output::progress_words::sole_target_line;
use saw_ui::live_output::{SpinnerLabel, fitted};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The columns the spinner takes before its label.
const SPINNER_COLUMNS: usize = 2;

/// Names the target and its files beside the spinner once they are counted.
pub struct SpinnerLine<'l> {
    label: &'l SpinnerLabel,
    width: usize,
}

impl<'l> SpinnerLine<'l> {
    /// Make the teller for a spinner's label on a terminal this wide.
    pub fn new(label: &'l SpinnerLabel, width: usize) -> SpinnerLine<'l> {
        SpinnerLine { label, width }
    }
}

impl ScanProgress for SpinnerLine<'_> {
    fn shows_work(&self) -> bool {
        true
    }

    fn sole_target_work(&mut self, shown: &SurrogateText, work: &TargetWork) {
        let width = self.width.saturating_sub(SPINNER_COLUMNS);
        let line = |name: &str| sole_target_line(name, work.files, work.workers);
        let name = shown.with_surrogates_replaced();
        let past_the_edge = (line(&name).chars().count() + 1).saturating_sub(width);
        let name = if past_the_edge == 0 { name } else { format!("\u{2026}{}", name.chars().skip(past_the_edge + 1).collect::<String>()) };
        self.label.say(&fitted(&line(&name), width));
    }
}
