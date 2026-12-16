//! Tells a scan's progress on the live board a terminal shows.

use std::collections::BTreeMap;

use saw_engine::scan::{ScanProgress, TargetScan};
use saw_present::live_output::SweepBoard;
use saw_present::scan_output::target_line::{findings_detail, stopped_tag, verdict_tag};

/// Shows each target on the board once it begins and once it finishes.
pub struct BoardLines<'b> {
    board: &'b SweepBoard,
    names: BTreeMap<usize, String>,
}

impl<'b> BoardLines<'b> {
    /// Make the teller for a board.
    pub fn new(board: &'b SweepBoard) -> BoardLines<'b> {
        BoardLines { board, names: BTreeMap::new() }
    }
}

impl ScanProgress for BoardLines<'_> {
    fn target_started(&mut self, index: usize, shown: &str) {
        self.names.insert(index, shown.to_string());
        self.board.started(shown);
    }

    fn target_finished(&mut self, index: usize, scan: &TargetScan) {
        let name = self.names.get(&index).cloned().unwrap_or_else(|| scan.result.target.clone());
        match &scan.stopped {
            Some(why) => self.board.finished(&name, &stopped_tag(), why),
            None => self.board.finished(&name, &verdict_tag(&scan.result), &findings_detail(&scan.result)),
        }
    }
}
