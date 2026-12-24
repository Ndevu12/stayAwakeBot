//! Tells what a hook's scan found, each finding once for one git command.

use std::io::{self, Write};
use std::path::Path;

use saw_engine::ledger::hook_operations::{digest_of, findings_shown, remember_shown};
use saw_engine::policy::signature_words;
use saw_engine::records::Records;
use saw_model::scan_report::ScanResult;
use saw_platform::sandbox::stores::Stores;
use saw_present::hook_messages::{HookReport, Told};

/// Who a hook tells, about which repository, and where it keeps what it already told.
pub(super) struct Telling<'t> {
    pub(super) report: &'t HookReport<'t>,
    pub(super) records: &'t Records<'t>,
    pub(super) stores: &'t Stores<'t>,
    pub(super) root: &'t Path,
    pub(super) command: Option<&'t str>,
    pub(super) now: f64,
    pub(super) a_person_is_reading: bool,
    /// Whether `saw fix` finds the repository from its folder.
    pub(super) saw_fix_reaches_it: bool,
}

impl Telling<'_> {
    /// Write what a result says and give the hook's status, None for a clean one.
    pub(super) fn told(&self, result: &ScanResult, err: &mut dyn Write) -> io::Result<Option<u8>> {
        let Telling { report, records, stores, root, command, now, .. } = *self;
        if result.infected() {
            let already = command.map(|command| findings_shown(records, stores, root, command, now)).unwrap_or_default();
            let new: Vec<_> = result.findings.iter().filter(|finding| !already.contains(&digest_of(finding))).cloned().collect();
            if result.findings.is_empty() || !new.is_empty() {
                let words = signature_words();
                write!(err, "{}", if self.saw_fix_reaches_it { report.infected(&new, &words) } else { report.infected_beyond_saw_fix(&new, &words) })?;
                if let Some(command) = command {
                    remember_shown(records, stores, root, command, &already, &new, now);
                }
            }
            return Ok(Some(1));
        }
        let Some((told, text)) = report.told(result, &result.findings, &signature_words()) else { return Ok(None) };
        let residue_unread = !self.a_person_is_reading && told == Told::ToReview && !result.suspicious();
        if !residue_unread {
            write!(err, "{text}")?;
        }
        Ok(Some(if told == Told::NotVerified { 2 } else { 0 }))
    }
}
