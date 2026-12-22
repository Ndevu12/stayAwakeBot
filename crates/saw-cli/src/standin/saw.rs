//! What the stand-in asks saw, and saw's engine answering in the stand-in's own process.

use std::ffi::OsString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use saw_domains::govern::classify_document::written;
use saw_platform::programs::ExitCode;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use crate::in_process::{govern_answer, govern_on_streams, scan_on_streams};

/// The saw the stand-in asks.
pub trait Saw {
    /// Answer a `saw govern` line: its exit code, none when it ended without one, and its
    /// document, null for none. None when saw could not be asked.
    fn govern(&self, line: &[OsString]) -> Option<(Option<i32>, Value)>;

    /// Scan a folder, writing what the scan says to this process's streams.
    fn scan(&self, folder: &Path);

    /// Ask the person at the terminal through `saw govern trust` whether to keep a repository's
    /// settings. Tell whether it ended with success.
    fn ask_to_keep_settings(&self, folder: &Path) -> bool;
}

/// saw's engine, run in this process.
pub struct InThisProcess;

impl Saw for InThisProcess {
    fn govern(&self, line: &[OsString]) -> Option<(Option<i32>, Value)> {
        let Ok(answered) = catch_unwind(AssertUnwindSafe(|| govern_answer(line))) else { return Some((None, Value::Null)) };
        let document = answered.document.map_or(Value::Null, |document| loads(&written(&document)).unwrap_or(Value::Null));
        Some((Some(i32::from(answered.code)), document))
    }

    fn scan(&self, folder: &Path) {
        let _ = catch_unwind(|| scan_on_streams(&[OsString::from("scan"), folder.into(), OsString::from("--no-stream")]));
    }

    fn ask_to_keep_settings(&self, folder: &Path) -> bool {
        let line = [OsString::from("govern"), "trust".into(), "--repo".into(), folder.into()];
        catch_unwind(|| govern_on_streams(&line)).is_ok_and(|code| code == ExitCode::SUCCESS)
    }
}
