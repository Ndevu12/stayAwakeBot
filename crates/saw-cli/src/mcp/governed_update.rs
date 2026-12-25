//! Checks an agent's incoming git or GitHub update through `saw govern`: prepare checks it in a
//! holding folder, and apply writes it into the open folder on a clean or residue verdict.

use std::ffi::OsString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use saw_utils::json::document::Document;

use super::GovernRun;
use super::verdicts::{flag, Printed};

/// What became of a governed update: the scan document prepare printed and whether apply wrote the
/// update into the open folder.
pub(super) struct Governed {
    pub scan: Printed,
    pub applied: bool,
}

/// Run `saw govern prepare` on an update, then `apply`, giving the scan document prepare gave.
pub(super) fn governed(govern: GovernRun, repo: &str, tool: &str, args: &[String], holding: &Path) -> Governed {
    let mut prepare: Vec<OsString> = ["govern", "prepare", "--json", "--repo", repo, "--into"].map(OsString::from).to_vec();
    prepare.push(holding.into());
    prepare.extend(["--tool", tool, "--"].map(OsString::from));
    prepare.extend(args.iter().map(OsString::from));
    let unapplied = |scan: Printed| Governed { scan, applied: false };
    let Some(printed) = answered(govern, &prepare) else { return unapplied(Printed::Document(None)) };
    let scanned = Printed::read_scan_in(&printed);
    if !matches!(scanned, Printed::Document(Some(_))) {
        return unapplied(scanned);
    }
    let mut apply: Vec<OsString> = ["govern", "apply", "--json", "--repo", repo, "--into"].map(OsString::from).to_vec();
    apply.push(holding.into());
    let Some(applied) = answered(govern, &apply) else { return unapplied(Printed::Document(None)) };
    let applied = serde_json::from_slice::<Document>(applied.trim_ascii()).is_ok_and(|answer| flag(&answer, "applied"));
    Governed { scan: scanned, applied }
}

/// Answer a `saw govern` line, none when the answer ended in a panic.
fn answered(govern: GovernRun, line: &[OsString]) -> Option<Vec<u8>> {
    catch_unwind(AssertUnwindSafe(|| govern(line))).ok()
}
