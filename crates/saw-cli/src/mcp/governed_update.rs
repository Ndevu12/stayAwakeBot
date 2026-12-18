//! Checks an agent's incoming git or GitHub update through `saw govern`: prepare checks it in a
//! holding folder, and apply writes it into the open folder on a clean or residue verdict.

use std::ffi::OsString;
use std::path::Path;

use saw_platform::programs::attached::output_read;

use super::verdicts::Printed;

/// Run `saw govern prepare` on an update, then `apply`, giving the scan document prepare printed.
pub(super) fn governed(saw: &Path, repo: &str, tool: &str, args: &[String], holding: &Path) -> Printed {
    let mut prepare: Vec<OsString> = ["govern", "prepare", "--json", "--repo", repo, "--into"].map(OsString::from).to_vec();
    prepare.push(holding.into());
    prepare.extend(["--tool", tool, "--"].map(OsString::from));
    prepare.extend(args.iter().map(OsString::from));
    let Ok((_, printed)) = output_read(saw, &prepare) else { return Printed::Document(None) };
    let scanned = Printed::read_scan_in(&printed);
    if !matches!(scanned, Printed::Document(Some(_))) {
        return scanned;
    }
    let mut apply: Vec<OsString> = ["govern", "apply", "--json", "--repo", repo, "--into"].map(OsString::from).to_vec();
    apply.push(holding.into());
    if output_read(saw, &apply).is_err() {
        return Printed::Document(None);
    }
    scanned
}
