//! `saw hook uninstall`: removes saw's hooks and reports what was done.

use std::io::{self, Write};

use saw_domains::hook_install::{lines, uninstall, NOT_ALL_REMOVED, OK, WARN};
use saw_domains::hook_posture::HookAccount;
use saw_ui::paint::paint;
use saw_ui::palette::severity_colour;

use super::show_status::{account_git, colour, HookReportRun};
use crate::arguments::Parsed;
use crate::commands::shared_options::{show_step_while, typed_out};

/// Remove saw's hooks and report it on the output stream.
pub fn run(parsed: &Parsed, needs: &HookReportRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let git = account_git(needs.environment)?;
    let account = HookAccount::new(&git, needs.environment);
    let Some(removal) = show_step_while("removing scan-on-clone…", parsed, needs.environment, needs.error_is_terminal, err, || uninstall(&account)) else {
        writeln!(err, "error: {NOT_ALL_REMOVED}")?;
        return Ok(3);
    };
    let (mut out, colour) = (typed_out(parsed, needs.environment, needs.output_is_terminal, out), colour(needs, needs.output_is_terminal));
    let painted = |text: &str, level: &str| paint(text, severity_colour(level), colour);
    let finished = removal.finished();
    if !finished {
        writeln!(out, "{}", painted("scan-on-clone is NOT fully uninstalled — see below.", WARN))?;
    } else if removal.removed {
        writeln!(out, "{}", painted("✓ scan-on-clone uninstalled.", OK))?;
    } else {
        writeln!(out, "scan-on-clone was not installed.")?;
    }
    for (text, level) in lines(&account, &removal.actions, "saw hook uninstall", true) {
        writeln!(out, "{}", painted(&format!("  {text}"), level))?;
    }
    Ok(if finished { 0 } else { 3 })
}
