//! `saw hook repair`: puts back every hook saw installs and reports what was done, in text and in
//! the `hook-status` document for `--json`.

use std::io::{self, Write};

use saw_domains::hook_install::{lines, repair_hooks, Repairing, NOTHING_TO_REPAIR, OK, WARN};
use saw_domains::hook_posture::{posture, HookAccount};
use saw_ui::paint::paint;
use saw_ui::palette::severity_colour;

use super::show_status::{account_git, colour, document_text, here, HookReportRun};
use crate::arguments::Parsed;
use crate::commands::shared_options::{show_step_while, typed_out};

/// The command that tries the repair again.
const AGAIN: &str = "saw hook repair";

/// Put back saw's hooks and report it, the document on the output stream for `--json` and the report
/// on the error stream then.
pub fn run(parsed: &Parsed, needs: &HookReportRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let git = account_git(needs.environment)?;
    let here = here(&git);
    let repairing = show_step_while("putting the hooks back…", parsed, needs.environment, needs.error_is_terminal, err, || repair_hooks(&HookAccount::new(&git, needs.environment), here.as_deref()));
    let repaired = HookAccount::new(&git, needs.environment);
    let as_json = parsed.flag("json");
    let document = |changed: &[String]| document_text(&posture(&repaired, here.as_deref(), &[]), Some(changed));
    let actions = match repairing {
        Repairing::NothingToRepair if as_json => {
            writeln!(out, "{}", document(&[NOTHING_TO_REPAIR.to_string()]))?;
            typed_out(parsed, needs.environment, needs.error_is_terminal, err).line(NOTHING_TO_REPAIR)?;
            return Ok(0);
        }
        Repairing::NothingToRepair => {
            typed_out(parsed, needs.environment, needs.output_is_terminal, out).line(NOTHING_TO_REPAIR)?;
            return Ok(0);
        }
        Repairing::Stopped { problem, code } => {
            writeln!(err, "error: {problem}")?;
            if as_json {
                writeln!(out, "{}", document(&[]))?;
            }
            return Ok(code);
        }
        Repairing::Done(actions) => actions,
    };
    let settled = actions.iter().all(|action| action.is_settled());
    let headline = if settled { "✓ every hook saw installs is in place." } else { "Not every hook could be put back — see below. Nothing was deleted." };
    let outcome = lines(&repaired, &actions, AGAIN, false);
    let changed: Vec<String> = [headline.to_string()].into_iter().chain(outcome.iter().map(|(text, _)| text.clone())).collect();
    let (stream, on_a_terminal): (&mut dyn Write, bool) = if as_json {
        writeln!(out, "{}", document(&changed))?;
        (err, needs.error_is_terminal)
    } else {
        (out, needs.output_is_terminal)
    };
    let (mut report, colour) = (typed_out(parsed, needs.environment, on_a_terminal, stream), colour(needs, on_a_terminal));
    let painted = |text: &str, level: &str| paint(text, severity_colour(level), colour);
    writeln!(report, "{}", painted(headline, if settled { OK } else { WARN }))?;
    for (text, level) in &outcome {
        writeln!(report, "{}", painted(&format!("  {text}"), level))?;
    }
    Ok(if settled { 0 } else { 3 })
}
