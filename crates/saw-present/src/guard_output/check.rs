//! Writes what `saw guard check` established about a repository's gate, its sweep-board tag, and
//! the run's closing count.

use saw_model::gate::{FreshnessState, GradedStep, GuardStatus, Mechanism, Pin, RequirementUnread};
use saw_ui::icons::{FAIL, INFO, OK, WARNING};
use saw_ui::paint::paint;
use saw_ui::palette::severity_colour;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{code, on_one_line, PLAIN_LIMIT};

use super::{plural, Painter};

const SAW_GUARD_NAME: &str = "SAW Guard";
const SAW_GUARD_ACTION: &str = "Ndevu12/SAW_GUARD";
/// What to do about an outdated pin.
const UPDATE_IT: &str = "     Run `saw guard setup` to update it.";

/// Write untrusted text from a workflow as part of a line.
fn shown(text: &str) -> String {
    on_one_line(&SurrogateText::from(text)).with_surrogates_replaced()
}

/// Write the lines about a repository's other SAW Guard steps that are unpinned, outdated or not compared.
fn other_step_lines(status: &GuardStatus, colours: &Painter) -> Vec<String> {
    let mut lines = Vec::new();
    for step in &status.other_steps {
        let place = format!("{} (job \u{201c}{}\u{201d})", code(&step.gate.workflow, PLAIN_LIMIT), shown(&step.gate.job));
        if step.gate.pin != Pin::Sha {
            lines.push(format!("  {}  \u{2014} {place} uses @{}; pin a SHA", colours.warn(&format!("{WARNING} another step is not pinned to a commit SHA")), shown(&step.gate.action_ref)));
        }
        for (grade, behind) in [(&step.fresh, "another step is behind latest"), (&step.scanner, "another step's saw version is behind")] {
            if grade.state == FreshnessState::Behind {
                lines.push(format!("  {}  \u{2014} {place}: {}", colours.warn(&format!("{WARNING} {behind}")), shown(&grade.detail)));
            }
        }
        if let Some(why) = step.why_not_compared() {
            lines.push(format!("  {}  \u{2014} {place}: {why}", colours.dim(&format!("{INFO} another step not compared"))));
        }
    }
    lines
}

/// Write the report for a repository that has no SAW Guard gate of its own.
fn without_saw_guard(status: &GuardStatus, colours: &Painter) -> SurrogateText {
    if let Some(error) = &status.error {
        return SurrogateText::from(colours.warn(&format!("{WARNING}  {error}")));
    }
    if status.no_ci {
        return SurrogateText::from(colours.dim(&format!("{INFO} no CI workflows")) + " \u{2014} nothing to gate here.");
    }
    if !status.present {
        let found = colours.warn(&format!("{FAIL} No worm gate found"))
            + &format!(" \u{2014} no workflow runs a worm scan (`{SAW_GUARD_ACTION}`, a local scan action, or `saw`).");
        let next = colours.dim("     Run `saw guard setup` to add one.");
        return SurrogateText::from([vec![found, next], file_lines(status, colours)].concat().join("\n"));
    }
    let how = match status.mechanism {
        Some(Mechanism::LocalAction) => "a local scan action",
        Some(Mechanism::SawRun) => "a direct `saw` step",
        None => "another mechanism",
    };
    let file = status.gate_file.clone().unwrap_or_else(|| SurrogateText::from(""));
    let untracked = colours.dim(&format!("{INFO} not the pinned {SAW_GUARD_NAME} action"))
        + &format!(" \u{2014} its pin, freshness, and required-status can't be tracked. `saw guard setup` can adopt the SHA-pinned `{SAW_GUARD_ACTION}` gate.");
    let told = [Some(format!(" runs a worm scan via {how}.")), no_change_line(status, colours), Some(format!("  {untracked}"))];
    let tail = [told.into_iter().flatten().collect(), file_lines(status, colours)].concat().join("\n");
    SurrogateText::surrounded(&(colours.ok(&format!("{OK} Worm gate found")) + " \u{2014} "), &on_one_line(&file), &tail)
}

/// Write the line about a gate whose workflow starts on neither a pull request nor a push.
fn no_change_line(status: &GuardStatus, colours: &Painter) -> Option<String> {
    let line = format!("  {}  \u{2014} its workflow starts on neither a pull request nor a push, so it cannot stop an infected change. Add `pull_request:` under its `on:`.", colours.warn(&format!("{WARNING} runs on no pull request")));
    status.scans_no_change.then_some(line)
}

/// Write a line for each workflow or action that could not be read or parsed.
fn file_lines(status: &GuardStatus, colours: &Painter) -> Vec<String> {
    let named = |path: &SurrogateText| code(path, PLAIN_LIMIT);
    let unread = status.unread.iter().map(|file| format!("  {}  \u{2014} {}: {}. Once it can be read, run this again.", colours.warn(&format!("{WARNING} unreadable")), named(&file.path), file.why));
    let not_parsed = status.not_parsed.iter().map(|path| format!("  {}  \u{2014} {}. Check it, then run this again.", colours.dim(&format!("{INFO} unreadable YAML")), named(path)));
    unread.chain(not_parsed).collect()
}

/// Write the lines about how a gate is configured.
fn configuration_lines(status: &GuardStatus, colours: &Painter, lines: &mut Vec<String>) {
    let Some(config) = &status.config else { return };
    let named = |inputs: &[String]| inputs.iter().map(|input| format!("`{}`", shown(input))).collect::<Vec<_>>().join(", ");
    if !config.ignored_inputs.is_empty() {
        lines.push(format!("  {}  \u{2014} {} is dropped, so whatever it passes never arrives.", colours.warn(&format!("{WARNING} an input the action does not take")), named(&config.ignored_inputs)));
    }
    let nowhere = colours.warn(&format!("{WARNING} reports nowhere"));
    if config.reports_nothing && config.report_only {
        lines.push(format!("  {nowhere}  \u{2014} a finding leaves no PR comment, no code-scanning alert and no run artifact, and the run is not failed either, so the verdict ends with the run. `saw guard setup` turns them on."));
    } else if config.reports_nothing && status.required == Some(false) {
        lines.push(format!("  {nowhere}  \u{2014} a finding leaves no PR comment, no code-scanning alert and no run artifact, and the check it fails is not required. `saw guard setup` turns them on."));
    } else if config.reports_nothing && status.required.is_none() {
        lines.push(format!("  {}  \u{2014} a finding would show only as a failed check, and whether that check is required could not be established here.", colours.dim(&format!("{INFO} nothing leaves the run"))));
    }
    if config.standing_write {
        lines.push(format!("  {}  \u{2014} the scanning job can push to this repository even when nothing is found. `saw guard setup` moves that to a job that only runs on a finding.", colours.warn(&format!("{WARNING} holds write access on every run"))));
    }
    if config.write_unstated {
        lines.push(format!("  {}  \u{2014} the scanning job grants itself no permissions, so what it may write is whatever this repository hands every workflow by default.", colours.dim(&format!("{INFO} write access unstated"))));
    }
    if !config.unresolved.is_empty() {
        lines.push(format!("  {}  \u{2014} {} is set from a value this file does not carry, so whether a finding is delivered cannot be read from it.", colours.dim(&format!("{INFO} decided when the workflow runs")), named(&config.unresolved)));
    }
}

/// Write the report for one repository's gate, coloured when colour is on, the workflow's path kept
/// as main holds it.
pub fn render_status(status: &GuardStatus, colour: bool) -> SurrogateText {
    let colours = Painter { on: colour };
    let Some(GradedStep { gate, fresh, scanner }) = status.gate.as_ref().filter(|_| status.present) else { return without_saw_guard(status, &colours) };
    let (job, action_ref) = (shown(&gate.job), shown(&gate.action_ref));
    let mut lines = vec![String::new()];
    lines.push(match gate.pin {
        Pin::Sha => format!("  {}  (@{}\u{2026})", colours.ok(&format!("{OK} pinned to a commit SHA")), action_ref.chars().take(12).collect::<String>()),
        Pin::Tag => format!("  {}  (@{}) \u{2014} a SHA is immutable; `saw guard setup` can rewrite it", colours.dim(&format!("{INFO} pinned to a release tag")), action_ref),
        Pin::Floating => format!("  {}  (@{}) \u{2014} the action's code can change under you; pin a SHA", colours.warn(&format!("{WARNING} floating ref")), action_ref),
    });
    lines.push(match fresh.state {
        FreshnessState::Fresh => format!("  {}  (latest {})", colours.ok(&format!("{OK} up to date")), shown(fresh.latest_tag.as_deref().unwrap_or("None"))),
        FreshnessState::Behind => format!("  {}  \u{2014} {}", colours.warn(&format!("{WARNING} behind latest")), shown(&fresh.detail)),
        FreshnessState::Floating => format!("  {}  \u{2014} {}", colours.dim(&format!("{INFO} moving alias")), fresh.detail),
        FreshnessState::Unknown => format!("  {}  \u{2014} {}", colours.dim(&format!("{INFO} freshness unknown")), fresh.detail),
    });
    match scanner.state {
        FreshnessState::Behind => lines.push(format!("  {}  \u{2014} {}", colours.warn(&format!("{WARNING} saw version behind")), scanner.detail)),
        FreshnessState::Unknown => lines.push(format!("  {}  \u{2014} {}", colours.dim(&format!("{INFO} saw version not compared")), scanner.detail)),
        FreshnessState::Fresh | FreshnessState::Floating => {}
    }
    lines.extend(other_step_lines(status, &colours));
    if status.steps().any(GradedStep::behind) {
        lines.push(colours.dim(UPDATE_IT));
    }
    lines.extend(no_change_line(status, &colours));
    configuration_lines(status, &colours, &mut lines);
    if let Some(branch) = &status.branch {
        match status.required {
            Some(true) => {
                let by = if status.protected_by.is_empty() { "by branch protection" } else { &status.protected_by };
                lines.push(format!("  {}  \u{2014} {branch} is protected {by}, which requires \u{201c}{}\u{201d}", colours.ok(&format!("{OK} required")), job));
            }
            Some(false) => lines.push(format!(
                "  {}  \u{2014} {branch} protection does NOT require \u{201c}{}\u{201d}; an infected PR can still merge",
                colours.warn(&format!("{WARNING} not a required check")),
                job
            )),
            None => {
                let why = match &status.requirement_unread {
                    Some(RequirementUnread::NotSignedIn) => format!("run `gh auth login` to see whether {branch} requires it"),
                    Some(RequirementUnread::Failed(why)) => format!("the protection of {branch} could not be read: {why}. Once it can be, run this again"),
                    None => String::new(),
                };
                if !why.is_empty() {
                    lines.push(format!("  {}  \u{2014} {why}", colours.dim(&format!("{INFO} not known to be required"))));
                }
            }
        }
    }
    lines.extend(file_lines(status, &colours));
    let found = colours.ok(&format!("{OK} {SAW_GUARD_NAME} gate found")) + " \u{2014} ";
    SurrogateText::surrounded(&found, &on_one_line(&gate.workflow), &format!(" (job \u{201c}{job}\u{201d}){}", lines.join("\n")))
}

/// Name a checked repository's tag and detail on the sweep board.
pub fn check_board_tag(status: &GuardStatus) -> (&'static str, &'static str) {
    if status.error.is_some() {
        ("[error   ]", "unreadable")
    } else if status.no_ci {
        ("[no ci   ]", "no CI")
    } else if !status.present {
        ("[absent  ]", "no worm gate")
    } else if status.healthy() {
        ("[guarded ]", "pinned & fresh")
    } else if status.needs_attention() {
        ("[stale   ]", "needs attention")
    } else {
        ("[unknown ]", if status.not_read() { "unreadable in part" } else { "not compared with the latest release" })
    }
}

/// Write the line that closes a check run, counting what it found.
pub fn check_summary(statuses: &[GuardStatus]) -> String {
    let count = |held: fn(&GuardStatus) -> bool| statuses.iter().filter(|status| held(status)).count();
    let (guarded, verified, no_ci, unreadable) = (count(|status| status.present), count(GuardStatus::healthy), count(|status| status.no_ci), count(|status| status.error.is_some()));
    let mut tail = String::new();
    if guarded > 0 {
        tail += &format!(", {verified} a verified SHA-pinned {SAW_GUARD_NAME} gate");
    }
    let not_compared = count(GuardStatus::not_compared);
    if not_compared > 0 {
        tail += &format!(", {not_compared} not compared with the latest release");
    }
    let not_read = count(|status| status.error.is_none() && status.not_read());
    if not_read > 0 {
        tail += &format!(", {not_read} unreadable in part");
    }
    if no_ci > 0 {
        tail += &format!(", {no_ci} with no CI");
    }
    if unreadable > 0 {
        tail += &format!(", {unreadable} unreadable");
    }
    format!("\nChecked {} {}: {guarded} with a worm gate{tail}.", statuses.len(), plural(statuses.len()))
}

/// Colour a severity's text, used by both guard reports.
pub(super) fn painted(text: &str, severity: &str, on: bool) -> String {
    paint(text, severity_colour(severity), on)
}
