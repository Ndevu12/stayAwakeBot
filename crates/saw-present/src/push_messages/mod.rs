//! What the pre-push hook prints about a push it checked: each worm found by where it lies, what
//! to run, and how far the check got.

mod page;

use saw_model::push_check::{FinishLater, FoundAt, PushCheckFacts, PushVerdict};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use crate::hook_messages::BRAND;
pub use page::Page;

/// The most characters a name in the report shows.
const SHOWN_LIMIT: usize = 300;

/// Write what the spinner says while a push is checked.
pub fn checking() -> String {
    format!("{BRAND}: checking what this push would publish\u{2026}")
}

/// Write the report of a push that could not be checked, naming the repository when it is known.
pub fn not_checked(page: &Page, remote: &str, display: &str) -> String {
    let mut lines = page.headline("unknown", &format!("{BRAND}: this push{} could not be checked, so it is not known to be clean.", to(remote)));
    if !display.is_empty() {
        lines.extend(page.fix(&format!("saw scan --history {display}"), "check"));
    }
    finished(lines)
}

/// Write the report of a push check, empty when it has nothing to say.
pub fn report(page: &Page, facts: &PushCheckFacts) -> String {
    let (to, display) = (to(&facts.remote), facts.display.as_str());
    let place = if facts.remote.is_empty() { "the remote".to_string() } else { plain(&SurrogateText::from(facts.remote.as_str()), SHOWN_LIMIT) };
    let mut lines = Vec::new();
    let pushing = &facts.in_this_push;
    if !pushing.is_empty() {
        lines.extend(page.headline("critical", &format!("{BRAND}: WORM DETECTED in this push{to} \u{2014} {display}")));
        lines.extend(page.items(&named(pushing)));
        lines.extend(page.note(&format!("The push is still going through, so {place} will have it.")));
    }
    if !facts.in_earlier_work.is_empty() {
        lines.extend(page.headline("critical", &format!("{BRAND}: an earlier push from this repository contained a known worm \u{2014} {display}")));
        lines.extend(page.items(&named(&facts.in_earlier_work)));
    }
    let older = !facts.in_history.is_empty() || !facts.in_earlier_history.is_empty();
    if !facts.in_history.is_empty() {
        lines.extend(page.headline("warning", &format!("{BRAND}: an older commit in this push{to} contains a known worm \u{2014} {display}")));
        lines.extend(page.items(&named(&facts.in_history)));
        lines.extend(page.note(&format!("{place} may already have it. If it was cleaned there, this push brings it back.")));
    }
    if !facts.in_earlier_history.is_empty() {
        lines.extend(page.headline("warning", &format!("{BRAND}: a commit in an earlier push from this repository contains a known worm \u{2014} {display}")));
        lines.extend(page.items(&named(&facts.in_earlier_history)));
    }
    if !pushing.is_empty() || !facts.in_earlier_work.is_empty() {
        lines.extend(page.note("saw fix cleans your working folder and prepares a clean branch. saw fix amend also removes it from your history; that rewrites commits others may already have."));
        lines.extend(page.fix(&format!("saw fix --path {display}"), "fix"));
        lines.extend(page.fix(&format!("saw fix amend {display}"), "fix"));
        if facts.made_here {
            lines.extend(page.note("This machine may be infected too."));
            lines.extend(page.fix("saw audit", "check"));
        }
    } else if older {
        lines.extend(page.note("saw fix amend removes it from your history so it cannot be pushed again; that rewrites commits others may already have."));
        lines.extend(page.fix(&format!("saw fix amend {display}"), "fix"));
    }
    let suspicious = !facts.suspicious.is_empty() && !facts.confirmed();
    if suspicious {
        let count = facts.suspicious.len();
        let looks = if count == 1 { "looks" } else { "look" };
        let files = counted(count, "file", "files");
        lines.extend(page.headline("medium", &format!("{BRAND}: {files} in this push{to} {looks} suspicious, but not confirmed as a worm. Review before anyone runs this code:")));
        lines.extend(page.items(&facts.suspicious.iter().map(|path| plain(path, SHOWN_LIMIT)).collect::<Vec<_>>()));
    }
    match &facts.verdict {
        PushVerdict::NotFullyChecked { own_changes_clean, later } => {
            let later = match later {
                FinishLater::NextPush => " saw will finish the check the next time you push from this repository.",
                FinishLater::NotKept => " Part of it could not be kept for a later push.",
                FinishLater::Unsaid => "",
            };
            let text = if *own_changes_clean {
                format!("{BRAND}: your new changes in this push{to} were checked and no worm was found, but the older history this push carries was not fully checked, so the push is not known to be clean.{later}")
            } else {
                format!("{BRAND}: this push{to} was not fully checked, so it is not known to be clean.{later}")
            };
            lines.extend(page.headline("unknown", &text));
            lines.extend(page.fix(&format!("saw scan --history {display}"), "check"));
        }
        PushVerdict::Confirmed => {}
        PushVerdict::Read { checked, read_in_part, outside_git, submodules, links_not_held, merges } => {
            let skipped: Vec<String> = [
                counted(*read_in_part, "file too large to read in full", "files too large to read in full"),
                counted(*outside_git, "Git LFS file", "Git LFS files"),
                counted(*submodules, "submodule", "submodules"),
                counted(*links_not_held, "link that is not on this disk", "links that are not on this disk"),
            ]
            .into_iter()
            .filter(|said| !said.is_empty())
            .collect();
            let files = counted(*checked, "file", "files");
            if !skipped.is_empty() && !suspicious {
                lines.extend(page.headline("info", &format!("{BRAND}: no worm found in the {files} checked in this push{to}. Not fully checked: {}.", skipped.join(", "))));
            } else if (*checked > 0 || *merges) && !suspicious {
                lines.extend(page.headline("ok", &format!("{BRAND}: no worm found in this push{to} ({files} checked).")));
            }
        }
    }
    if facts.status() == 0 && facts.earlier_still_running {
        lines.extend(page.headline("info", &format!("{BRAND}: saw is still finishing the check of an earlier push; it continues the next time you push.")));
    }
    if facts.status() == 0 && facts.earlier_not_kept {
        lines.extend(page.headline("unknown", &format!("{BRAND}: part of the check of an earlier push could not be kept for later.")));
        lines.extend(page.fix(&format!("saw scan --history {display}"), "check"));
    }
    finished(lines)
}

fn to(remote: &str) -> String {
    if remote.is_empty() { String::new() } else { format!(" to {}", plain(&SurrogateText::from(remote), SHOWN_LIMIT)) }
}

fn counted(count: usize, one: &str, many: &str) -> String {
    match count {
        0 => String::new(),
        1 => format!("1 {one}"),
        _ => format!("{count} {many}"),
    }
}

/// Name each found file once, with the line and the commit it was found at.
fn named(found: &[FoundAt]) -> Vec<String> {
    let mut seen: Vec<&SurrogateText> = Vec::new();
    let mut names = Vec::new();
    for (finding, commit) in found {
        if seen.contains(&&finding.path) {
            continue;
        }
        seen.push(&finding.path);
        let place = match finding.line.filter(|line| *line != 0) {
            Some(line) => SurrogateText::surrounded("", &finding.path, &format!(", line {line}")),
            None => finding.path.clone(),
        };
        let at = if commit.is_empty() { String::new() } else { format!(" (commit {})", commit.chars().take(10).collect::<String>()) };
        names.push(plain(&place, SHOWN_LIMIT) + &at);
    }
    names
}

fn finished(lines: Vec<String>) -> String {
    if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" }
}
