//! The one operator line an amend run renders to: the only place its structure turns into prose,
//! every field an attacker can shape made plain.

use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason};

use super::cause_phrases::phrase;
use super::safe::plain;

/// The most characters an identifier keeps in a clause.
pub const DETAIL_ROOM: usize = 120;
/// The most characters of what the remote said a clause keeps.
const SAID_ROOM: usize = 240;
/// The most removed paths the line names.
const REMOVED_SHOWN: usize = 5;
const NOTHING_MOVED: &str = "nothing was force-updated";
const NOT_FULLY_UPDATED: &str = "the remote was not fully updated";

/// Join names for one clause, as many as fit its room.
pub fn names_that_fit(names: &[String], room: usize) -> String {
    let mut unique: Vec<&String> = Vec::new();
    for name in names {
        if !unique.contains(&name) {
            unique.push(name);
        }
    }
    let mut shown: Vec<String> = Vec::new();
    for (at, name) in unique.iter().enumerate() {
        let rest = unique.len() - at - 1;
        let tail = if rest > 0 { format!(" and {rest} more") } else { String::new() };
        let mut name = name.to_string();
        let joined = shown.iter().chain(std::iter::once(&name)).cloned().collect::<Vec<_>>().join(", ");
        if joined.chars().count() + tail.chars().count() > room {
            if !shown.is_empty() {
                break;
            }
            let keep = (room as isize - tail.chars().count() as isize - 1).max(1) as usize;
            name = name.chars().take(keep).collect::<String>() + "…";
        }
        shown.push(name);
    }
    let rest = unique.len() - shown.len();
    shown.join(", ") + &if rest > 0 { format!(" and {rest} more") } else { String::new() }
}

/// Say one cause as prose: a phrase marking `{detail}` places the identifier itself.
fn clause(reason: &Reason) -> String {
    let mut detail = plain(&reason.detail, DETAIL_ROOM);
    let mut said_as = phrase(reason.cause).to_string();
    if said_as.contains("{detail}") {
        said_as = said_as.replace("{detail}", &detail);
        detail = plain(&reason.subjects, DETAIL_ROOM);
    }
    let clause = if detail.is_empty() { said_as } else { format!("{said_as} ({detail})") };
    let said = plain(&reason.said, SAID_ROOM);
    if said.is_empty() { clause } else { format!("{clause} — the remote said: {said}") }
}

/// Quote branch names for the line.
fn quoted<'n>(names: impl Iterator<Item = &'n str>) -> String {
    names.map(|name| format!("'{}'", plain(name, 60))).collect::<Vec<_>>().join(", ")
}

/// Render the one operator line for an amend run.
pub fn render_amend_line(outcome: &AmendOutcome) -> String {
    let repository = plain(&outcome.repository, 120);
    let mut clauses: Vec<String> = outcome.reasons.iter().map(clause).chain(outcome.checkout.iter().map(|it| plain(it, 300))).collect();
    if !outcome.recovery.is_empty() {
        clauses.push(format!("your original history is saved at {}", plain(&outcome.recovery, 200)));
    }
    if outcome.branches.is_empty() {
        let after = if clauses.is_empty() { String::new() } else { format!(" — {}", clauses.join("; ")) };
        return format!("{repository}: {NOTHING_MOVED}{after}");
    }
    let moved: Vec<&str> = outcome.branches.iter().filter(|it| it.force_updated).map(|it| it.name.as_str()).collect();
    let left: Vec<&str> = outcome.branches.iter().filter(|it| !it.force_updated).map(|it| it.name.as_str()).collect();
    let mut acts = Vec::new();
    if !moved.is_empty() {
        acts.push(format!("force-updated {}", quoted(moved.iter().copied())));
    }
    if !left.is_empty() {
        let verb = if left.len() == 1 { "was" } else { "were" };
        acts.push(format!("{} {verb} not force-updated", quoted(left.iter().copied())));
        let branch_clauses = outcome.branches.iter().filter(|it| !it.force_updated).filter_map(|it| it.reason.as_ref()).map(clause);
        clauses = branch_clauses.chain(clauses).collect();
    }
    let mut line = format!("{repository}: {}", acts.join("; "));
    if !outcome.commit.is_empty() {
        line += &format!(" (commit {})", plain(&outcome.commit, 40));
    }
    if !outcome.removed.is_empty() && outcome.completed {
        let shown: Vec<String> = outcome.removed.iter().take(REMOVED_SHOWN).map(|it| plain(it, 120)).collect();
        line += &format!("; removed {}", shown.join(", "));
        if outcome.removed.len() > REMOVED_SHOWN {
            line += &format!(" and {} more", outcome.removed.len() - REMOVED_SHOWN);
        }
    }
    if !outcome.completed {
        clauses.insert(0, NOT_FULLY_UPDATED.into());
    }
    if clauses.is_empty() { line } else { format!("{line}; {}", clauses.join("; ")) }
}
