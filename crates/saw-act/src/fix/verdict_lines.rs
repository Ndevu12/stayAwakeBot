//! The lines a fix verdict is rendered to for the operator.

use saw_git::remote::OriginFetch;
use saw_model::scan_report::dependency_actions::plain_lines;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, code, plain};

use super::verdict::{Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, HistoryHold, HoldPlace, Remedy};

const INDENT: &str = "    ";
const HOLD_INDENT: &str = "      ";
/// The most files a line names when nobody is at the terminal.
const FILES_SHOWN: usize = 5;
/// The most kept packages a verdict lists.
pub const KEPT_PACKAGES_SHOWN: usize = 10;

/// Make text safe for one plain line, cut to a limit.
pub(super) fn shown(text: &str, limit: usize) -> String {
    plain(&SurrogateText::from(text), limit)
}

/// Name paths on one line, each made safe.
fn paths(named: &[SurrogateText]) -> String {
    named.iter().map(|path| plain(path, 200)).collect::<Vec<_>>().join(", ")
}

/// Name the confirmed or unread files of a checkout on one line: every one when asked, else the first few and how many more there are.
fn files_named(named: &[SurrogateText], every_one: bool) -> String {
    if every_one || named.len() <= FILES_SHOWN {
        return paths(named);
    }
    format!("{} and {} more", paths(&named[..FILES_SHOWN]), named.len() - FILES_SHOWN)
}

/// Join a line and its reasons with semicolons.
fn with_reasons(lead: Vec<String>, found: &CheckoutDetail) -> String {
    lead.into_iter().chain(found.reasons.iter().map(|reason| shown(reason, 300))).collect::<Vec<_>>().join("; ")
}

/// Say that no confirmed finding is left in a checkout that still holds something to look at, None for one that has some left.
fn nothing_confirmed_left(state: Checkout, found: &CheckoutDetail, history_follows: bool) -> Option<String> {
    match state {
        Checkout::Clean => Some("your checkout has no confirmed finding left".to_string()),
        Checkout::Cleaned => {
            let mut line = format!("removed {} confirmed file(s) from your checkout", found.removed);
            if found.stripped > 0 {
                line += &format!(" and took what was found out of {} more", found.stripped);
            }
            let tail = if history_follows { "; your history still carries it:" } else { "; no confirmed finding is left in it" };
            Some(line + tail)
        }
        Checkout::NotClean | Checkout::Unread => None,
    }
}

/// Say what a checkout pass came to, naming paths when asked.
pub fn checkout_sentence(state: Checkout, found: &CheckoutDetail, history_follows: bool, detail: bool) -> String {
    if found.suspicious.count > 0 && let Some(line) = nothing_confirmed_left(state, found, history_follows) {
        return line;
    }
    match state {
        Checkout::Unread => {
            let mut line = "your checkout was not read in full, so it is not called clean".to_string();
            if !found.unread.is_empty() {
                line += &format!(": {}", files_named(&found.unread, detail));
            }
            if !found.still_in.is_empty() {
                line += &format!("; {} confirmed file(s) are still in it: {}", found.still_in.len(), files_named(&found.still_in, detail));
            }
            with_reasons(vec![line], found)
        }
        Checkout::NotClean => {
            let head = if found.still_in.is_empty() {
                "your checkout is not clean".to_string()
            } else {
                format!("your checkout is not clean — {} confirmed file(s) are still in it: {}", found.still_in.len(), files_named(&found.still_in, detail))
            };
            with_reasons(vec![head], found)
        }
        Checkout::Cleaned if history_follows => "your checkout is cleaned; your history still carries it:".to_string(),
        Checkout::Cleaned => {
            let mut line = format!("your checkout is cleaned — removed {} file(s)", found.removed);
            if found.stripped > 0 {
                line += &format!("; took what was found out of {} more", found.stripped);
            }
            line
        }
        Checkout::Clean => "your checkout is clean".to_string(),
    }
}

/// What a checkout pass did as clauses for a one-line report: nothing when it was clean and nothing was noted.
pub fn checkout_clauses(state: Checkout, found: &CheckoutDetail) -> Vec<String> {
    if state == Checkout::Clean && found.notes.is_empty() && found.suspicious.count == 0 {
        return Vec::new();
    }
    let suspicious = found.suspicious.sentence("").map(|line| format!("{line} — review with `saw scan`"));
    std::iter::once(checkout_sentence(state, found, false, true)).chain(suspicious).chain(found.left_behind.iter().chain(&found.notes).cloned()).collect()
}

/// Say what the run did to the checkout, naming paths when asked.
fn checkout_line(verdict: &FixVerdict, detail: bool) -> String {
    let (found, history_follows) = (&verdict.checkout_detail, !verdict.history.holds.is_empty());
    if verdict.arrivals.undecided() && let Some(line) = nothing_confirmed_left(verdict.checkout, found, history_follows) {
        return line;
    }
    checkout_sentence(verdict.checkout, found, history_follows, detail)
}

/// Say which suspicious findings are in the checkout, listing the ones the base's own list does not name.
pub(super) fn suspicious_in_checkout_text(verdict: &FixVerdict) -> Option<String> {
    let found = &verdict.checkout_detail.suspicious;
    found.sentence(&shown(&verdict.base_fix.base, 120)).map(|line| line + &found.listed)
}

/// What the base fix holds a stored version as: "carries it", or "holds" the word given.
fn carries(it: &str) -> String {
    if it == "it" { "carries it".to_string() } else { format!("holds {it}") }
}

/// Say what a fix does with the files a place holds: removes all, only some or none of them.
fn removes(fix: &BaseFix, held: &[SurrogateText], it: &str) -> String {
    let cleared = held.iter().filter(|path| fix.clears(path)).count();
    match cleared {
        _ if cleared == held.len() => format!("removes {it}"),
        0 => format!("does not remove {it}"),
        _ => format!("removes only some of {}", if it == "it" { "the files with it" } else { it }),
    }
}

/// Say what the base fix does about a commit the base branch holds, empty when nothing.
fn fix_pr_tail(fix: &BaseFix, held: &[SurrogateText], it: &str) -> String {
    let base = format!("'{}'", shown(&fix.base, 120));
    let removes = removes(fix, held, it);
    if let Some(number) = fix.pull_request {
        return format!(" — pull request #{number} {removes} from {base}");
    }
    if fix.state.made_a_branch() && !fix.branch.is_empty() {
        let tail = format!(" — '{}' {removes} from {base} once merged", shown(&fix.branch, 120));
        return if fix.published { tail } else { tail + "; saw fix --pr opens the pull request" };
    }
    if matches!(fix.state, BaseState::NothingToFix | BaseState::SuspiciousOnly) && held.iter().all(|path| fix.clears(path)) {
        return format!(" — {base} no longer {}; update from {base}", carries(it));
    }
    String::new()
}

/// Say where one place still stores what was found and what removes it.
pub(super) fn hold_line(hold: &HistoryHold, fix: &BaseFix, it: &str) -> String {
    let name = shown(&hold.name, 120);
    let base = shown(&fix.base, 120);
    match hold.remedy {
        Remedy::NamedOnly => format!("stash entry {name} {}", carries(it)),
        Remedy::FixPr => {
            let subject = if hold.place == HoldPlace::Head { "the commit you are on".to_string() } else { format!("branch '{name}'") };
            format!("{subject} is also on '{base}'{}", fix_pr_tail(fix, &hold.paths, it))
        }
        Remedy::Amend if hold.place == HoldPlace::Head => {
            let place = if hold.on_remote { format!("is not on '{base}'") } else { "is only on this machine".to_string() };
            format!("the commit you are on {place} — saw fix amend removes {it} from your commits")
        }
        Remedy::Amend => format!("branch '{name}' {} — saw fix amend removes {it}", carries(it)),
    }
}

/// Say where the files the operator chose to take out are still stored.
pub(super) fn taken_out_lines(found: &Arrivals, fix: &BaseFix, detail: bool) -> Vec<String> {
    if found.taken_out_held.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![format!("{INDENT}files you chose to take out are still stored:")];
    for hold in &found.taken_out_held {
        let line = format!("{HOLD_INDENT}{}", hold_line(hold, fix, "them"));
        lines.push(if detail { format!("{line} ({})", paths(&hold.paths)) } else { line });
    }
    lines
}

/// Say what is left to the operator about files added beside a payload.
pub(super) fn arrival_lines(found: &Arrivals, detail: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if !found.files.is_empty() {
        let line = format!(
            "{} file(s) added in the same commit as the malware have no finding of their own and are your decision — run saw fix in this repository, on a terminal, to decide them",
            found.files.len()
        );
        lines.push(if detail { format!("{line} ({})", paths(&found.files)) } else { line });
    }
    if !found.first_commits.is_empty() {
        lines.push("the malware is in this repository's first commit — review that commit's other files yourself".to_string());
    }
    if !found.unread_records.is_empty() {
        let line = "an earlier list of files for you to decide could not be read — review the commits that brought the malware yourself, then delete it";
        let named: Vec<SurrogateText> = found.unread_records.iter().map(|record| SurrogateText::from(record.as_str())).collect();
        lines.push(if detail { format!("{line} ({})", paths(&named)) } else { line.to_string() });
    }
    if found.not_saved {
        lines.push("your answers about those files could not be saved — you will be asked again".to_string());
    }
    if !found.unread.is_empty() {
        lines.push("git could not read what else was added with the malware — check the repository with `git fsck`, then run this again".to_string());
    }
    lines
}

/// Say that a fix starts from an earlier fetch of its base, None when the base was fetched.
pub(super) fn base_not_fetched_line(fix: &BaseFix) -> Option<String> {
    let base = code(&SurrogateText::from(fix.base.as_str()), PLAIN_LIMIT);
    let (failed, next) = match fix.base_fetch? {
        OriginFetch::Fetched => return None,
        OriginFetch::NotFetched => ("fetch", "check your connection and your sign-in"),
        OriginFetch::NotStored => ("update", "run `git remote prune origin` in this repository"),
    };
    Some(format!("couldn't {failed} {base} from origin, and commits pushed there since your last fetch are not in this run — {next}, then run this again"))
}

/// Say that the history check did not reach every merge commit.
pub(super) fn unchecked_merges_line(history: &History) -> String {
    format!("{}, so your history is not called clean", shown(&history.merges_left_unchecked, 200))
}

/// Say which folders the base's scan left out.
fn left_out_line(fix: &BaseFix) -> String {
    let base = shown(&fix.base, 120);
    format!("'{base}' is not called clean, because your `exclude_dirs` setting leaves out {}", shown(&fix.left_out.join(", "), 200))
}

/// Render the operator's account of one repository's run, naming paths when asked.
pub fn render_fix_verdict(verdict: &FixVerdict, detail: bool) -> String {
    let mut lines = vec![verdict.base_fix.summary.clone()];
    lines.extend(base_not_fetched_line(&verdict.base_fix).map(|line| format!("{INDENT}{line}")));
    lines.push(format!("{INDENT}{}", checkout_line(verdict, detail)));
    lines.extend(verdict.checkout_detail.left_behind.iter().chain(&verdict.checkout_detail.notes).map(|note| format!("{INDENT}{}", shown(note, 300))));
    if !verdict.history.holds.is_empty() {
        if verdict.checkout != Checkout::Cleaned {
            lines.push(format!("{INDENT}your history still carries it:"));
        }
        for hold in &verdict.history.holds {
            let line = format!("{HOLD_INDENT}{}", hold_line(hold, &verdict.base_fix, "it"));
            lines.push(if detail { format!("{line} ({})", paths(&hold.paths)) } else { line });
        }
    }
    lines.extend(suspicious_in_checkout_text(verdict).map(|text| format!("{INDENT}{text}")));
    if !verdict.base_fix.left_out.is_empty() {
        lines.push(format!("{INDENT}{}", left_out_line(&verdict.base_fix)));
    }
    if !verdict.history.unread.is_empty() {
        lines.push(format!("{INDENT}git could not say what your history holds, so it is not called clean"));
    }
    if !verdict.history.merges_left_unchecked.is_empty() {
        lines.push(format!("{INDENT}{}", unchecked_merges_line(&verdict.history)));
    }
    lines.extend(taken_out_lines(&verdict.arrivals, &verdict.base_fix, detail));
    lines.extend(arrival_lines(&verdict.arrivals, detail).into_iter().map(|line| format!("{INDENT}{line}")));
    if !verdict.kept_packages.is_empty() {
        lines.push(format!("{INDENT}your project still declares known-malicious packages; to remove them:"));
        lines.extend(plain_lines(&verdict.kept_packages, KEPT_PACKAGES_SHOWN).into_iter().map(|line| format!("{INDENT}{line}")));
    }
    lines.join("\n")
}
