//! Writes what `saw guard setup` did or would do for a repository, its sweep-board tag, and the
//! run's closing count.

use saw_model::fix_report::submit_result::{SubmitKind, SubmitResult};
use saw_model::gate::{SetupAction, SetupPlan, SetupResult};
use saw_ui::icons::{OK, WARNING};
use saw_utils::characters::first_characters;
use saw_utils::encodings::surrogate_text::{joined, SurrogateText, SurrogateTextBuilder};
use saw_utils::safe_text::on_one_line;

use super::{plural, Painter, SAW_GUARD_ACTION};
use crate::fix_report::refusal_messages::{pr_refusal_message, push_failure_message};

/// Shorten a commit, any other reference shown whole.
fn short(reference: Option<&str>) -> String {
    match reference.filter(|reference| !reference.is_empty()) {
        Some(commit) if commit.chars().count() == 40 => format!("{}…", first_characters(commit, 12)),
        other => other.unwrap_or("?").to_string(),
    }
}

/// Name every workflow a plan writes.
fn written_paths(plan: &SetupPlan) -> SurrogateText {
    let mut named = SurrogateTextBuilder::default();
    for (at, change) in plan.changes.iter().enumerate() {
        named.push_str(if at == 0 { "" } else { ", " });
        named.push_view(on_one_line(&change.path).view());
    }
    named.finish()
}

/// Write a message line by line, with a space for every other control character.
fn line_by_line(message: &SurrogateText) -> SurrogateText {
    let lines: Vec<SurrogateText> = message.view().split_where(|point| point == u32::from('\n')).into_iter().map(|line| on_one_line(&line.to_text())).collect();
    joined(lines.iter().map(SurrogateText::view), "\n")
}

/// Join the text before a path, the path and the text after it, the first and the path coloured together.
fn around_path(before: &str, path: &SurrogateText, after: &str, coloured: impl Fn(&str) -> String) -> SurrogateText {
    let whole = coloured("\u{0}");
    let (start, end) = whole.split_once('\u{0}').unwrap_or_default();
    SurrogateText::surrounded(&format!("{start}{before}"), path, &format!("{end}{after}"))
}

/// Write one repository's setup outcome, coloured when colour is on.
pub fn render_setup(result: &SetupResult, colour: bool) -> SurrogateText {
    let colours = Painter { on: colour };
    if let Some(error) = &result.error {
        return around_path(&format!("{WARNING}  "), &line_by_line(error), "", |text| colours.warn(text));
    }
    let Some(plan) = &result.plan else { return SurrogateText::from("") };
    match plan.action {
        SetupAction::AlreadyGuarded => {
            let how = plan.detail.as_deref().unwrap_or_default();
            let rest = format!(" already runs a worm scan via {how}. Not installing a duplicate. To adopt the SHA-pinned `{SAW_GUARD_ACTION}` gate instead, remove it first.");
            return SurrogateText::surrounded(&(colours.ok(&format!("{OK} already guarded")) + " — "), &on_one_line(&plan.path), &rest);
        }
        SetupAction::UpToDate => {
            let rest = match &plan.detail {
                Some(detail) => format!("\n  Still worth your attention: the gate {detail}."),
                None => " Nothing to do.".to_string(),
            };
            let pinned = format!(" pins {SAW_GUARD_ACTION}@{} (latest).{rest}", short(plan.pinned_to.as_deref()));
            return SurrogateText::surrounded(&(colours.ok(&format!("{OK} already up to date")) + " — "), &on_one_line(&plan.path), &pinned);
        }
        _ => {}
    }
    if result.dry_run {
        return previewed(plan, &colours);
    }
    if result.wrote {
        return written(plan, &colours);
    }
    let slug = result.slug.as_deref().unwrap_or_default();
    SurrogateText::from(result.submit.as_ref().map(|submit| proposed(submit, slug, result.signed, &colours)).unwrap_or_default())
}

/// Show the change a dry run would make: a workflow written whole, or the lines a move sets and takes out.
fn previewed(plan: &SetupPlan, colours: &Painter) -> SurrogateText {
    let verb = match plan.action {
        SetupAction::Create => "install",
        SetupAction::Repair => "repair",
        SetupAction::Revise => "update the inputs in",
        _ => "update the pin in",
    };
    let to = format!("→ {SAW_GUARD_ACTION}@{}{}", short(plan.pinned_to.as_deref()), saw_moved(plan).map(|moved| format!(", saw {moved}")).unwrap_or_default());
    let mut previews: Vec<String> = Vec::new();
    for change in &plan.changes {
        let pins = change.pins.iter().filter(|_| plan.action != SetupAction::Revise).map(|line| format!("  {line}"));
        let removed = change.taken_out.iter().map(|line| format!("  without `{line}`"));
        let whole = change.pins.is_empty() && change.taken_out.is_empty();
        for line in pins.chain(removed).chain(whole.then(|| change.content.clone())) {
            if !previews.iter().any(|shown| shown.trim_start_matches([' ', '-']) == line.trim_start_matches([' ', '-'])) {
                previews.push(line);
            }
        }
    }
    let shown = line_by_line(&SurrogateText::from(previews.join("\n"))).with_surrogates_replaced();
    around_path(&format!("— dry run: would {verb} "), &written_paths(plan), &format!("  ({to})\n\n{shown}"), |text| colours.dim(text))
}

/// Say how the saw version a gate asked for gives way to the one its release installs, none when it asked for none.
pub(super) fn saw_moved(plan: &SetupPlan) -> Option<String> {
    let (from, to) = (plan.scanner_from.as_deref()?, plan.scanner_to.as_deref()?);
    Some(format!("{from} → {to}"))
}

/// Say what was written into the working tree and what to do with it.
fn written(plan: &SetupPlan, colours: &Painter) -> SurrogateText {
    let action = match plan.action {
        SetupAction::Create => "create",
        SetupAction::Repair => "repair",
        SetupAction::Revise => "revise",
        _ => "repin",
    };
    let about = if plan.action == SetupAction::Repair { "Replaced because the gate" } else { "Still worth your attention: the gate" };
    let why = plan.detail.as_ref().map(|detail| format!("\n  {about} {detail}.")).unwrap_or_default();
    let rest = format!(
        "  ({action} · pinned @{}){why}\n  Review the diff, commit on a branch, and open a PR — do NOT push to the default branch.\n  (Or re-run with --pr to open the PR for you.)",
        short(plan.pinned_to.as_deref())
    );
    around_path(&format!("{OK} wrote "), &written_paths(plan), &rest, |text| colours.ok(text))
}

/// Say what came of the change's pull request.
fn proposed(submit: &SubmitResult, slug: &str, signed: bool, colours: &Painter) -> String {
    let unsigned = if signed {
        String::new()
    } else {
        colours.warn(&format!("\n  {WARNING} the PR commit is UNSIGNED (signing failed in the worktree); if this repo enforces signed commits, re-sign before merging."))
    };
    let verb = if submit.updated { "updated existing" } else { "opened" };
    let number = submit.number.map_or_else(|| "None".to_string(), |number| number.to_string());
    let fork = submit.fork_slug.as_deref().unwrap_or("None");
    match submit.kind {
        SubmitKind::PullRequest => colours.ok(&format!("{OK} {verb} guard PR #{number}")) + &format!(" ({}) on {slug}{unsigned}", submit.url),
        SubmitKind::ForkPullRequest => colours.ok(&format!("{OK} {verb} guard fork PR #{number}")) + &format!(" ({}) from {fork}{unsigned}", submit.url),
        SubmitKind::PullRequestNotCreated | SubmitKind::ForkPullRequestNotCreated => {
            let why = pr_refusal_message(submit.pr_reason.as_deref(), "branch pushed but the PR API call failed (check token scope)");
            colours.warn(&format!("{WARNING}  {slug}: {why}")) + &unsigned
        }
        SubmitKind::ForkNotReady => colours.warn(&format!("{WARNING}  {slug}: forked to {fork} but it wasn't ready in time — retry later")),
        SubmitKind::Floor => {
            let why = push_failure_message(submit.push_reason.as_deref().unwrap_or("unknown"));
            let kept = submit.patch_path.as_ref().map(|patch| format!(" (saved a patch at {})", patch.display())).unwrap_or_default();
            colours.warn(&format!("{WARNING}  {slug}: {why}{kept}")) + &unsigned
        }
    }
}

/// Tell whether a repository's pull request was opened or updated.
fn has_pull_request(result: &SetupResult) -> bool {
    result.submit.as_ref().is_some_and(|submit| matches!(submit.kind, SubmitKind::PullRequest | SubmitKind::ForkPullRequest))
}

/// Name a repository's tag and detail on the sweep board.
pub fn setup_board_tag(result: &SetupResult) -> (&'static str, &'static str) {
    if result.error.is_some() {
        ("[error   ]", "failed")
    } else if result.dry_run {
        ("[preview ]", "dry run")
    } else if result.wrote || has_pull_request(result) {
        ("[done    ]", "opened/written")
    } else if result.submit.is_some() {
        ("[review  ]", "PR not opened")
    } else {
        ("[ok      ]", "up to date")
    }
}

/// Write the line that closes a setup run, counting what it did.
pub fn setup_summary(results: &[SetupResult], by_pull_request: bool) -> String {
    let count = |held: &dyn Fn(&SetupResult) -> bool| results.iter().filter(|result| held(result)).count();
    let acted = |result: &SetupResult| result.error.is_none() && !result.dry_run;
    let planned = |result: &SetupResult, action| result.plan.as_ref().is_some_and(|plan| plan.action == action);
    let done = if by_pull_request { "PR opened/updated" } else { "written to the working tree" };
    let counted = [
        (count(&|result| acted(result) && (result.wrote || has_pull_request(result))), done),
        (count(&|result| result.dry_run), "previewed"),
        (count(&|result| acted(result) && planned(result, SetupAction::UpToDate)), "already up to date"),
        (count(&|result| planned(result, SetupAction::AlreadyGuarded)), "already guarded by another mechanism"),
        (count(&|result| acted(result) && result.submit.is_some() && !has_pull_request(result)), "PR could NOT be opened (see above)"),
        (count(&|result| result.error.is_some()), "errored"),
    ];
    let parts: Vec<String> = counted.iter().filter(|(count, _)| *count > 0).map(|(count, what)| format!("{count} {what}")).collect();
    let said = if parts.is_empty() { "nothing to do".to_string() } else { parts.join(", ") };
    format!("\n{} {}: {said}.", results.len(), plural(results.len()))
}

/// Tell whether a repository was left without what the run was asked for.
pub fn setup_incomplete(result: &SetupResult) -> bool {
    result.error.is_some() || (!result.dry_run && result.submit.is_some() && !has_pull_request(result))
}
