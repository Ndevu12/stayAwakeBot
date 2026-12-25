//! The verdict of a fix prepared on a local branch, with or without a GitHub origin to open a pull request against.

use std::collections::BTreeSet;
use std::path::Path;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::build_parts::{BuiltFix, CheckoutSeen, Stopped};
use super::verdict::{BaseFix, BaseState, FixVerdict};
use crate::remediation::{Manual, Suggested};

const PARTIAL_MARK: &str = "  [PARTIAL — manual review required]";

/// Writes the review lists a fix leaves on the terminal stream.
pub trait ReviewText {
    /// The confirmed findings with no safe fix.
    fn manual(&self, manual: &[Manual]) -> String;
    /// The computed strips that need review before merge.
    fn computed(&self, computed: &[Suggested]) -> String;
    /// The heuristic findings disclosed, never touched.
    fn suspicious(&self, suspicious: &[Finding]) -> String;
}

/// Where a prepared fix goes: it stays local, or the repository has no GitHub origin to open a pull request on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Local,
    NoOrigin,
}

/// The verdict on one repository's prepared fix, or on why none was prepared.
pub fn prepared_verdict(label: &str, repo: &Path, built: Result<BuiltFix, Stopped>, text: &dyn ReviewText, destination: Destination) -> FixVerdict {
    let fix = match built {
        Ok(fix) => fix,
        Err(stop) => return verdict(label, BaseFix { base: stop.base.clone(), ..BaseFix::new(stop.state, &format!("{label}: {}", stop.text)) }, &stop.checkout, Vec::new(), text),
    };
    let published = destination == Destination::NoOrigin;
    let left = left(&fix, text);
    if fix.changed_nothing() {
        let summary = if fix.manual.is_empty() {
            suspicious_only(label, &fix, text)
        } else {
            let tail = if published { " (no GitHub origin — cannot file an issue)" } else { "" };
            format!(
                "{label}: ABORTED — nothing auto-fixable; {} confirmed finding(s) need manual review{tail}{}{}",
                fix.manual.len(),
                text.manual(&fix.manual),
                text.suspicious(&fix.suspicious)
            )
        };
        let state = if fix.manual.is_empty() { BaseState::SuspiciousOnly } else { BaseState::Manual };
        let base_fix = BaseFix { base: fix.base.clone(), published, blocked_by: blocked_by(&fix.manual), ..BaseFix::new(state, &summary) };
        return verdict(label, base_fix, &fix.checkout, left, text);
    }
    let summary = match destination {
        Destination::NoOrigin => format!(
            "{label}: no GitHub origin — prepared on '{}'; add a remote and push to open a PR{}{}{}{}{}",
            fix.branch,
            if fix.partial() { PARTIAL_MARK } else { "" },
            signing_note(&fix),
            text.computed(&fix.computed),
            text.manual(&fix.manual),
            text.suspicious(&fix.suspicious)
        ),
        Destination::Local if fix.partial() => {
            let mut need = Vec::new();
            if !fix.computed.is_empty() {
                need.push(format!("{} computed strip(s) need review before merge", fix.computed.len()));
            }
            if !fix.manual.is_empty() {
                need.push(format!("{} confirmed finding(s) still need manual review", fix.manual.len()));
            }
            format!(
                "{label}: PARTIAL — prepared {} change(s) on '{}', but {} (`git -C {} diff {}...{}`){}{}{}{}",
                fix.applied.len() + fix.computed.len(),
                fix.branch,
                need.join(" and "),
                repo.display(),
                fix.base,
                fix.branch,
                signing_note(&fix),
                text.computed(&fix.computed),
                text.manual(&fix.manual),
                text.suspicious(&fix.suspicious)
            )
        }
        Destination::Local => format!(
            "{label}: prepared {} change(s) on '{}' — review `git -C {} diff {}...{}`, then `saw fix --pr` to open a PR{}{}",
            fix.applied.len(),
            fix.branch,
            repo.display(),
            fix.base,
            fix.branch,
            signing_note(&fix),
            text.suspicious(&fix.suspicious)
        ),
    };
    let state = if fix.partial() { BaseState::Partial } else { BaseState::Prepared };
    let base_fix = BaseFix { base: fix.base.clone(), branch: fix.branch.clone(), published, still_infected: still_infected(&fix), ..BaseFix::new(state, &summary) };
    verdict(label, base_fix, &fix.checkout, left, text)
}

/// List the files with a confirmed finding a fix leaves on its branch.
pub(super) fn still_infected(fix: &BuiltFix) -> Vec<SurrogateText> {
    fix.manual.iter().map(|manual| manual.path.clone()).collect()
}

/// The verdict on one repository, the suspicious findings only its checkout has listed with it.
pub(super) fn verdict(label: &str, base_fix: BaseFix, seen: &CheckoutSeen, review: Vec<String>, text: &dyn ReviewText) -> FixVerdict {
    let mut verdict = FixVerdict::new(label, BaseFix { left_out: seen.left_out.clone(), ..base_fix }, seen.state);
    verdict.history = seen.history.clone();
    verdict.checkout_detail = seen.detail.clone();
    verdict.checkout_detail.suspicious.listed = text.suspicious(&seen.suspicious);
    verdict.arrivals = seen.arrivals.clone();
    verdict.kept_packages = seen.kept_packages.clone();
    verdict.removed = seen.removed.clone();
    verdict.preserved = seen.preserved.clone().unwrap_or_default();
    verdict.review = review;
    verdict
}

pub(super) fn suspicious_only(label: &str, fix: &BuiltFix, text: &dyn ReviewText) -> String {
    let count = fix.suspicious.len();
    let plural = if count == 1 { "" } else { "s" };
    format!(
        "{label}: {count} suspicious (heuristic) finding{plural} — not auto-remediable; review with `saw scan` (not asserted as malware){}",
        text.suspicious(&fix.suspicious)
    )
}

/// The review lines a prepared fix already shows, each non-empty line trimmed.
pub(super) fn left(fix: &BuiltFix, text: &dyn ReviewText) -> Vec<String> {
    let parts = [text.computed(&fix.computed), text.manual(&fix.manual), text.suspicious(&fix.suspicious)];
    let joined: Vec<String> = parts.into_iter().filter(|part| !part.is_empty()).collect();
    each_line(&joined.join("\n"))
}

/// Each line of a review list that is not empty, trimmed.
pub(super) fn each_line(listed: &str) -> Vec<String> {
    listed.lines().map(str::trim).filter(|line| !line.is_empty()).map(str::to_string).collect()
}

/// Name the kinds of confirmed finding left for a person: `file`, and `history` for a forged merge.
pub(super) fn blocked_by(manual: &[Manual]) -> Vec<String> {
    let kinds: BTreeSet<&str> = manual.iter().map(|item| if item.reason == "evil-merge" { "history" } else { "file" }).collect();
    kinds.into_iter().map(str::to_string).collect()
}

pub(super) fn signing_note(fix: &BuiltFix) -> String {
    if fix.signed {
        return String::new();
    }
    format!(
        "\n    ⚠ the fix commit on '{}' is UNSIGNED (commit signing failed in the worktree); if this repo enforces signed commits, re-sign it before pushing/merging.",
        fix.branch
    )
}
