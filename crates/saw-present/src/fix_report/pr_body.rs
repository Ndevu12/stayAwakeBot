//! The body of `saw fix`'s pull request: what it changed, what still needs a person, and the
//! flagged dependencies, every untrusted field in a code span.

use saw_model::finding::Finding;
use saw_model::fix_report::submit_result::{AppliedChange, ReviewItem};
use saw_model::scan_report::dependency_actions::{WHAT_THEY_CHANGE_MARKDOWN, dependency_actions, markdown_lines};
use saw_ui::icons::{CRITICAL, WARNING};
use saw_utils::safe_text::{self, PLAIN_LIMIT};

use super::issue_body::left_out_line;
use super::safe::{code, finding_location, location};

/// The most packages listed under each dependency heading.
pub const ACTION_LIMIT: usize = 50;
/// The most changes the body lists.
const CHANGES_SHOWN: usize = 200;
/// The most findings each review section lists.
const FINDINGS_SHOWN: usize = 50;

/// Name the flagged dependencies and the commands that remove them.
pub fn dependency_action_lines(findings: &[Finding], advisories: &[Finding]) -> Vec<String> {
    let actions = dependency_actions(findings.iter().chain(advisories));
    if actions.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = ["", "## Compromised dependencies", "", "This branch does not change your declared dependencies.", "", "```sh"].map(String::from).into();
    let groups = [("known-malicious — remove and replace these", &actions.malicious), ("affected by an advisory — move off these", &actions.vulnerable)];
    for (title, group) in groups {
        if !group.is_empty() {
            lines.push(format!("# {title}"));
            lines.extend(markdown_lines(group, ACTION_LIMIT));
            lines.push(String::new());
        }
    }
    lines.extend(["```".into(), String::new(), WHAT_THEY_CHANGE_MARKDOWN.into()]);
    lines
}

/// Write one review item with an unticked box.
fn review_box(item: &ReviewItem) -> String {
    format!(
        "- [ ] {} — {} ({}): {}",
        code(&location(&item.path, item.line), PLAIN_LIMIT),
        code(&item.signature_id, PLAIN_LIMIT),
        code(&item.reason, 40),
        code(&item.action, PLAIN_LIMIT)
    )
}

/// What the pull request carries besides its changes.
pub struct PrBodyParts<'p> {
    pub computed: &'p [ReviewItem],
    pub suspicious: &'p [Finding],
    pub manual: &'p [ReviewItem],
    pub findings: &'p [Finding],
    pub advisories: &'p [Finding],
    pub base: &'p str,
    /// The names of the folders the scan left out.
    pub left_out: &'p [String],
}

/// Render the pull request's body, a fix with computed strips or confirmed findings left is called
/// partial throughout.
pub fn pr_body(slug: &str, changes: &[AppliedChange], parts: &PrBodyParts<'_>) -> String {
    let partial = !parts.manual.is_empty() || !parts.computed.is_empty();
    let slug_code = code(slug, PLAIN_LIMIT);
    let mut lines = vec![if partial {
        format!("**{WARNING} PARTIAL remediation for {slug_code}** by StayAwakeBot Security Sentinel — this branch applies what is provably safe but is **NOT a clean tree** (see below).")
    } else {
        format!("Automated worm remediation for {slug_code} by StayAwakeBot Security Sentinel.")
    }];
    lines.extend(dependency_action_lines(parts.findings, parts.advisories));
    lines.extend(["", "## Changes applied", ""].map(String::from));
    for change in changes.iter().take(CHANGES_SHOWN) {
        lines.push(format!("- {} — {}", code(&change.action, 40), code(&change.path, PLAIN_LIMIT)));
    }
    if changes.len() > CHANGES_SHOWN {
        lines.push(format!("- …and {} more", changes.len() - CHANGES_SHOWN));
    }
    if changes.is_empty() {
        lines.push("- (none)".into());
    }
    if !parts.computed.is_empty() {
        lines.extend([String::new(), format!("## {WARNING} Computed strip applied — REVIEW the kept code before merging"), String::new()]);
        lines.push(format!("**{} finding(s) were fixed by a saw-computed payload-only strip** (a SEPARATE commit on this branch). saw cut the payload after the concealment seam and kept every other byte; the kept code carries no payload or detectable exec sink. But saw could NOT git-corroborate the result (no clean committed version to compare against), so this is **not a trusted auto-fix** — read the diff for each and confirm the kept code is untampered before merging. The gate stays red until you do:", parts.computed.len()));
        lines.push(String::new());
        lines.extend(parts.computed.iter().take(FINDINGS_SHOWN).map(review_box));
    }
    if !parts.manual.is_empty() {
        lines.extend([String::new(), format!("## {CRITICAL} Still infected — confirmed indicators NOT auto-fixed (manual action required)"), String::new()]);
        lines.push(format!("**{} confirmed finding(s) could not be safely auto-remediated and remain in this tree.** Do NOT merge this as a completed fix — the security gate stays red. Resolve each, then re-run `saw fix --pr`:", parts.manual.len()));
        lines.push(String::new());
        lines.extend(parts.manual.iter().take(FINDINGS_SHOWN).map(review_box));
    }
    if !parts.suspicious.is_empty() {
        lines.extend([String::new(), format!("## {WARNING} Still needs review (not auto-fixed)"), String::new()]);
        lines.push("These are *suspicious* (heuristic) matches — possibly a legitimate inlined asset/minified file, possibly a payload the confirmed signatures didn't name. Review each; allowlist if legitimate, or remove if not.".into());
        lines.push(String::new());
        for finding in parts.suspicious.iter().take(FINDINGS_SHOWN) {
            lines.push(format!("- {} — {}", code(&finding.signature_id, PLAIN_LIMIT), safe_text::code(&finding_location(finding), PLAIN_LIMIT)));
        }
        if parts.suspicious.len() > FINDINGS_SHOWN {
            lines.extend([String::new(), left_out_line(parts.suspicious.len() - FINDINGS_SHOWN)]);
        }
    }
    let target = if parts.base.is_empty() { "the base branch".to_string() } else { code(parts.base, PLAIN_LIMIT) };
    if !parts.left_out.is_empty() {
        let named: Vec<String> = parts.left_out.iter().map(|name| code(name, PLAIN_LIMIT)).collect();
        lines.extend([String::new(), format!("**Not scanned:** `exclude_dirs` leaves out these folders, so {target} is not called clean: {}.", named.join(", "))]);
    }
    let removes = if parts.manual.is_empty() { "removes it" } else { "removes only some of the files with it" };
    lines.extend([
        String::new(),
        format!("This {removes} from {target}. Earlier commits still store it; `saw scan --history` lists them."),
        String::new(),
        "Evil-merge findings (if any) are reported separately and need a manual history rewrite.".into(),
        String::new(),
        "_Review and merge if correct. This is a single rolling PR — re-runs update it rather than opening duplicates._".into(),
    ]);
    lines.join("\n")
}
