//! What a git hook prints about its scan of a repository: the line while it scans, the warning for
//! each verdict, and the lines for a scan it could not finish.

use saw_model::finding::{Confidence, Finding};
use saw_model::scan_report::ScanResult;
use saw_model::signature_words::SignatureWords;
use saw_ui::paint::paint;
use saw_ui::palette::{LINK, severity_colour};
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::safe_text::plain;

use crate::scan_output::words::what_it_is;

/// The name a hook's lines give saw.
pub const BRAND: &str = "StayAwakeBot";

/// What an operator must not do with a repository the hook warns about.
pub const AVOID: &str = "install its dependencies (`npm install` / `pip install` / `yarn` / `pnpm`), open it in your editor/IDE (auto-run tasks & extensions fire on open), start an AI coding assistant in it, or build or run it";

/// The most findings a warning names.
const MOST_FINDINGS_NAMED: usize = 5;

/// The most characters a finding's place shows.
const PLACE_LIMIT: usize = 300;

/// The most characters a problem shows.
const PROBLEM_LIMIT: usize = 300;

/// The repository a hook reports on: as shown, quoted for a shell, and whether its lines are coloured.
pub struct HookReport<'r> {
    pub shown: &'r str,
    pub quoted_root: &'r str,
    pub colour: bool,
}

/// What a hook's scan comes to: infected, not verified, or a finding to review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    Infected,
    NotVerified,
    ToReview,
}

impl HookReport<'_> {
    /// Give the line shown while the hook scans.
    pub fn scanning(&self) -> String {
        format!("{BRAND}: scanning {} for supply-chain worms\u{2026}", self.shown)
    }

    /// Give the lines saying a freshly cloned repository scanned clean.
    pub fn scanned_clean(&self) -> String {
        format!("{}\n", self.at("ok", &format!("\u{2713} {BRAND}: {} scanned clean.", self.shown)))
    }

    /// Give the lines saying the scan stopped at its time limit.
    pub fn not_fully_scanned(&self) -> String {
        format!("{}\n{}", self.at("warn", &format!("\u{26a0}  {BRAND}: {} was not fully scanned, so it is not known to be clean.", self.shown)), self.scan_it_yourself())
    }

    /// Give the line saying the scan did not finish.
    pub fn did_not_finish(&self) -> String {
        format!("{}\n", self.at("warn", &format!("\u{26a0}  {BRAND}: the scan did not finish, so this repository is not known to be clean. Run `saw scan` in this repository.")))
    }

    /// Give the lines saying the config the hooks scan with was not found, and how to name it again.
    pub fn config_not_found(&self, config: &str) -> String {
        let said = format!("\u{26a0}  {BRAND}: the config your hooks scan with was not found ({config}), so your allowlist and settings are not in use.");
        format!("{}\n   {} {}\n", self.at("warn", &said), self.at("dim", "Name it again:"), self.command("saw hook install -c <your config>"))
    }

    /// Give the lines saying the repository judged holds the config the hooks scan with, or a repository it is a submodule of does, and how to name another.
    pub fn config_inside_the_repository(&self, config: &str) -> String {
        let said = format!("\u{26a0}  {BRAND}: the config your hooks scan with is inside this repository or one it is a submodule of ({config}), so your allowlist and settings are not in use here.");
        format!("{}\n   {} {}\n", self.at("warn", &said), self.at("dim", "Name a copy kept elsewhere:"), self.command("saw hook install -c <your config>"))
    }

    /// Give the line naming the hooks brought up to date in the repository a hook runs in.
    pub fn brought_up_to_date(&self, hooks: &[String]) -> String {
        format!("{}\n", self.at("dim", &format!("{BRAND}: brought this repository's hooks up to date ({})", hooks.join(", "))))
    }

    /// Give the line naming the hooks that could not be brought up to date.
    pub fn not_brought_up_to_date(&self, hooks: &[String]) -> String {
        format!("{}\n", self.at("warn", &format!("{BRAND}: could not bring {} up to date here; run `saw hook repair`", hooks.join(", "))))
    }

    /// Give the line saying the repository's hooks could not be brought up to date, with the problem.
    pub fn hooks_not_brought_up_to_date(&self, problem: &str) -> String {
        let problem = plain(&SurrogateText::from(problem), PROBLEM_LIMIT);
        format!("{}\n", self.at("warn", &format!("{BRAND}: could not bring this repository's hooks up to date \u{2014} {problem}")))
    }

    /// Give what a scan's result comes to and its lines, naming the given findings of an infected
    /// result, or None for a result with nothing found.
    pub fn told(&self, result: &ScanResult, infected_named: &[Finding], words: &SignatureWords) -> Option<(Told, String)> {
        if result.infected() {
            return Some((Told::Infected, self.infected(infected_named, words)));
        }
        if result.has_error() {
            let line = self.at("warn", &format!("\u{26a0}  {BRAND}: {} could not be scanned, so it is not known to be clean.", self.shown));
            return Some((Told::NotVerified, format!("{line}\n{}", self.scan_it_yourself())));
        }
        let warned = if result.suspicious() {
            format!(
                "{}\n{}",
                self.at("warn", &format!("\u{26a0}  {BRAND}: {} \u{2014} {} suspicious signal(s). Until you've reviewed it, do NOT {AVOID}.", self.shown, result.findings.len())),
                self.named(&result.findings, words)
            )
        } else if result.residue() {
            format!("{}\n", self.at("warn", &format!("\u{26a0}  {BRAND}: {} \u{2014} nothing here runs, but it holds what the project would not carry.", self.shown)))
        } else {
            return None;
        };
        Some((Told::ToReview, format!("{warned}   {} {}\n", self.at("dim", "Review:"), self.command(&self.rescan()))))
    }

    /// Give the warning that freshly landed code is infected, naming the given findings.
    pub fn infected(&self, findings: &[Finding], words: &SignatureWords) -> String {
        let remediate = format!("{} {}", self.at("dim", "   \u{b7}   Remediate:"), self.command(&format!("saw fix --path {}", self.quoted_root)));
        self.infected_ending_in(findings, words, &remediate)
    }

    /// Give the same warning for a repository `saw fix` finds no way to, naming the given findings.
    pub fn infected_beyond_saw_fix(&self, findings: &[Finding], words: &SignatureWords) -> String {
        self.infected_ending_in(findings, words, "\n   `saw fix` does not reach this repository. Delete these files, then go back to a commit without them.")
    }

    fn infected_ending_in(&self, findings: &[Finding], words: &SignatureWords, ending: &str) -> String {
        let header = self.at("warn", &format!("\u{26a0}  {BRAND}: WORM DETECTED in freshly-landed code \u{2014} {}", self.shown));
        let avoid = self.at("warn", &format!("   Until it is cleaned, do NOT {AVOID}."));
        let inspect = format!("   {} {}{ending}", self.at("dim", "Inspect:"), self.command(&self.rescan()));
        format!("\n{header}\n{}{avoid}\n{inspect}\n\n", self.named(findings, words))
    }

    fn named(&self, findings: &[Finding], words: &SignatureWords) -> String {
        let mut ordered: Vec<&Finding> = findings.iter().collect();
        ordered.sort_by_key(|finding| finding.confidence != Confidence::Confirmed);
        let mut lines = String::new();
        for finding in ordered.iter().take(MOST_FINDINGS_NAMED) {
            let place = plain(&place_of(finding), PLACE_LIMIT);
            lines.push_str(&format!("     {} {}  \u{2014}  {place}\n", self.at("warn", "\u{2022}"), what_it_is(words, &finding.signature_id, &finding.category)));
        }
        if findings.len() > MOST_FINDINGS_NAMED {
            let left = findings.len() - MOST_FINDINGS_NAMED;
            lines.push_str(&format!("{}\n", self.at("dim", &format!("     \u{2022} \u{2026}and {left} more; `saw scan` lists them all."))));
        }
        lines
    }

    fn scan_it_yourself(&self) -> String {
        format!("   {} {}\n", self.at("dim", "Scan it yourself:"), self.command(&self.rescan()))
    }

    fn rescan(&self) -> String {
        format!("saw scan {}", self.quoted_root)
    }

    fn at(&self, level: &str, text: &str) -> String {
        let colour = match level {
            "ok" => severity_colour("ok"),
            "warn" => severity_colour("warning"),
            _ => severity_colour("info"),
        };
        paint(text, colour, self.colour)
    }

    fn command(&self, text: &str) -> String {
        paint(text, Some(LINK), self.colour)
    }
}

/// Name where a finding is: `path:line`, the path alone, or the commit for a finding that is one.
fn place_of(finding: &Finding) -> SurrogateText {
    let path = finding.path.as_str().unwrap_or_default();
    let is_a_commit = finding.commit_sha.as_deref().is_some_and(|commit| !commit.is_empty() && !path.is_empty() && commit.starts_with(path));
    let mut place = SurrogateTextBuilder::with_capacity(finding.path.view().points().count() + 12);
    if is_a_commit {
        place.push_str("commit ");
        place.push_view(finding.path.view());
        return place.finish();
    }
    place.push_view(finding.path.view());
    if let Some(line) = finding.line.filter(|line| *line != 0) {
        place.push_str(&format!(":{line}"));
    }
    place.finish()
}
