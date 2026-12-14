//! Matches what git would run for a repository: configured commands, hooks and configuration
//! includes, each reported at the tier it warrants.

mod grading;
mod hooks;
mod places;
mod surface;

use std::path::Path;

use saw_platform::files::python_paths::normpath;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::patterns::PatternError;

pub use grading::{Grader, Judgement, Tier};
pub use places::{relative_to, shown, shown_text};
pub use surface::{ConfiguredCommand, ExecSurface, GitExecView, Hook, Include, Runs};

use crate::matchers::base::build_any_payload_check;
use crate::matchers::content::Corroborators;
use crate::matchers::payload_command::font_tools_of;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::obfuscation::AnalyzeFile;
use crate::signatures::Signature;

/// The checks that tell saw's own hook scripts.
pub struct SawsOwnHooks {
    /// Tells whether a script carries the header line of a hook saw installs, or why the search stopped.
    pub claims_to_be_saws: Box<dyn Fn(&str) -> Result<bool, PatternError> + Send + Sync>,
    /// Tells whether a script is exactly a hook saw installs, or why the search stopped.
    pub is_exactly_saws: Box<dyn Fn(&str) -> Result<bool, PatternError> + Send + Sync>,
}

/// The matcher of what git runs for a repository.
pub struct GitExecSurfaceMatcher {
    corroborators: Corroborators,
    all_signatures: Vec<Signature>,
    saws_own_hooks: SawsOwnHooks,
    analyze: AnalyzeFile,
}

impl GitExecSurfaceMatcher {
    /// Build the matcher. Takes the corroborators the payload check carries, every signature of the
    /// database, the checks that tell saw's own hooks and the packed-code analysis. Returns the
    /// matcher.
    pub fn new(corroborators: Corroborators, all_signatures: Vec<Signature>, saws_own_hooks: SawsOwnHooks, analyze: AnalyzeFile) -> GitExecSurfaceMatcher {
        GitExecSurfaceMatcher { corroborators, all_signatures, saws_own_hooks, analyze }
    }
}

/// Name the signature that reports a tier. Takes the tier. Returns its id.
fn signature_of(tier: Tier) -> &'static str {
    match tier {
        Tier::Confirmed => "git-exec-payload",
        Tier::Heuristic => "git-exec-suspicious",
        Tier::Informational => "git-exec-runs",
    }
}

/// Write a path the way a finding names it. Takes the path, the scanned folder and the home folder.
/// Returns it relative to the folder, else with the home folder written as `~`.
pub fn shown_path(path: &Path, root: &Path, home: &Path) -> SurrogateText {
    relative_to(&normpath(path), &normpath(root)).unwrap_or_else(|| first_replaced(&shown_text(path).code_points(), &shown_text(home).code_points(), '~'))
}

/// Replace the first place a run of text appears in a text, as `str.replace` with a count of one
/// does. Takes the text, the run and the character it becomes. Returns the text, every code point
/// kept.
fn first_replaced(text: &[u32], run: &[u32], with: char) -> SurrogateText {
    let at = if run.is_empty() { Some(0) } else { text.windows(run.len()).position(|window| window == run) };
    let Some(at) = at else { return SurrogateText::from_code_points(text.to_vec()) };
    let mut replaced = text[..at].to_vec();
    replaced.push(u32::from(with));
    replaced.extend_from_slice(&text[at + run.len()..]);
    SurrogateText::from_code_points(replaced)
}

/// Write the evidence a finding carries for one judgement. Takes the judgement. Returns it.
fn evidence_of(judgement: &Judgement) -> SurrogateText {
    let mut evidence = SurrogateTextBuilder::default();
    evidence.push_str(&judgement.subject);
    if let Some(value) = &judgement.value {
        evidence.push_str(" = ");
        evidence.push_view(value.view());
    }
    evidence.finish()
}

impl Matcher for GitExecSurfaceMatcher {
    fn handles(&self) -> &'static str {
        "git-exec-surface"
    }

    fn partitionable(&self) -> bool {
        false
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        if signatures.is_empty() {
            return Ok(Vec::new());
        }
        let Some(view) = target.git_exec_surface() else { return Ok(Vec::new()) };
        for why in &view.surface.unexamined {
            target.record_unread(format!("git configuration {why}"));
        }
        let every = if self.all_signatures.is_empty() { signatures } else { &self.all_signatures };
        let content: Vec<Signature> = every
            .iter()
            .filter(|signature| signature.text("matcher") == Some("content") && !signature.get("only_in_its_own_files").is_some_and(Value::is_truthy))
            .cloned()
            .collect();
        let payload_check = build_any_payload_check(&content, false)?;
        let font_tools = font_tools_of(every);
        let grader = Grader {
            surface: &view.surface,
            disk: view.disk,
            payload_check: (&payload_check, &self.corroborators),
            max_bytes: view.max_file_bytes,
            font_tools: &font_tools,
            saws_own_hooks: &self.saws_own_hooks,
            analyze: &self.analyze,
        };
        let mut judgements = Vec::new();
        for command in &view.surface.commands {
            judgements.extend(grader.command(command)?);
        }
        for hook in &view.surface.hooks {
            judgements.extend(grader.hook(hook)?);
        }
        judgements.extend(grader.includes());
        let home = view.disk.home();
        let mut findings = Vec::new();
        for judgement in judgements {
            let Some(signature) = signatures.iter().rev().find(|signature| signature.id() == signature_of(judgement.tier)) else { continue };
            let mut finding = finding_of(signature, "");
            finding.path = shown_path(&judgement.place, &view.root, &home);
            let mut reason = judgement.reason.chars();
            let first: String = reason.next().map(|ch| ch.to_uppercase().collect()).unwrap_or_default();
            finding.description = format!("{} {first}{}.", signature.description(), reason.as_str());
            finding.evidence = Some(evidence_of(&judgement));
            finding.vector = Some(signature.category());
            finding.payload_paths = judgement.payload_files.iter().map(|path| shown_path(path, &view.root, &home)).collect();
            findings.push(MatchedFinding { finding, matched_text: None });
        }
        Ok(findings)
    }
}
