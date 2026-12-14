//! Matches what git would run for a repository: configured commands, hooks and configuration
//! includes, each reported at the tier it warrants.

mod grading;
mod hooks;
mod places;
mod surface;

use saw_utils::data_value::Value;
use saw_utils::patterns::PatternError;

pub use grading::{Grader, Judgement, Tier};
pub use places::{relative_to, shown};
pub use surface::{ConfiguredCommand, ExecSurface, GitExecView, Hook, Include, Runs};

use crate::matchers::base::build_any_payload_check;
use crate::matchers::content::Corroborators;
use crate::matchers::payload_command::font_tools_of;
use crate::matchers::{FilePath, MatchedFinding, Matcher, MatcherError, Target, finding_of};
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
pub fn shown_path(path: &str, root: &str, home: &str) -> String {
    let absolute = |path: &str| crate::matchers::symlink::normalised(path);
    relative_to(&absolute(path), &absolute(root)).unwrap_or_else(|| shown(path).replacen(&shown(home), "~", 1))
}

/// Write the evidence a finding carries for one judgement. Takes the judgement. Returns it.
fn evidence_of(judgement: &Judgement) -> String {
    match &judgement.value {
        Some(value) => format!("{} = {value}", judgement.subject),
        None => judgement.subject.clone(),
    }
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
            let mut finding = finding_of(signature, &FilePath::of_text(shown_path(&judgement.place, &view.root, &home)));
            let mut reason = judgement.reason.chars();
            let first: String = reason.next().map(|ch| ch.to_uppercase().collect()).unwrap_or_default();
            finding.description = format!("{} {first}{}.", signature.description(), reason.as_str());
            finding.evidence = Some(evidence_of(&judgement).into());
            finding.vector = Some(signature.category());
            finding.payload_paths = judgement.payload_files.iter().map(|path| shown_path(path, &view.root, &home)).collect();
            findings.push(MatchedFinding { finding, matched_text: None });
        }
        Ok(findings)
    }
}
