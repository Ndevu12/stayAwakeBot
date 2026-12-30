//! The check a merge's version of a file is held to: a known payload it carries that no earlier
//! version of that file carries and that no file its parents wrote holds.

use std::collections::BTreeSet;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use saw_git::merge::{HistoryError, ParentsWrote, PayloadCheck, Scope, Unread};
use crate::matchers::base::globs_ok;
use crate::matchers::content::{Corroborators, matching_signatures};
use saw_platform::deadline::Deadline;
use crate::matchers::npm_manifest::lifecycle_scripts;
use crate::signatures::Signature;
use crate::tool_names::file_is_named;

/// The signatures a version of a file is held to for a known payload: the confirmed content signatures, the install-script signatures graded confirmed, and the folders a scan leaves out.
pub struct PayloadSignatures<'a> {
    content: Vec<&'a Signature>,
    scripts: Vec<&'a Signature>,
    left_out: BTreeSet<String>,
}

/// The known-payload check of a merge's files.
pub struct MergePayloadCheck<'a> {
    held_to: PayloadSignatures<'a>,
    content: Vec<Pattern>,
    scripts: Vec<Pattern>,
    corroborators: &'a Corroborators,
}

/// The signatures a path's versions are held to: the content signatures its globs accept, and for a manifest the install-script signatures graded confirmed there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathScope {
    content: Vec<usize>,
    scripts: Option<Vec<usize>>,
}

fn confirmed(value: Option<&Value>) -> bool {
    value.and_then(Value::as_text) == Some("confirmed")
}

/// Tell whether a path names a `package.json`. Takes the path. Returns the answer.
fn a_manifest(path: &str) -> bool {
    file_is_named(path, "package.json")
}

/// Run a pattern over a command. Takes the pattern and the command. Returns the matched text, or
/// None, or why the search stopped.
fn matched_in(pattern: &Pattern, command: &SurrogateText) -> Result<Option<SurrogateText>, PatternError> {
    match command {
        SurrogateText::Text(text) => Ok(pattern.search(text)?.map(|found| SurrogateText::Text(found.as_str().to_string()))),
        SurrogateText::CodePoints(points) => {
            let found = pattern.run_code_points(points, 0, saw_utils::patterns::Anchor::Search)?;
            Ok(found.map(|found| SurrogateText::CodePoints(points[found.start..found.end].to_vec())))
        }
    }
}

impl<'a> PayloadSignatures<'a> {
    /// Choose the signatures from the database, or say why a signature's pattern cannot be read.
    pub fn new(signatures: impl IntoIterator<Item = &'a Signature>, left_out: &[String]) -> Result<PayloadSignatures<'a>, PatternError> {
        let mut content = Vec::new();
        let mut scripts = Vec::new();
        for signature in signatures.into_iter().filter(|signature| !signature.is_a_test()) {
            let matcher = signature.text("matcher");
            if matcher == Some("content") && confirmed(signature.get("confidence")) {
                if signature.pattern()?.is_some() {
                    content.push(signature);
                }
            } else if matcher == Some("npm-manifest")
                && (confirmed(signature.get("confidence")) || confirmed(signature.get("confidence_when_installed")))
                && signature.pattern()?.is_some()
            {
                scripts.push(signature);
            }
        }
        Ok(PayloadSignatures { content, scripts, left_out: left_out.iter().cloned().collect() })
    }

    /// Name the signatures a path's versions are held to, None for a path in a folder the scan leaves out.
    pub fn scope_of(&self, path: &str) -> Option<PathScope> {
        let folders: Vec<&str> = path.split('/').collect();
        if folders[..folders.len() - 1].iter().any(|folder| self.left_out.contains(*folder)) {
            return None;
        }
        let content = self.content.iter().enumerate().filter(|(_, signature)| globs_ok(path, signature)).map(|(at, _)| at).collect();
        let scripts = (!self.scripts.is_empty() && a_manifest(path))
            .then(|| self.scripts.iter().enumerate().filter(|(_, signature)| confirmed(signature.stated_at("confidence", path))).map(|(at, _)| at).collect());
        Some(PathScope { content, scripts })
    }

    /// List the signatures a path's versions are held to, content signatures first, None for a path in a folder the scan leaves out.
    pub fn at(&self, path: &str) -> Option<Vec<&'a Signature>> {
        let scope = self.scope_of(path)?;
        let scripts = scope.scripts.iter().flatten().map(|at| self.scripts[*at]);
        Some(scope.content.iter().map(|at| self.content[*at]).chain(scripts).collect())
    }
}

/// Compile the patterns of chosen signatures, in their order.
fn compiled(signatures: &[&Signature]) -> Result<Vec<Pattern>, PatternError> {
    signatures.iter().map(|signature| Pattern::ignoring_case(signature.pattern()?.unwrap_or_default())).collect()
}

impl<'a> MergePayloadCheck<'a> {
    /// Build the check from the signatures, the folders a scan leaves out and the corroborators.
    pub fn new(signatures: &'a [Signature], left_out: &[String], corroborators: &'a Corroborators) -> Result<MergePayloadCheck<'a>, PatternError> {
        let held_to = PayloadSignatures::new(signatures, left_out)?;
        let content = compiled(&held_to.content)?;
        let scripts = compiled(&held_to.scripts)?;
        Ok(MergePayloadCheck { held_to, content, scripts, corroborators })
    }

    /// The content signatures a scope holds, with their patterns.
    fn scoped(&self, scope: &PathScope) -> Vec<(&'a Signature, &Pattern)> {
        scope.content.iter().map(|at| (self.held_to.content[*at], &self.content[*at])).collect()
    }

    /// Find each install script of a manifest that a scope's script signatures match: the command, the signature and the matched text.
    fn scripts_run(&self, scope: &PathScope, path: &str, text: &str) -> Result<Vec<(SurrogateText, &'a Signature, SurrogateText)>, HistoryError> {
        let mut run = Vec::new();
        let Some(graded) = &scope.scripts else { return Ok(run) };
        for (_, command) in lifecycle_scripts(text).map_err(|_| Unread(path.to_string()))? {
            for (signature, pattern) in graded.iter().map(|at| (self.held_to.scripts[*at], &self.scripts[*at])) {
                if let Some(matched) = matched_in(pattern, &command)? {
                    run.push((command.clone(), signature, matched));
                }
            }
        }
        Ok(run)
    }

    /// Tell whether the text a signature matched was written elsewhere, in a file of the kind the signature
    /// reads: not when what was written elsewhere could not be read in full.
    fn written_by(written_elsewhere: &dyn Fn(&SurrogateText, Scope<'_>, &str) -> Result<bool, Unread>, matched: &SurrogateText, scope: Scope<'_>, key: &str) -> bool {
        let blank = matched.code_points().iter().all(|point| char::from_u32(*point).is_some_and(is_space));
        !blank && written_elsewhere(matched, scope, key).unwrap_or(false)
    }

    /// Name the known payload a version of a file holds that no earlier version holds and that was not written elsewhere.
    fn judge(
        &self,
        path: &str,
        merged: &str,
        earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>,
        written_elsewhere: &dyn Fn(&SurrogateText, Scope<'_>, &str) -> Result<bool, Unread>,
    ) -> Result<Option<Signature>, HistoryError> {
        let Some(scope) = self.held_to.scope_of(path) else { return Ok(None) };
        let scoped = self.scoped(&scope);
        let carried = matching_signatures(merged, &scoped, self.corroborators, Deadline::none())?;
        let run = self.scripts_run(&scope, path, merged)?;
        if carried.is_empty() && run.is_empty() {
            return Ok(None);
        }
        let before = earlier()?;
        let mut held_before: BTreeSet<String> = BTreeSet::new();
        for text in &before {
            held_before.extend(matching_signatures(text, &scoped, self.corroborators, Deadline::none())?.into_iter().map(|(signature, _)| signature.id()));
        }
        for (signature, found) in &carried {
            let accepts = |relative: &str| globs_ok(relative, signature);
            let scope: Scope<'_> = if signature.get("file_globs").is_some_and(Value::is_truthy) { Some(&accepts) } else { None };
            let matched = SurrogateText::Text(found.as_str().to_string());
            if !held_before.contains(&signature.id()) && !Self::written_by(written_elsewhere, &matched, scope, &signature.id()) {
                return Ok(Some((*signature).clone()));
            }
        }
        let mut ran_before: Vec<Vec<u32>> = Vec::new();
        if !run.is_empty() {
            for text in &before {
                for (_, command) in lifecycle_scripts(text).map_err(|_| Unread(path.to_string()))? {
                    ran_before.push(command.code_points());
                }
            }
        }
        for (command, signature, matched) in &run {
            if !ran_before.contains(&command.code_points()) && !Self::written_by(written_elsewhere, matched, Some(&a_manifest), "package.json") {
                return Ok(Some((*signature).clone()));
            }
        }
        Ok(None)
    }
}

impl PayloadCheck for MergePayloadCheck<'_> {
    type Payload = Signature;

    fn check(
        &self,
        path: &str,
        merged: &str,
        earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>,
        parents: &ParentsWrote<'_>,
    ) -> Result<Option<Signature>, HistoryError> {
        self.judge(path, merged, earlier, &|matched, scope, key| parents.holds(matched, scope, key))
    }
}
