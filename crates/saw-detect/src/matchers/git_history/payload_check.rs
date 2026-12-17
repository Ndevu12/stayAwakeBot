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

/// The known-payload check of a merge's files.
pub struct MergePayloadCheck<'a> {
    content: Vec<(&'a Signature, Pattern)>,
    scripts: Vec<(&'a Signature, Pattern)>,
    left_out: BTreeSet<String>,
    corroborators: &'a Corroborators,
}

fn confirmed(value: Option<&Value>) -> bool {
    value.and_then(Value::as_text) == Some("confirmed")
}

/// Tell whether a path names a `package.json`. Takes the path. Returns the answer.
fn a_manifest(path: &str) -> bool {
    path.rsplit('/').next() == Some("package.json")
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

impl<'a> MergePayloadCheck<'a> {
    /// Build the check. Takes the signatures, the folders a scan leaves out and the corroborators.
    /// Returns the check, or why a pattern does not compile.
    pub fn new(signatures: &'a [Signature], left_out: &[String], corroborators: &'a Corroborators) -> Result<MergePayloadCheck<'a>, PatternError> {
        let mut content = Vec::new();
        let mut scripts = Vec::new();
        for signature in signatures {
            let matcher = signature.text("matcher");
            if matcher == Some("content") && confirmed(signature.get("confidence")) {
                if let Some(pattern) = signature.pattern()? {
                    content.push((signature, Pattern::ignoring_case(pattern)?));
                }
            } else if matcher == Some("npm-manifest")
                && (confirmed(signature.get("confidence")) || confirmed(signature.get("confidence_when_installed")))
                && let Some(pattern) = signature.pattern()?
            {
                scripts.push((signature, Pattern::ignoring_case(pattern)?));
            }
        }
        Ok(MergePayloadCheck { content, scripts, left_out: left_out.iter().cloned().collect(), corroborators })
    }

    /// Tell whether the text a signature matched was written elsewhere, in a file of the kind the signature reads.
    fn written_by(written_elsewhere: &dyn Fn(&SurrogateText, Scope<'_>, &str) -> Result<bool, Unread>, matched: &SurrogateText, scope: Scope<'_>, key: &str) -> Result<bool, Unread> {
        let blank = matched.code_points().iter().all(|point| char::from_u32(*point).is_some_and(is_space));
        Ok(!blank && written_elsewhere(matched, scope, key)?)
    }

    /// Name the known payload a commit wrote into a file that its parent's version, if any, did not hold.
    pub fn payload_written(&self, path: &str, written: &str, before: Option<&str>) -> Result<Option<Signature>, HistoryError> {
        let mut earlier = || Ok(before.map(String::from).into_iter().collect());
        self.judge(path, written, &mut earlier, &|_, _, _| Ok(false))
    }

    /// Name the known payload a version of a file holds that no earlier version holds and that was not written elsewhere.
    fn judge(
        &self,
        path: &str,
        merged: &str,
        earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>,
        written_elsewhere: &dyn Fn(&SurrogateText, Scope<'_>, &str) -> Result<bool, Unread>,
    ) -> Result<Option<Signature>, HistoryError> {
        let folders: Vec<&str> = path.split('/').collect();
        if folders[..folders.len() - 1].iter().any(|folder| self.left_out.contains(*folder)) {
            return Ok(None);
        }
        let scoped: Vec<(&Signature, &Pattern)> =
            self.content.iter().filter(|(signature, _)| globs_ok(path, signature)).map(|(signature, pattern)| (*signature, pattern)).collect();
        let carried = matching_signatures(merged, &scoped, self.corroborators, Deadline::none())?;
        let mut run: Vec<(SurrogateText, &Signature, SurrogateText)> = Vec::new();
        if !self.scripts.is_empty() && a_manifest(path) {
            let graded: Vec<&(&Signature, Pattern)> = self.scripts.iter().filter(|(signature, _)| confirmed(signature.stated_at("confidence", path))).collect();
            for (_, command) in lifecycle_scripts(merged).map_err(|_| Unread(path.to_string()))? {
                for (signature, pattern) in &graded {
                    if let Some(matched) = matched_in(pattern, &command)? {
                        run.push((command.clone(), signature, matched));
                    }
                }
            }
        }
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
            if !held_before.contains(&signature.id()) && !Self::written_by(written_elsewhere, &matched, scope, &signature.id())? {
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
            if !ran_before.contains(&command.code_points()) && !Self::written_by(written_elsewhere, matched, Some(&a_manifest), "package.json")? {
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
