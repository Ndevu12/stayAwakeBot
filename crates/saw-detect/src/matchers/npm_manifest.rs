//! Matches signature patterns over the scripts a `package.json` declares.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::JsonError;
use saw_utils::jsonc::{line_of_entry, load_jsonc, object_spans};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use saw_utils::patterns::{Pattern, PatternError};
use crate::signatures::{Signature, severity_of};

/// The scripts npm runs when a package is installed, in the order it runs them.
pub const NPM_LIFECYCLE_KEYS: [&str; 10] =
    ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "predependencies", "dependencies", "postdependencies"];

/// Return what a signature states for a finding at a path. Takes the signature, the field and the
/// relative path. Returns its `<field>_when_installed` value for a path inside a `node_modules`
/// folder when it states one, else the field's own value.
pub fn stated_at<'s>(signature: &'s Signature, field: &str, path: &str) -> Option<&'s Value> {
    let installed = format!("{field}_when_installed");
    let folders: Vec<&str> = path.split('/').collect();
    if let Some(value) = signature.get(&installed)
        && folders[..folders.len() - 1].contains(&"node_modules")
    {
        return Some(value);
    }
    signature.get(field)
}

/// List the scripts a `package.json` declares. Takes its text. Returns `(key, command)` pairs in
/// file order, lone surrogates kept, none when it holds no scripts, or the error main raises
/// reading it.
pub fn all_scripts(text: &str) -> Result<Vec<(SurrogateText, SurrogateText)>, JsonError> {
    let Some(Value::Map(scripts)) = load_jsonc(text)?.and_then(|document| document.get("scripts")) else { return Ok(Vec::new()) };
    Ok(scripts.iter().filter_map(|(key, value)| Some((key.to_surrogate_text()?, value.to_surrogate_text()?))).collect())
}

/// List the install-time scripts a `package.json` runs. Takes its text. Returns `(key, command)`
/// pairs in lifecycle order, lone surrogates kept, none when it holds no scripts, or the error main
/// raises reading it.
pub fn lifecycle_scripts(text: &str) -> Result<Vec<(String, SurrogateText)>, JsonError> {
    let Some(Value::Map(scripts)) = load_jsonc(text)?.and_then(|document| document.get("scripts")) else { return Ok(Vec::new()) };
    Ok(NPM_LIFECYCLE_KEYS
        .iter()
        .filter_map(|key| {
            let (_, value) = scripts.iter().find(|(name, _)| name.as_text() == Some(key))?;
            Some((key.to_string(), value.to_surrogate_text()?))
        })
        .collect())
}

/// Tell whether a pattern matches a script's command. Takes the pattern and the command. Returns the
/// answer, or why the search stopped.
fn command_matches(pattern: &Pattern, command: &SurrogateText) -> Result<bool, PatternError> {
    match command {
        SurrogateText::Text(text) => pattern.is_match(text),
        SurrogateText::CodePoints(points) => pattern.is_match_code_points(points),
    }
}

/// The matcher of `package.json` scripts.
pub struct NpmManifestMatcher;

impl Matcher for NpmManifestMatcher {
    fn handles(&self) -> &'static str {
        "npm-manifest"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let mut lifecycle = Vec::new();
        let mut run = Vec::new();
        for signature in signatures {
            let Some(pattern) = signature.non_empty_text("pattern") else { continue };
            let compiled = (signature, Pattern::ignoring_case(pattern)?);
            if signature.text("scripts") == Some("run") { run.push(compiled) } else { lifecycle.push(compiled) }
        }
        let mut findings = Vec::new();
        for path in target.files() {
            if path.rsplit('/').next() != Some("package.json") {
                continue;
            }
            let text = target.read_text(&path).unwrap_or_default();
            let span = object_spans(&text, "scripts").first().copied();
            let scripts = all_scripts(&text).map_err(|error| MatcherError::Unreadable { path: path.clone(), error })?;
            for (key, command) in scripts {
                let lifecycle_key = key.as_str().is_some_and(|key| NPM_LIFECYCLE_KEYS.contains(&key));
                let applicable: Vec<&(&Signature, Pattern)> = lifecycle.iter().filter(|_| lifecycle_key).chain(run.iter()).collect();
                if applicable.is_empty() {
                    continue;
                }
                let line = line_of_entry(&text, &key, &command, span);
                for (signature, pattern) in applicable {
                    if command_matches(pattern, &command)? {
                        let mut finding = finding_of(signature, &path);
                        finding.severity = severity_of(stated_at(signature, "severity", &path));
                        finding.line = line;
                        let shown: String = command.with_surrogates_replaced().chars().take(80).collect();
                        finding.evidence = Some(format!("{}: {shown}", key.with_surrogates_replaced()));
                        finding.vector = Some(signature.category());
                        findings.push(MatchedFinding { finding, matched_text: None });
                    }
                }
            }
        }
        Ok(findings)
    }
}
