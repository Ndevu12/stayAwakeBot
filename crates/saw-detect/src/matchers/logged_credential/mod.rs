//! Matches a log call in application code whose argument is a credential-named value, the log
//! calls of each language stated as data.

mod arguments;
mod names;

use std::collections::BTreeSet;

use saw_utils::data_value::Value;
use saw_utils::patterns::{Pattern, PatternError};

use arguments::call_arguments;
use names::CredentialNames;

use crate::matchers::base::{in_folder_named, name_matches};
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

const NAME_LIMIT: usize = 80;

/// The log calls of one language: the file extensions it is written in, and where a call opens.
struct LogCall {
    extensions: Vec<String>,
    opens: Pattern,
}

/// The matcher of log calls that write a credential-named value.
pub struct LoggedCredentialMatcher;

impl Matcher for LoggedCredentialMatcher {
    fn handles(&self) -> &'static str {
        "logged-credential"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let mut findings = Vec::new();
        for signature in signatures {
            let (names, calls) = (CredentialNames::of(signature)?, log_calls(signature)?);
            let (skip_folders, skip_file_globs) = (signature.text_list("skip_folders")?, signature.text_list("skip_file_globs")?);
            for path in target.files() {
                target.deadline().stop_if_passed();
                let shown = path.shown();
                let extension = shown.rsplit_once('.').map(|(_, extension)| extension.to_lowercase()).unwrap_or_default();
                let opening: Vec<&Pattern> = calls.iter().filter(|call| call.extensions.contains(&extension)).map(|call| &call.opens).collect();
                let base = shown.rsplit('/').next().unwrap_or(shown);
                if opening.is_empty() || in_folder_named(shown, &skip_folders) || skip_file_globs.iter().any(|glob| name_matches(base, glob)) {
                    continue;
                }
                let Some(text) = target.read_text(&path).filter(|text| !text.contains('\0')) else { continue };
                let mut reported = BTreeSet::new();
                for opens in opening {
                    for found in opens.find_all(&text)? {
                        let Some(written) = call_arguments(&text, found.end()).iter().find_map(|argument| names.credential_in(argument)) else { continue };
                        if !reported.insert(found.start()) {
                            continue;
                        }
                        let line = text[..found.start()].matches('\n').count() + 1;
                        let written: String = written.chars().take(NAME_LIMIT).collect();
                        let mut finding = finding_of(signature, &path);
                        finding.line = Some(line as u64);
                        finding.evidence = Some(path.exact_followed_by(&format!(":{line} — a log call writes {written} (value never shown)")));
                        finding.vector = Some(signature.category());
                        finding.composed_evidence = true;
                        findings.push(MatchedFinding { finding, matched_text: None });
                    }
                }
            }
        }
        Ok(findings)
    }
}

/// Gives the log calls a signature states, or the error for data that is malformed.
fn log_calls(signature: &Signature) -> Result<Vec<LogCall>, PatternError> {
    let malformed = || PatternError::Invalid(format!("the log_calls of {} are malformed", signature.id()));
    let Some(Value::List(entries)) = signature.get("log_calls") else { return Err(malformed()) };
    let mut calls = Vec::new();
    for entry in entries.iter() {
        let (extensions, opens) = (entry.get("extensions"), entry.get("opens"));
        let (Some(Value::List(extensions)), Some(opens)) = (extensions, opens.as_ref().and_then(Value::as_text)) else { return Err(malformed()) };
        let extensions = extensions.iter().map(|extension| extension.as_text().map(str::to_lowercase).ok_or_else(malformed)).collect::<Result<_, _>>()?;
        calls.push(LogCall { extensions, opens: Pattern::new(opens)? });
    }
    Ok(calls)
}
