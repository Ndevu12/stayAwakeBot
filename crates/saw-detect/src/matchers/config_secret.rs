//! Matches a real credential a configuration file commits in the `${VAR:default}` fallback of a
//! placeholder.

use std::sync::LazyLock;

use saw_utils::characters::{is_digit, is_space};
use saw_utils::patterns::{Pattern, PatternError};

use crate::matchers::command_shape::compiled;
use crate::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use crate::signatures::Signature;

const KIND: &str = "config-credential-default";
const CONFIG_EXTENSIONS: [&str; 9] = [".yml", ".yaml", ".properties", ".json", ".toml", ".env", ".conf", ".cfg", ".ini"];
const SHORTEST_SECRET: usize = 8;

static CREDENTIAL_NAME: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"(?i)(?:pass(?:word|wd)?|secret|token|api[_-]?key|credential|signing[_-]?key|private[_-]?key)"));
static PLACEHOLDER: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\$\{([A-Za-z0-9_.]+):([^}\r\n]*)\}"));
static DUMMY: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r"(?i)^(?:change[-_]?me|placeholder|example|sample|dummy|secret|password|none|null|undefined|",
        r"your[-_].*|test(?:[-_].*)?|x{2,}|\*+|<.*>|t(?:rue)?|f(?:alse)?|localhost|127\.0\.0\.1)$",
    ))
});

/// Return the extension of a path, from its last dot. Takes the path. Returns it in lower case,
/// empty for a path with no dot.
fn extension(path: &str) -> String {
    path.rfind('.').map(|at| path[at..].to_lowercase()).unwrap_or_default()
}

/// Tell whether a placeholder's default looks like a real committed secret, not a dummy or a value
/// that is no secret. Takes the default. Returns the answer, or why a search stopped.
fn is_real_default(value: &str) -> Result<bool, PatternError> {
    let value = value.trim_matches(is_space);
    if value.chars().count() < SHORTEST_SECRET || value.starts_with("${") || value.chars().all(is_digit) {
        return Ok(false);
    }
    Ok(!compiled(&DUMMY)?.is_match_at_start(value)?)
}

/// The matcher of credentials committed as configuration defaults.
pub struct ConfigSecretMatcher;

impl Matcher for ConfigSecretMatcher {
    fn handles(&self) -> &'static str {
        "config-secret"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        let Some(signature) = signatures.iter().find(|signature| signature.text("kind") == Some(KIND)) else { return Ok(Vec::new()) };
        let mut findings = Vec::new();
        for path in target.files() {
            if !CONFIG_EXTENSIONS.contains(&extension(path.shown()).as_str()) {
                continue;
            }
            let Some(text) = target.read_text(&path).filter(|text| text.contains("${")) else { continue };
            for found in compiled(&PLACEHOLDER)?.find_all(&text)? {
                let (name, default) = (found.group(1).unwrap_or_default(), found.group(2).unwrap_or_default());
                if compiled(&CREDENTIAL_NAME)?.is_match(name)? && is_real_default(default)? {
                    let line = text[..found.start()].matches('\n').count() + 1;
                    let mut finding = finding_of(signature, &path);
                    finding.evidence = Some(path.exact_followed_by(&format!(":{line} — ${{{name}:…}} commits a credential default (value redacted)")));
                    finding.vector = Some(signature.category());
                    finding.composed_evidence = true;
                    findings.push(MatchedFinding { finding, matched_text: None });
                }
            }
        }
        Ok(findings)
    }
}
