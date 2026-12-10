//! Words what a reader does about one flagged dependency: remove a known-malicious package, or move
//! off a version an advisory covers.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;
use saw_utils::safe_text::plain;

use super::commands::removal_command;

/// The state of a package saw found to be known-malicious.
pub const MALICIOUS: &str = "malicious";
/// The state of a package saw found an advisory for.
pub const VULNERABLE: &str = "vulnerable";

/// The most characters of a package name the shown package keeps.
const SHOWN_NAME_LIMIT: usize = 100;
/// The most characters of a version the shown package keeps.
const SHOWN_VERSION_LIMIT: usize = 40;

/// What saw found about one flagged dependency: the sentence for the report, whether the package is
/// known-malicious or carries an advisory, the package as `name@version`, its name, and the command
/// that removes it when saw can build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyFix {
    pub advice: String,
    pub state: &'static str,
    pub package: String,
    pub name: String,
    pub command: Option<String>,
}

/// Write a package as `name@version`, safe to print. Takes its name and version. Returns the name
/// alone when the version is empty.
fn shown_package(name: &SurrogateText, version: &SurrogateText) -> String {
    let shown = plain(name, SHOWN_NAME_LIMIT);
    if version.code_points().is_empty() { shown } else { format!("{shown}@{}", plain(version, SHOWN_VERSION_LIMIT)) }
}

/// Word the fix for an advisory on a dependency. Takes the ecosystem, the package name, the version
/// in the project and the first patched version, None when the advisory publishes none. Returns the
/// fix, with the command that removes the package when no patched version is published, or why
/// a check stopped.
pub fn vulnerability_fix(
    ecosystem: &str,
    name: &SurrogateText,
    version: &SurrogateText,
    fixed_version: Option<&SurrogateText>,
) -> Result<DependencyFix, PatternError> {
    let (written_name, written_version) = (name.with_surrogates_replaced(), version.with_surrogates_replaced());
    if fixed_version.is_some_and(|fixed| !fixed.code_points().is_empty()) {
        return Ok(DependencyFix {
            advice: format!("{written_name} {written_version} is affected by this advisory. Move off it — read the advisory for the versions it covers."),
            state: VULNERABLE,
            package: shown_package(name, version),
            name: written_name,
            command: None,
        });
    }
    Ok(DependencyFix {
        advice: format!(
            "No patched version is published for this advisory — remove or replace {written_name}, or pin it to a version outside the affected range."
        ),
        state: VULNERABLE,
        package: shown_package(name, version),
        command: removal_command(ecosystem, name)?,
        name: written_name,
    })
}

/// Word the fix for a known-malicious dependency. Takes the package name, its version, empty when
/// unknown, and its ecosystem. Returns the fix that removes it, or why a check stopped.
pub fn malware_fix(name: &SurrogateText, version: &SurrogateText, ecosystem: &str) -> Result<DependencyFix, PatternError> {
    let written_name = name.with_surrogates_replaced();
    Ok(DependencyFix {
        advice: format!(
            "Remove {written_name} now — it is a known-malicious package, so upgrading does not help. Purge it from your lockfile and installed tree, then run `saw audit`, and rotate the credentials it could have read once the audit says rotating is safe."
        ),
        state: MALICIOUS,
        package: shown_package(name, version),
        command: removal_command(ecosystem, name)?,
        name: written_name,
    })
}

/// Word the fix for an advisory an external auditor raised. Takes the package name, its version,
/// the advisory id and the auditor that reported it. Returns the fix, naming the advisory to read.
pub fn external_advisory_fix(name: &str, version: &str, advisory_id: &str, tool: &str) -> DependencyFix {
    let (shown_name, shown_version) = (SurrogateText::Text(name.to_string()), SurrogateText::Text(version.to_string()));
    DependencyFix {
        advice: format!("{name} {version} is reported by {tool} under {advisory_id}. Read the advisory for the versions it covers."),
        state: VULNERABLE,
        package: shown_package(&shown_name, &shown_version),
        name: name.to_string(),
        command: None,
    }
}
