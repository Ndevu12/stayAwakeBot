//! Turns a flagged dependency into advice a reader can act on, as main's remediation does: the
//! sentence for the report, the package as `name@version`, the command that removes it, a link to
//! the advisory, and the packages of one scan grouped for the commands an operator runs once.

mod commands;
mod fixes;
mod references;

pub use saw_model::scan_report::dependency_actions::{
    DependencyAction, DependencyActions, REMOVE_A_COMPROMISED_DEPENDENCY, WHAT_THEY_CHANGE_MARKDOWN, WHAT_THEY_CHANGE_PLAIN, dependency_actions,
    markdown_lines, plain_lines,
};
pub use commands::removal_command;
pub use fixes::{DependencyFix, MALICIOUS, VULNERABLE, external_advisory_fix, malware_fix, vulnerability_fix};
pub use references::{ReferenceError, advisory_reference};
