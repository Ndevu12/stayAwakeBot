//! Grades start-up entries: fuses novelty, provenance, content shape and correlation into one
//! verdict per entry.

mod content;
mod payload;
mod shell_code;
mod shell_lines;
mod spawned;
mod verdict;
mod words;

use std::path::Path;

use saw_platform::files::Disk;
use saw_utils::patterns::PatternError;

use super::entry::AutorunEntry;
use super::provenance::Attribution;

pub use content::{content_signal, poll_seconds, under_scratch, SAW_HOOK_ALTERED, SAW_HOOK_FOREIGN};
pub use payload::{claimed_vendor, contradicts_its_name, launched_via_interpreter, payload_path, referenced_text, shell_context_text};
pub use shell_code::{command_argvs, crosses_a_boundary, python_dirname, shell_code_args};
pub use shell_lines::{shell_command_lines, MAX_SHELL_SCRIPT};
pub use spawned::{runs_as_shell_text, shebang_program, spawned_shell_lines, LEADING_NOISE};
pub use verdict::{correlate, grade, FOOTHOLD_ID, RETURN_ID, REVIEW_ID};
pub use words::split_command;

/// What the content-shape engines found in one entry: whether a shape is decisive, and the reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentSignal {
    pub hit: bool,
    pub reasons: Vec<String>,
}

impl ContentSignal {
    /// Record a decisive reason. Takes the reason.
    pub fn decisive(&mut self, reason: &str) {
        self.reasons.push(reason.to_string());
        self.hit = true;
    }
}

/// What grading reads of an entry's provenance.
pub trait AttributionFacts {
    /// Tell whether a package, an app or a trusted signed binary accounts for the entry.
    fn attributed(&self) -> bool;
    /// Tell whether the program's signature verified: None when it was not checked.
    fn signed(&self) -> Option<bool>;
    /// Name the class of place the program runs from, `untrusted` for a scratch or cache path.
    fn exec_class(&self) -> &str;
}

impl AttributionFacts for Attribution {
    fn attributed(&self) -> bool {
        Attribution::attributed(self)
    }
    fn signed(&self) -> Option<bool> {
        self.signed
    }
    fn exec_class(&self) -> &str {
        self.exec_class.as_str()
    }
}

/// What grading asks about the git hooks saw installs.
pub trait SawHookScripts {
    /// Tell whether a hook's text is exactly one saw writes.
    fn is_pristine(&self, script: &str) -> bool;
    /// Tell whether a hook's text carries saw's header.
    fn claims_ours(&self, script: &str) -> bool;
    /// Tell whether a hook sits in the folder saw manages.
    fn in_managed_dir(&self, path: &Path) -> bool;
}

/// The parts the content-shape engines ask beyond the entry: saw's hooks, the shapes of a Windows
/// command line, and the disk the payload is read from.
pub struct ContentJudges<'a> {
    pub saw_hooks: &'a dyn SawHookScripts,
    pub windows_shapes: &'a dyn Fn(&AutorunEntry) -> Result<Vec<String>, PatternError>,
    pub disk: &'a dyn Disk,
}
