//! Groups the flagged packages of one scan for the operator, once each, with the commands that
//! remove them, and writes them as the lines a report shows. Every writer of a report and the
//! dependency audit read the grouping here.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use crate::finding::Finding;

/// The state of a package saw found to be known-malicious.
pub const MALICIOUS: &str = "malicious";
/// The state of a package saw found an advisory for.
pub const VULNERABLE: &str = "vulnerable";

macro_rules! compromised_dependency_page {
    () => {
        "https://saw-docs.ndevuspace.com/go/compromised-dependency/"
    };
}

/// The page that says what removing a compromised dependency changes.
pub const REMOVE_A_COMPROMISED_DEPENDENCY: &str = compromised_dependency_page!();

/// The line a Markdown report puts before the removal commands.
pub const WHAT_THEY_CHANGE_MARKDOWN: &str = concat!("Before you run these, read [what they change](", compromised_dependency_page!(), ").");

/// The line a plain-text report puts before the removal commands.
pub const WHAT_THEY_CHANGE_PLAIN: &str = concat!("Before you run these, read what they change: ", compromised_dependency_page!());

/// The most characters of a command a report line keeps.
const SHOWN_COMMAND_LIMIT: usize = 300;

/// One flagged package, and the command that removes it when saw can build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyAction {
    pub package: String,
    pub command: Option<String>,
}

/// The flagged packages of one scan, split by what saw found, each in the order first flagged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyActions {
    pub malicious: Vec<DependencyAction>,
    pub vulnerable: Vec<DependencyAction>,
}

impl DependencyActions {
    /// Tell whether no package was flagged. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.malicious.is_empty() && self.vulnerable.is_empty()
    }
}

/// Group the packages findings name. Takes the findings. Returns the actions, empty when none names
/// a package; a package several findings name is carried once, with the first one's command.
pub fn dependency_actions<'f>(findings: impl IntoIterator<Item = &'f Finding>) -> DependencyActions {
    let mut actions = DependencyActions::default();
    for finding in findings {
        let Some(package) = finding.package.as_ref().filter(|package| !package.is_empty()) else { continue };
        let bucket = match finding.dependency_state.as_deref() {
            Some(MALICIOUS) => &mut actions.malicious,
            Some(VULNERABLE) => &mut actions.vulnerable,
            _ => continue,
        };
        if !bucket.iter().any(|action| &action.package == package) {
            bucket.push(DependencyAction { package: package.clone(), command: finding.fix_command.clone() });
        }
    }
    actions
}

/// Write the lines under one heading. Takes the actions, the most to show, the start of each line
/// and the start of a package's line. Returns each package shown, a count of those left out, then
/// the commands of those shown.
fn lines(actions: &[DependencyAction], limit: usize, indent: &str) -> Vec<String> {
    let shown = &actions[..actions.len().min(limit)];
    let left_out = actions.len() - shown.len();
    let mut lines: Vec<String> = shown.iter().map(|action| format!("{indent}#   {}", action.package)).collect();
    if left_out > 0 {
        lines.push(format!("{indent}#   \u{2026}and {left_out} more"));
    }
    let commands = shown.iter().filter_map(|action| action.command.as_ref().filter(|command| !command.is_empty()));
    lines.extend(commands.map(|command| format!("{indent}{}", plain(&SurrogateText::Text(command.clone()), SHOWN_COMMAND_LIMIT))));
    lines
}

/// Write the Markdown lines under one heading. Takes the actions and the most to show. Returns each
/// package as a comment, then the commands that remove them.
pub fn markdown_lines(actions: &[DependencyAction], limit: usize) -> Vec<String> {
    lines(actions, limit, "")
}

/// Write the plain-text lines under one heading. Takes the actions and the most to show. Returns
/// each package as a comment, then the commands that remove them, each indented two spaces.
pub fn plain_lines(actions: &[DependencyAction], limit: usize) -> Vec<String> {
    lines(actions, limit, "  ")
}
