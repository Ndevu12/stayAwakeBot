//! What `saw guard setup` plans for one repository and what came of it.

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::fix_report::submit_result::SubmitResult;

/// The branch a gate's pull request is opened from.
pub const SETUP_BRANCH: &str = "security/guard-setup";

/// The change a repository's gate needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupAction {
    /// Write the gate into a repository that has none.
    Create,
    /// Replace a gate that reports nowhere or can always write to the repository.
    Repair,
    /// Move the SAW Guard steps to the resolved release.
    Repin,
    /// Take out the inputs the release decides, the steps already pinned to it.
    Revise,
    /// The gate already pins the resolved release.
    UpToDate,
    /// Another mechanism already runs the scanner.
    AlreadyGuarded,
    /// A workflow that is no gate sits where the gate would go.
    Occupied,
}

/// One workflow a plan writes, its whole new text, and the lines its move sets and takes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowChange {
    pub path: SurrogateText,
    pub content: String,
    pub pins: Vec<String>,
    pub taken_out: Vec<String>,
}

impl WorkflowChange {
    /// Build the change that writes a workflow whole.
    pub fn whole(path: SurrogateText, content: String) -> WorkflowChange {
        WorkflowChange { path, content, pins: Vec::new(), taken_out: Vec::new() }
    }
}

/// The planned change: the gate's workflow, each workflow written, and what the summary says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    pub action: SetupAction,
    pub path: SurrogateText,
    pub changes: Vec<WorkflowChange>,
    /// The workflow whose SAW Guard step could not be moved.
    pub not_moved: Option<SurrogateText>,
    /// The commit the gate will pin.
    pub pinned_to: Option<String>,
    /// What is wrong with the gate found, or how the scanner already runs.
    pub detail: Option<String>,
    /// The saw version the gate asked for.
    pub scanner_from: Option<String>,
    /// The saw version the pinned release installs.
    pub scanner_to: Option<String>,
}

impl SetupPlan {
    /// Build a plan that says only what it does and where.
    pub fn of(action: SetupAction, path: SurrogateText) -> SetupPlan {
        SetupPlan { action, path, changes: Vec::new(), not_moved: None, pinned_to: None, detail: None, scanner_from: None, scanner_to: None }
    }
}

/// The words a gate's pull request is proposed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupProposal {
    pub title: String,
    pub body: String,
    pub commit_message: String,
}

/// What came of setting up one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResult {
    pub plan: Option<SetupPlan>,
    /// Whether the change was written into the working tree.
    pub wrote: bool,
    pub submit: Option<SubmitResult>,
    pub slug: Option<String>,
    /// Whether the proposed commit carries the signature the repository asks for.
    pub signed: bool,
    pub dry_run: bool,
    pub error: Option<SurrogateText>,
}

impl SetupResult {
    /// Build the outcome of a plan that nothing has acted on yet.
    pub fn planned(plan: SetupPlan) -> SetupResult {
        SetupResult { plan: Some(plan), ..SetupResult::blank() }
    }

    /// Build the outcome of a repository that could not be set up, with why.
    pub fn failed(error: impl Into<SurrogateText>) -> SetupResult {
        SetupResult { error: Some(error.into()), ..SetupResult::blank() }
    }

    /// Stop with why, keeping what is known.
    pub fn stopped(self, error: impl Into<SurrogateText>) -> SetupResult {
        SetupResult { error: Some(error.into()), ..self }
    }

    fn blank() -> SetupResult {
        SetupResult { plan: None, wrote: false, submit: None, slug: None, signed: true, dry_run: false, error: None }
    }
}
