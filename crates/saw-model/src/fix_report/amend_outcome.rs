//! What one `saw fix amend` run established, as structure: the decision is the structure, and the
//! line it renders to is never read back.

use super::cause::Cause;

/// The most characters one clause's detail keeps.
pub const DETAIL_ROOM: usize = 120;

/// One cause, with the identifier the operator needs to act on it (a branch, a tag, a count).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub cause: Cause,
    /// The identifier, or a count when `subjects` names the things to look at.
    pub detail: String,
    /// The things to go and look at, when `detail` is a count.
    pub subjects: String,
    /// What the remote said when it refused, addresses and credentials taken out.
    pub said: String,
}

impl Reason {
    /// Give a cause with no identifier.
    pub fn bare(cause: Cause) -> Reason {
        Reason::with(cause, "", "")
    }

    /// Give a cause with its identifier and the things to look at.
    pub fn with(cause: Cause, detail: &str, subjects: &str) -> Reason {
        Reason { cause, detail: detail.into(), subjects: subjects.into(), said: String::new() }
    }
}

/// One branch that reached the payload, and whether its remote ref actually moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchResult {
    pub name: String,
    pub force_updated: bool,
    pub reason: Option<Reason>,
}

/// Why an outcome could not be built as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeError {
    /// Completed, yet no branch was force-updated.
    CompletedWithNoBranch,
    /// Completed while a branch was left behind.
    CompletedWithABranchLeft,
    /// An amend that touched no branch, which is a refusal.
    AmendTouchedNoBranch,
}

/// One repository's run: what moved, what did not, and what is still reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmendOutcome {
    pub repository: String,
    /// Every branch that reached the payload was force-updated.
    pub completed: bool,
    pub commit: String,
    pub branches: Vec<BranchResult>,
    pub reasons: Vec<Reason>,
    pub removed: Vec<String>,
    /// Where the pre-rewrite history was captured, when branches were moved and not put back.
    pub recovery: String,
    /// What cleaning the operator's checkout did, one clause each.
    pub checkout: Vec<String>,
    /// Whether that checkout ended clean.
    pub checkout_settled: bool,
}

impl AmendOutcome {
    /// Build an outcome, refusing a completed run that left a branch behind.
    pub fn new(repository: &str, completed: bool, branches: Vec<BranchResult>) -> Result<AmendOutcome, OutcomeError> {
        if completed && branches.is_empty() {
            return Err(OutcomeError::CompletedWithNoBranch);
        }
        if completed && !branches.iter().all(|branch| branch.force_updated) {
            return Err(OutcomeError::CompletedWithABranchLeft);
        }
        Ok(AmendOutcome {
            repository: repository.into(),
            completed,
            commit: String::new(),
            branches,
            reasons: Vec::new(),
            removed: Vec::new(),
            recovery: String::new(),
            checkout: Vec::new(),
            checkout_settled: true,
        })
    }

    /// Tell whether a person still has to act, read from the structure: a branch left on the
    /// payload, an unsettled checkout, or any reason not known to need no action.
    pub fn needs_review(&self) -> bool {
        if !self.branches.is_empty() && !self.completed {
            return true;
        }
        if !self.checkout_settled {
            return true;
        }
        self.reasons.iter().any(|reason| !reason.cause.needs_no_action())
    }

    /// Add what cleaning the operator's checkout did.
    pub fn with_checkout(mut self, clauses: Vec<String>, settled: bool) -> AmendOutcome {
        self.checkout = clauses;
        self.checkout_settled = settled;
        self
    }

    /// Add more reasons after those held.
    pub fn with_reasons(mut self, reasons: Vec<Reason>) -> AmendOutcome {
        self.reasons.extend(reasons);
        self
    }
}

/// Say nothing was force-updated, and the leading reason why.
pub fn refused(repository: &str, leading: Reason, recovery: &str, also: Vec<Reason>) -> AmendOutcome {
    let mut outcome = AmendOutcome::new(repository, false, Vec::new()).expect("a refusal is never completed");
    outcome.reasons = std::iter::once(leading).chain(also).collect();
    outcome.recovery = recovery.into();
    outcome
}

/// Say the replacement was pushed at the branches that reached the payload, completed follows the
/// pushes.
pub fn amended(
    repository: &str,
    commit: &str,
    branches: Vec<BranchResult>,
    reasons: Vec<Reason>,
    removed: Vec<String>,
    recovery: &str,
) -> Result<AmendOutcome, OutcomeError> {
    if branches.is_empty() {
        return Err(OutcomeError::AmendTouchedNoBranch);
    }
    let completed = branches.iter().all(|branch| branch.force_updated);
    let mut outcome = AmendOutcome::new(repository, completed, branches)?;
    outcome.commit = commit.into();
    outcome.reasons = reasons;
    outcome.removed = removed;
    outcome.recovery = recovery.into();
    Ok(outcome)
}

/// Join names for one clause, as many as fit its room.
pub fn names_that_fit(names: &[String], room: usize) -> String {
    let mut unique: Vec<&String> = Vec::new();
    for name in names {
        if !unique.contains(&name) {
            unique.push(name);
        }
    }
    let mut shown: Vec<String> = Vec::new();
    for (at, name) in unique.iter().enumerate() {
        let rest = unique.len() - at - 1;
        let tail = if rest > 0 { format!(" and {rest} more") } else { String::new() };
        let mut name = name.to_string();
        let joined = shown.iter().chain(std::iter::once(&name)).cloned().collect::<Vec<_>>().join(", ");
        if joined.chars().count() + tail.chars().count() > room {
            if !shown.is_empty() {
                break;
            }
            let keep = (room as isize - tail.chars().count() as isize - 1).max(1) as usize;
            name = name.chars().take(keep).collect::<String>() + "…";
        }
        shown.push(name);
    }
    let rest = unique.len() - shown.len();
    shown.join(", ") + &if rest > 0 { format!(" and {rest} more") } else { String::new() }
}
