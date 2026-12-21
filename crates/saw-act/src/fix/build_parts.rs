//! What building a fix comes to: the changes it committed, what it left for a person, and what the operator's checkout came to.

use saw_model::finding::{Confidence, Finding};
use saw_model::scan_report::dependency_actions::DependencyAction;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::verdict::{Arrivals, BaseState, Checkout, CheckoutDetail, History};
use crate::remediation::preserve::Preserved;
use crate::remediation::{Manual, Suggested};

/// One change committed to the fix branch: its action, its path and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub action: String,
    pub path: SurrogateText,
    pub detail: String,
}

impl Applied {
    /// Name a change.
    pub fn new(action: &str, path: &SurrogateText, detail: &str) -> Applied {
        Applied { action: action.to_string(), path: path.clone(), detail: detail.to_string() }
    }
}

/// What the operator's checkout came to, what the history still stores, what was added beside it, the packages kept, the paths taken out and the work put aside.
#[derive(Debug, Clone)]
pub struct CheckoutSeen {
    pub state: Checkout,
    pub detail: CheckoutDetail,
    pub history: History,
    pub arrivals: Arrivals,
    pub kept_packages: Vec<DependencyAction>,
    pub removed: Vec<SurrogateText>,
    pub preserved: Option<Preserved>,
}

impl Default for CheckoutSeen {
    fn default() -> CheckoutSeen {
        CheckoutSeen {
            state: Checkout::Unread,
            detail: CheckoutDetail::default(),
            history: History::default(),
            arrivals: Arrivals::default(),
            kept_packages: Vec::new(),
            removed: Vec::new(),
            preserved: None,
        }
    }
}

/// A prepared fix: its branch, the changes it holds and the findings left over.
#[derive(Debug, Clone)]
pub struct BuiltFix {
    pub base: String,
    pub branch: String,
    pub applied: Vec<Applied>,
    pub computed: Vec<Suggested>,
    pub suspicious: Vec<Finding>,
    pub findings: Vec<Finding>,
    pub advisories: Vec<Finding>,
    pub manual: Vec<Manual>,
    pub signed: bool,
    pub checkout: CheckoutSeen,
}

impl BuiltFix {
    /// Tell whether part of the fix is left for a person.
    pub fn partial(&self) -> bool {
        !self.manual.is_empty() || !self.computed.is_empty()
    }

    /// Tell whether the fix changed nothing on its branch.
    pub fn changed_nothing(&self) -> bool {
        self.applied.is_empty() && self.computed.is_empty()
    }
}

/// A run that prepared no fix: what the base came to, why, and the checkout.
#[derive(Debug, Clone)]
pub struct Stopped {
    pub state: BaseState,
    pub text: String,
    pub base: String,
    pub checkout: CheckoutSeen,
}

impl Stopped {
    /// Stop before the checkout was read.
    pub fn new(state: BaseState, text: &str, base: &str) -> Stopped {
        Stopped { state, text: text.to_string(), base: base.to_string(), checkout: CheckoutSeen::default() }
    }
}

/// Tell whether a finding is confirmed evidence the removal acts on.
pub fn removable(finding: &Finding) -> bool {
    finding.confidence == Confidence::Confirmed && !finding.advisory_only
}

/// The manual-review entry for a confirmed finding still present after the fix.
pub fn manual_for(finding: &Finding) -> Manual {
    Manual {
        path: finding.path.clone(),
        signature_id: finding.signature_id.clone(),
        reason: "residual".to_string(),
        action: SurrogateText::from("Confirmed indicator still present after remediation — review and remove/recover manually."),
        line: finding.line,
    }
}
