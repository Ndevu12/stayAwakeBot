//! What one `saw fix` run established for one repository, and the grade read from it.

use saw_git::remote::OriginFetch;
use saw_model::scan_report::dependency_actions::DependencyAction;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, code};

use super::suspicious_in_checkout::SuspiciousInCheckout;
use crate::remediation::preserve::Preserved;
use crate::remediator::Grade;

/// What became of the checkout the operator is standing in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checkout {
    Clean,
    Cleaned,
    NotClean,
    Unread,
}

/// What removes a confirmed file from a place in the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    FixPr,
    Amend,
    NamedOnly,
}

/// What the fix prepared against the base branch came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseState {
    NothingToFix,
    SuspiciousOnly,
    Prepared,
    PrOpened,
    Partial,
    Manual,
    Aborted,
    PrFailed,
}

impl BaseState {
    /// Name the state for a machine to read.
    pub fn as_str(self) -> &'static str {
        match self {
            BaseState::NothingToFix => "nothing-to-fix",
            BaseState::SuspiciousOnly => "suspicious-only",
            BaseState::Prepared => "prepared",
            BaseState::PrOpened => "pr-opened",
            BaseState::Partial => "partial",
            BaseState::Manual => "manual",
            BaseState::Aborted => "aborted",
            BaseState::PrFailed => "pr-failed",
        }
    }

    /// Tell whether the base fix leaves nothing for a person.
    pub fn settled(self) -> bool {
        matches!(self, BaseState::NothingToFix | BaseState::SuspiciousOnly | BaseState::Prepared | BaseState::PrOpened)
    }

    /// Tell whether the base fix made a fix branch.
    pub fn made_a_branch(self) -> bool {
        matches!(self, BaseState::Prepared | BaseState::PrOpened | BaseState::Partial | BaseState::PrFailed)
    }
}

/// The fix prepared against the base branch, led by the operator's account of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseFix {
    pub state: BaseState,
    pub summary: String,
    pub base: String,
    /// What fetching the base from the origin came to, None when it was not asked for.
    pub base_fetch: Option<OriginFetch>,
    pub branch: String,
    pub pull_request: Option<i64>,
    pub published: bool,
    pub remediation: String,
    pub cause: String,
    pub pull_request_url: String,
    pub blocked_by: Vec<String>,
    /// The files with a confirmed finding the fix branch still holds.
    pub still_infected: Vec<SurrogateText>,
    /// The names of the folders the base's scan left out.
    pub left_out: Vec<String>,
}

impl BaseFix {
    /// Tell whether the base is the copy an earlier fetch left, the one asked for now having failed.
    pub fn from_an_earlier_fetch(&self) -> bool {
        self.base_fetch.is_some_and(|fetch| fetch != OriginFetch::Fetched)
    }

    /// Record what fetching the base came to, for the repository shown as `display`.
    pub fn fetched(&mut self, display: &str, fetch: OriginFetch) {
        self.base_fetch = Some(fetch);
        if self.state == BaseState::NothingToFix && self.from_an_earlier_fetch() {
            self.summary = format!("{display}: {} had no confirmed finding at your last fetch", code(&SurrogateText::from(self.base.as_str()), PLAIN_LIMIT));
        }
    }

    /// A base fix in a state, with its summary and nothing else set.
    pub fn new(state: BaseState, summary: &str) -> BaseFix {
        BaseFix {
            state,
            summary: summary.to_string(),
            base: String::new(),
            base_fetch: None,
            branch: String::new(),
            pull_request: None,
            published: false,
            remediation: String::new(),
            cause: String::new(),
            pull_request_url: String::new(),
            blocked_by: Vec::new(),
            still_infected: Vec::new(),
            left_out: Vec::new(),
        }
    }

    /// Tell whether the base is free of a file once the fix is in, by the file's path in the repository.
    pub fn clears(&self, path: &SurrogateText) -> bool {
        let folders = path.with_surrogates_replaced();
        let folders = folders.rsplit_once('/').map_or("", |(folders, _)| folders);
        !self.still_infected.contains(path) && !folders.split('/').any(|folder| self.left_out.iter().any(|name| name == folder))
    }
}

/// The counts and names the checkout line is rendered from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckoutDetail {
    pub removed: usize,
    pub stripped: usize,
    pub still_in: Vec<SurrogateText>,
    pub unread: Vec<SurrogateText>,
    pub reasons: Vec<String>,
    /// What to do about each infected file outside the reach of the run.
    pub left_behind: Vec<String>,
    pub notes: Vec<String>,
    pub suspicious: SuspiciousInCheckout,
}

/// Where in the history a confirmed file is still stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldPlace {
    Head,
    Branch,
    Stash,
}

impl HoldPlace {
    /// Name the place: head, branch or stash.
    pub fn as_str(self) -> &'static str {
        match self {
            HoldPlace::Head => "head",
            HoldPlace::Branch => "branch",
            HoldPlace::Stash => "stash",
        }
    }
}

/// One place in the history that still stores a confirmed file, and what removes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryHold {
    pub place: HoldPlace,
    pub name: String,
    pub paths: Vec<SurrogateText>,
    pub remedy: Remedy,
    pub on_remote: bool,
}

/// What the history still stores at the paths the run cleared, and what git could not answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    pub holds: Vec<HistoryHold>,
    pub unread: String,
    pub merges_left_unchecked: String,
}

/// A file version the operator chose to take out, with the ids of the commits that added it.
pub type TakenOut = (SurrogateText, String, Vec<String>);

/// The files a payload's own commit added, and what is left to decide about them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arrivals {
    pub files: Vec<SurrogateText>,
    pub first_commits: Vec<String>,
    pub unread: Vec<String>,
    pub unread_records: Vec<String>,
    pub take_out: Vec<TakenOut>,
    pub taken_out_held: Vec<HistoryHold>,
    pub not_saved: bool,
}

impl Arrivals {
    /// Tell whether anything is left for the operator.
    pub fn undecided(&self) -> bool {
        !self.files.is_empty() || !self.first_commits.is_empty() || !self.unread.is_empty() || !self.unread_records.is_empty() || self.not_saved
    }
}

/// One repository's `saw fix` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixVerdict {
    pub repository: String,
    pub base_fix: BaseFix,
    pub checkout: Checkout,
    pub history: History,
    pub checkout_detail: CheckoutDetail,
    pub arrivals: Arrivals,
    pub kept_packages: Vec<DependencyAction>,
    pub removed: Vec<SurrogateText>,
    pub preserved: Preserved,
    pub review: Vec<String>,
}

impl FixVerdict {
    /// A verdict with only the repository, the base fix and the checkout set.
    pub fn new(repository: &str, base_fix: BaseFix, checkout: Checkout) -> FixVerdict {
        FixVerdict {
            repository: repository.to_string(),
            base_fix,
            checkout,
            history: History::default(),
            checkout_detail: CheckoutDetail::default(),
            arrivals: Arrivals::default(),
            kept_packages: Vec::new(),
            removed: Vec::new(),
            preserved: Preserved::default(),
            review: Vec::new(),
        }
    }

    /// Grade the remaining work, anything not known to be settled needing review.
    pub fn grade(&self) -> Grade {
        let checkout_settled = matches!(self.checkout, Checkout::Clean | Checkout::Cleaned);
        if !checkout_settled
            || !self.history.unread.is_empty()
            || !self.history.merges_left_unchecked.is_empty()
            || self.arrivals.undecided()
            || !self.kept_packages.is_empty()
            || !self.base_fix.state.settled()
            || self.base_fix.from_an_earlier_fetch()
        {
            return Grade::NeedsReview;
        }
        if !self.history.holds.is_empty() || !self.arrivals.taken_out_held.is_empty() {
            return Grade::HistoryRemains;
        }
        if self.leaves_something_suspicious() {
            return Grade::Suspicious;
        }
        Grade::Done
    }

    /// Tell whether the base or the checkout still has a suspicious finding.
    fn leaves_something_suspicious(&self) -> bool {
        self.base_fix.state == BaseState::SuspiciousOnly || !self.review.is_empty() || self.checkout_detail.suspicious.count > 0
    }

    /// Tell whether a person still has to look at this repository.
    pub fn needs_review(&self) -> bool {
        self.grade() == Grade::NeedsReview
    }

    /// Tell whether the run changed the checkout or made a fix branch.
    pub fn acted(&self) -> bool {
        self.checkout != Checkout::Clean || !self.base_fix.branch.is_empty()
    }
}

impl crate::remediator::FixVerdict for FixVerdict {
    fn grade(&self) -> Grade {
        FixVerdict::grade(self)
    }

    fn acted(&self) -> bool {
        FixVerdict::acted(self)
    }

    fn render(&self, attended: bool) -> String {
        super::verdict_lines::render_fix_verdict(self, attended)
    }
}
