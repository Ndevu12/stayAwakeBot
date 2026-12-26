//! What a rewrite has planned, the repository it reads and how it refuses.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::history::GitRepo;
use saw_git::own_view::OwnView;
use saw_model::fix_report::amend_outcome::{AmendOutcome, Reason, refused};
use saw_model::fix_report::cause::Cause;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::RewriteRun;
use super::own_lines::KeptText;
use crate::amend::history::{LinkedFiles, Reading, Repair};
use crate::amend::plan::{TextCheck, Holders, PlanRepo, Purges, Removals, Substitutes, Survives};
use crate::fix::arrival_questions::Asking;
use crate::remediation::delivery::{Brought, Ordered};

/// The repository a rewrite reads, its payload check and who answers for it.
pub struct At<'c, 'a, 'r> {
    pub run: &'c RewriteRun<'a>,
    pub objects: &'c GitRepo<'c>,
    pub view: &'c OwnView<'c>,
    pub plan_repo: &'c PlanRepo<'c>,
    pub survives: Survives<'c>,
    pub reading: &'c Reading<'c>,
    pub resolver: Option<Asking<'r>>,
    /// The files the scan found through links in the last commit.
    pub linked: &'c LinkedFiles,
}

/// A path repaired in place: whether a text carries the payload, and the text without it.
#[derive(Clone)]
pub struct CleanStep<'a> {
    pub carries: TextCheck<'a>,
    pub corrector: TextCorrection<'a>,
}

/// Gives a file's text without the payload, None when it cannot be taken out.
pub type TextCorrection<'a> = Rc<dyn Fn(&str) -> Option<String> + 'a>;

impl<'a> CleanStep<'a> {
    /// Take a repair that names both its check and its correction.
    pub fn of(repair: Repair<'a>) -> Option<CleanStep<'a>> {
        let (carries, corrector) = (repair.carries?, repair.corrector?);
        Some(CleanStep { carries: Rc::from(carries), corrector: Rc::from(corrector) })
    }

    /// Share a repair the history pass found.
    pub fn shared(repair: &Rc<Repair<'a>>) -> Option<CleanStep<'a>> {
        repair.carries.as_ref()?;
        repair.corrector.as_ref()?;
        let (check, correct) = (Rc::clone(repair), Rc::clone(repair));
        Some(CleanStep {
            carries: Rc::new(move |text: &str| check.carries.as_ref().is_some_and(|carries| carries(text))),
            corrector: Rc::new(move |text: &str| correct.corrector.as_ref().and_then(|corrector| corrector(text))),
        })
    }
}

/// A check of one path in a rebuilt commit: true, false, or None when it could not tell.
pub type OwnedPathCheck<'c> = Box<dyn Fn(&str, &SurrogateText) -> Option<bool> + 'c>;

/// How a path found under another name is repaired.
pub type RepairFor<'a> = Rc<dyn Fn(&SurrogateText) -> Repair<'a> + 'a>;

/// Everything the rewrite has planned: what is repaired, taken out, put back or purged, the
/// deliveries, the questions asked and what could not be read.
#[derive(Default)]
pub struct Plan<'a> {
    pub infected: Ordered<SurrogateText>,
    pub sweep_payload: Ordered<SurrogateText>,
    pub uncharacterized: BTreeMap<String, (String, String)>,
    pub uncharacterized_paths: Ordered<SurrogateText>,
    pub swept: BTreeSet<SurrogateText>,
    pub clean: BTreeMap<SurrogateText, CleanStep<'a>>,
    pub clean_shas: BTreeSet<String>,
    pub clean_holders: Holders,
    /// Where a file repaired in place keeps the operator's own text.
    pub kept: BTreeMap<SurrogateText, KeptText>,
    pub cleaned_head: BTreeMap<SurrogateText, String>,
    pub repair_under: BTreeMap<SurrogateText, RepairFor<'a>>,
    pub removals: Removals,
    /// Each content a file taken out shares with a file of the operator's own, with the malware's paths.
    pub shared_contents: BTreeMap<String, BTreeSet<SurrogateText>>,
    pub varied: Vec<SurrogateText>,
    pub substitutes: Substitutes,
    pub substitute_holders: Holders,
    pub supply_paths: BTreeSet<SurrogateText>,
    pub purges: Purges,
    pub purge_holders: Holders,
    pub deliveries: Ordered<SurrogateText>,
    pub unread_deliveries: Vec<String>,
    pub proven: BTreeMap<SurrogateText, BTreeSet<String>>,
    pub brought: BTreeMap<String, Option<Brought>>,
    pub asked: BTreeSet<SurrogateText>,
    pub answered_holders: Holders,
    pub rejected_supply: BTreeMap<SurrogateText, Cause>,
    pub arrival_reasons: Vec<Reason>,
    pub unread: Vec<String>,
    pub unhandled: Vec<String>,
    pub taken_from: BTreeMap<String, BTreeSet<SurrogateText>>,
    pub merge_taken: Removals,
    pub handled_blocked: BTreeSet<String>,
    pub blocked_infected: BTreeMap<String, (String, String)>,
    /// The scan's findings, with those of the committed files when the checkout has changes.
    pub scan_findings: Vec<saw_model::finding::Finding>,
    /// Whether an uncommitted change infects a file the last commit holds clean.
    pub infected_uncommitted: bool,
}

impl Plan<'_> {
    /// Refuse, carrying the operator answers the run could not use, what is left to decide about the files added beside a payload, and the reasons `named`.
    pub fn refusal(&self, display: &str, leading: Reason, recovery: &str, named: Vec<Reason>) -> AmendOutcome {
        let mut also = supply_refusals(&self.rejected_supply);
        also.extend(self.arrival_reasons.iter().cloned());
        also.extend(named);
        refused(display, leading, recovery, also)
    }

    /// Refuse for one cause and detail.
    pub fn refuse(&self, display: &str, cause: Cause, detail: &str) -> AmendOutcome {
        self.refusal(display, Reason::with(cause, detail, ""), "", Vec::new())
    }

    /// Leave a path to be taken out whole where it would have been repaired in place.
    pub fn goes_whole(&mut self, path: &SurrogateText) {
        self.clean.remove(path);
        self.clean_holders.remove(path);
        self.cleaned_head.remove(path);
        self.repair_under.remove(path);
        self.kept.remove(path);
    }

    /// Keep the text of a repaired file in some commits, its repair beginning at `arrivals` on each line of history.
    pub fn keep_text(&mut self, path: &SurrogateText, kept: KeptText, arrivals: BTreeSet<String>) {
        let holders = self.clean_holders.entry(path.clone()).or_default();
        holders.retain(|sha| !kept.commits.contains(sha));
        holders.extend(arrivals.iter().cloned());
        self.clean_shas.extend(arrivals);
        self.clean_shas.retain(|sha| !kept.commits.contains(sha) || self.clean_holders.values().any(|holders| holders.contains(sha)));
        for (sha, paths) in &mut self.deliveries {
            paths.retain(|delivered| delivered != path || !kept.commits.contains(sha));
        }
        self.deliveries.retain(|(_, paths)| !paths.is_empty());
        self.kept.insert(path.clone(), kept);
    }

    /// Tell whether a commit keeps the text of a repaired file.
    pub fn keeps_text(&self, path: &SurrogateText, commit: &str) -> bool {
        self.kept.get(path).is_some_and(|kept| kept.commits.contains(commit))
    }

    /// Every path any step takes out, repairs, puts back or purges.
    pub fn every_planned_path(&self) -> BTreeSet<SurrogateText> {
        let mut paths: BTreeSet<SurrogateText> = self.infected.iter().flat_map(|(_, paths)| paths.iter().cloned()).collect();
        paths.extend(self.clean.keys().cloned());
        paths.extend(self.removals.blobs.keys().cloned());
        paths.extend(self.substitutes.by_path.keys().cloned());
        paths.extend(self.purges.paths.iter().cloned());
        paths
    }
}

/// The reasons naming operator-supplied content the run could not use, one per cause.
pub fn supply_refusals(rejected: &BTreeMap<SurrogateText, Cause>) -> Vec<Reason> {
    let mut causes: Vec<Cause> = Vec::new();
    for cause in rejected.values() {
        if !causes.contains(cause) {
            causes.push(*cause);
        }
    }
    causes.sort_by_key(|cause| cause.name());
    causes
        .into_iter()
        .map(|cause| {
            let mut paths: Vec<String> = rejected.iter().filter(|(_, held)| **held == cause).map(|(path, _)| path.with_surrogates_replaced()).collect();
            paths.sort();
            Reason::with(cause, &paths.join(", "), "")
        })
        .collect()
}

/// Refuse with one reason and nothing else.
pub fn refused_alone(display: &str, leading: Reason) -> AmendOutcome {
    refused(display, leading, "", Vec::new())
}

/// The first twelve characters of a commit id.
pub fn short(sha: &str) -> String {
    sha.chars().take(12).collect()
}
