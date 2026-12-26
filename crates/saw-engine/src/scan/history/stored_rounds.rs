//! The stored versions of a repository's paths, read one version of each path per round, each round
//! judged once and kept for every reader: the history read and the commits that wrote a payload.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::rc::Rc;

use saw_detect::signatures::Signatures;
use saw_detect::tool_names::READ_BY_TOOLS;
use saw_git::own_view::OwnView;
use saw_git::pushed::{Introduced, names_through_links};
use saw_git::stored::{DEFAULT_LIMIT, holds_its_objects, stored_link_targets, versions_by_path};
use saw_model::finding::{Confidence, Finding};
use saw_model::judgement::Source;
use saw_platform::files::path_text;

use super::beside_another::BesideAnother;
use crate::examiner::matcher_runs::{MatcherFindings, run_matchers};
use crate::examiner::stored_versions::StoredVersions;
use crate::judge::{Evidence, judge};
use crate::scan::LocalScan;

/// What the judgement of one round holds for its readers.
pub(in crate::scan) struct JudgedRound {
    /// How many paths the round read.
    pub len: usize,
    /// The confirmed findings no commit is named on.
    pub hits: Vec<Finding>,
    /// The paths and reasons the round could not read.
    pub unread: BTreeSet<String>,
    /// The paths whose version names a Git LFS object the repository does not keep.
    pub elsewhere: BTreeSet<String>,
    /// Every finding the judgement kept.
    pub findings: Vec<Finding>,
    /// What the round recorded as not read.
    pub read_errors: Vec<String>,
}

/// Each path's stored versions, in the order rounds read them, and each round judged once.
pub(in crate::scan) struct StoredRounds {
    versions: Vec<(String, Vec<String>)>,
    links: BTreeMap<String, Vec<String>>,
    /// The versions links give their names, in the commits that give them.
    through_links: Vec<Introduced>,
    enumerated: bool,
    ask_to_clone: bool,
    rounds_with_merges: usize,
    judged: RefCell<HashMap<usize, Rc<JudgedRound>>>,
    pub(super) beside_another: OnceCell<Rc<BesideAnother>>,
}

impl StoredRounds {
    /// List what a repository's history stores, offline or not.
    pub(in crate::scan) fn of(view: &OwnView, offline: bool) -> StoredRounds {
        let (mut versions, complete) = versions_by_path(view, DEFAULT_LIMIT, offline);
        let (links, every_link) = stored_link_targets(view, DEFAULT_LIMIT, offline);
        let ask_to_clone = offline && !holds_its_objects(view);
        let named = if links.is_empty() { Some(Vec::new()) } else { names_through_links(view.git, view.pass, view.repo, READ_BY_TOOLS) };
        let enumerated = complete && every_link && named.is_some();
        let through_links = named.unwrap_or_default();
        add_versions(&mut versions, &through_links);
        StoredRounds { through_links, ..StoredRounds::listed(versions, links.into_iter().collect(), enumerated, ask_to_clone, super::ROUNDS) }
    }

    /// Hold versions listed elsewhere, with no links.
    pub(in crate::scan) fn of_versions(versions: Vec<(String, Vec<String>)>) -> StoredRounds {
        StoredRounds::listed(versions, BTreeMap::new(), true, false, 0)
    }

    fn listed(versions: Vec<(String, Vec<String>)>, links: BTreeMap<String, Vec<String>>, enumerated: bool, ask_to_clone: bool, rounds_with_merges: usize) -> StoredRounds {
        StoredRounds { versions, links, through_links: Vec::new(), enumerated, ask_to_clone, rounds_with_merges, judged: RefCell::default(), beside_another: OnceCell::new() }
    }

    pub(in crate::scan) fn versions(&self) -> &[(String, Vec<String>)] {
        &self.versions
    }

    pub(in crate::scan) fn links(&self) -> &BTreeMap<String, Vec<String>> {
        &self.links
    }

    pub(in crate::scan) fn through_links(&self) -> &[Introduced] {
        &self.through_links
    }

    /// Tell whether every stored version and link was listed.
    pub(in crate::scan) fn enumerated(&self) -> bool {
        self.enumerated
    }

    /// Tell whether the repository lacks objects a clone would bring.
    pub(in crate::scan) fn ask_to_clone(&self) -> bool {
        self.ask_to_clone
    }

    /// Count the paths a round reads.
    pub(in crate::scan) fn round_len(&self, index: usize) -> usize {
        self.versions.iter().filter(|(_, ids)| ids.len() > index).count()
    }
}

/// Add versions to those listed by path, each once and after the ones its path has.
fn add_versions(versions: &mut Vec<(String, Vec<String>)>, added: &[Introduced]) {
    let mut by_path: BTreeMap<String, Vec<String>> = std::mem::take(versions).into_iter().collect();
    for version in added {
        let ids = by_path.entry(version.path.with_surrogates_replaced()).or_default();
        if !ids.contains(&version.oid) {
            ids.push(version.oid.clone());
        }
    }
    versions.extend(by_path);
}

impl LocalScan<'_> {
    /// List what a repository's history stores, None when the scan asks no git.
    pub(in crate::scan) fn stored_rounds(&self, root: &Path) -> Option<StoredRounds> {
        let access = self.git?;
        Some(StoredRounds::of(&OwnView::new(access.git, access.pass, root), !self.options.external_audit))
    }

    /// Give a round's judgement, judging it the first time it is asked.
    pub(in crate::scan) fn judged_round(&self, root: &Path, stored: &StoredRounds, index: usize) -> Rc<JudgedRound> {
        if let Some(known) = stored.judged.borrow().get(&index) {
            return Rc::clone(known);
        }
        let Some(access) = self.git else {
            return Rc::new(JudgedRound { len: 0, hits: Vec::new(), unread: BTreeSet::new(), elsewhere: BTreeSet::new(), findings: Vec::new(), read_errors: Vec::new() });
        };
        let round_links = if index == 0 { stored.links.clone() } else { BTreeMap::new() };
        let mut round = StoredVersions::round(root, access, self.options, &stored.versions, index, round_links).until(self.deadline);
        if index >= stored.rounds_with_merges {
            round = round.without_merges();
        }
        let mut judged = self.judge_round(&round, &self.signatures.without_tests());
        self.clear_what_only_a_round_put_together(root, stored, index, &mut judged);
        let judged = Rc::new(judged);
        stored.judged.borrow_mut().insert(index, Rc::clone(&judged));
        judged
    }

    /// Run the matchers over one round and what a checkout of it also holds, and judge what they found.
    pub(in crate::scan) fn judge_round(&self, round: &StoredVersions<'_>, signatures: &Signatures) -> JudgedRound {
        let MatcherFindings { order, mut by_matcher, out_of_time, .. } = run_matchers(round, self.matchers, signatures);
        if out_of_time {
            self.deadline.stop_if_passed();
        }
        if let Some(beside) = round.beside() {
            let besides = run_matchers(&beside, self.matchers, signatures);
            if besides.out_of_time {
                self.deadline.stop_if_passed();
            }
            for (name, found) in besides.by_matcher {
                let kept = by_matcher.entry(name).or_default();
                let known: BTreeSet<(String, Vec<u32>)> = kept.iter().map(|finding| (finding.signature_id.clone(), finding.path.code_points())).collect();
                kept.extend(found.into_iter().filter(|finding| !known.contains(&(finding.signature_id.clone(), finding.path.code_points()))));
            }
        }
        let read_errors = round.read_errors();
        let evidence = Evidence {
            target: path_text(round.root()),
            source: Source::Local,
            by_matcher,
            matcher_order: order,
            read_errors: read_errors.clone(),
            coverage_notes: round.coverage_notes(),
            merges_left_unchecked: round.merges_left_unchecked(),
            checkout: None,
            out_of_time: false,
            narrowed_to: Vec::new(),
            changes_since: None,
        };
        let judged = judge(evidence, self.allowlist, &signatures.every_signature());
        let confirmed = |finding: &&Finding| finding.confidence == Confidence::Confirmed && finding.commit_sha.as_deref().is_none_or(str::is_empty);
        let hits = judged.findings().iter().filter(confirmed).cloned().collect();
        let mut unread = BTreeSet::new();
        if !read_errors.is_empty() {
            let found: BTreeSet<String> = judged.findings().iter().map(|finding| finding.shown_path().into_owned()).collect();
            unread.extend(round.paths().into_iter().filter(|path| !found.contains(path)));
        }
        unread.extend(read_errors.iter().cloned());
        JudgedRound { len: round.len(), hits, unread, elsewhere: round.kept_elsewhere(), findings: judged.findings().to_vec(), read_errors }
    }
}
