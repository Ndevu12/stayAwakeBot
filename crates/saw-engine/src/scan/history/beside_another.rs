//! Reads each stored version whose finding depends on a file beside it with every version of that file a
//! commit holds with it, and clears such a finding where only a round put the two files together.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use saw_git::history::GitRepo;
use saw_git::pushed::{Introduced, versions_added};
use saw_model::finding::{Confidence, Finding};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::StoredRounds;
use super::stored_rounds::JudgedRound;
use crate::examiner::stored_versions::StoredVersions;
use crate::scan::LocalScan;
use crate::scan::held_together::{files_beside, held_together};

/// What the versions judged by a file beside them come to in the commits that hold both.
#[derive(Default)]
pub(super) struct BesideAnother {
    /// Each confirmed finding, with the version it is on.
    pub confirmed: Vec<(String, Finding)>,
    /// The paths git could not answer about or a judgement could not read.
    pub unread: BTreeSet<String>,
}

impl BesideAnother {
    fn confirms(&self, version: &str, finding: &Finding) -> bool {
        self.confirmed.iter().any(|(oid, known)| oid == version && same_finding(known, finding))
    }
}

fn same_finding(one: &Finding, other: &Finding) -> bool {
    one.signature_id == other.signature_id && one.shown_path() == other.shown_path()
}

impl LocalScan<'_> {
    /// Give the judgement of each stored version beside every version of the file it depends on that a commit holds
    /// with it, judged the first time it is asked.
    pub(super) fn beside_another(&self, root: &Path, stored: &StoredRounds) -> Rc<BesideAnother> {
        Rc::clone(stored.beside_another.get_or_init(|| Rc::new(self.judged_beside_another(root, stored))))
    }

    /// Clear a round of each confirmed finding that depends on a file beside its own, unless the version is confirmed alone or in a commit that holds both.
    pub(super) fn clear_what_only_a_round_put_together(&self, root: &Path, stored: &StoredRounds, index: usize, judged: &mut JudgedRound) {
        let Some(access) = self.git else { return };
        if judged.hits.is_empty() {
            return;
        }
        let found: BTreeSet<String> = judged.hits.iter().map(|hit| hit.shown_path().into_owned()).collect();
        let in_the_round: BTreeSet<SurrogateText> = stored.versions().iter().filter(|(_, ids)| ids.len() > index).map(|(path, _)| SurrogateText::from(path.as_str())).collect();
        let is_beside_another = |path: &str| !path.contains(char::REPLACEMENT_CHARACTER) && files_beside(self.signatures, self.matchers, &path.into(), &in_the_round).iter().any(|other| in_the_round.contains(other));
        let doubtful: Vec<(String, Vec<String>)> =
            stored.versions().iter().filter(|(path, ids)| ids.len() > index && found.contains(path) && is_beside_another(path)).map(|(path, ids)| (path.clone(), vec![ids[index].clone()])).collect();
        if doubtful.is_empty() {
            return;
        }
        let beside = self.beside_another(root, stored);
        let alone = StoredVersions::round(root, access, self.options, &doubtful, 0, BTreeMap::new()).without_merges().until(self.deadline);
        let alone = self.judge_round(&alone, &self.signatures.without_tests());
        let stands = |finding: &Finding| {
            let path = finding.shown_path();
            let Some((_, version)) = doubtful.iter().find(|(doubted, _)| *doubted == path) else { return true };
            let is_unread = [&beside.unread, &alone.unread].into_iter().any(|unread| unread.contains(path.as_ref()));
            finding.confidence != Confidence::Confirmed || is_unread || alone.hits.iter().any(|hit| same_finding(hit, finding)) || beside.confirms(&version[0], finding)
        };
        judged.hits.retain(stands);
        judged.findings.retain(stands);
    }

    fn judged_beside_another(&self, root: &Path, stored: &StoredRounds) -> BesideAnother {
        let mut out = BesideAnother::default();
        let Some(access) = self.git else { return out };
        let listed: BTreeSet<SurrogateText> = stored.versions().iter().map(|(path, _)| SurrogateText::from(path.as_str())).collect();
        let judged: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> =
            listed.iter().map(|path| (path.clone(), files_beside(self.signatures, self.matchers, path, &listed))).filter(|(_, others)| !others.is_empty()).collect();
        if judged.is_empty() {
            return out;
        }
        let wanted: BTreeSet<&SurrogateText> = judged.iter().flat_map(|(path, others)| std::iter::once(path).chain(others)).collect();
        let Some(added) = versions_added(access.git, access.pass, root, &wanted) else {
            out.unread.extend(judged.keys().map(SurrogateText::with_surrogates_replaced));
            return out;
        };
        let through_links = stored.through_links().iter().filter(|version| wanted.contains(&version.path));
        let versions: Vec<Introduced> = added.iter().chain(through_links).cloned().collect();
        let commits: Vec<String> = versions.iter().map(|version| &version.commit).collect::<BTreeSet<_>>().into_iter().cloned().collect();
        let mut seen = BTreeSet::new();
        let versions: Vec<Introduced> = versions.into_iter().filter(|version| judged.contains_key(&version.path) && seen.insert((version.path.clone(), version.oid.clone()))).collect();
        let objects = GitRepo::new(root, access.git, access.pass);
        let held = held_together(&objects, |path| judged.get(path).cloned().unwrap_or_default(), &versions, &commits);
        out.unread.extend(held.unread.iter().map(SurrogateText::with_surrogates_replaced));
        let signatures = self.signatures.without_tests();
        for pair in &held.pairs {
            self.deadline.stop_if_passed();
            let files: Vec<(String, Vec<String>)> = pair.iter().map(|version| (version.path.with_surrogates_replaced(), vec![version.oid.clone()])).collect();
            let round = StoredVersions::round(root, access, self.options, &files, 0, BTreeMap::new()).without_merges().until(self.deadline);
            let judged_pair = self.judge_round(&round, &signatures);
            let own = files[0].0.as_str();
            out.unread.extend(judged_pair.unread.iter().filter(|path| path.as_str() == own).cloned());
            out.confirmed.extend(judged_pair.hits.into_iter().filter(|hit| hit.shown_path() == own).map(|hit| (files[0].1[0].clone(), hit)));
        }
        out
    }
}
