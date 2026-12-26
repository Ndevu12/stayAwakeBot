//! Reads each stored version whose finding depends on a file beside it with every version of that file a
//! commit holds with it, besides the rounds.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::history::{GitRepo, merge_commits, written_versions};
use saw_git::pushed::{Introduced, Role};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{StoredRounds, Tally};
use crate::examiner::stored_versions::StoredVersions;
use crate::scan::LocalScan;
use crate::scan::held_together::{files_beside, held_together};

impl LocalScan<'_> {
    /// Judge each stored version a file beside it decides beside every version of that file a commit holds
    /// with it, adding what it confirms and what it could not read to the tally.
    pub(super) fn read_beside_another(&self, root: &Path, stored: &StoredRounds, tally: &mut Tally) {
        let Some(access) = self.git else { return };
        let listed: BTreeSet<SurrogateText> = stored.versions().iter().map(|(path, _)| SurrogateText::from(path.as_str())).collect();
        let judged: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> =
            listed.iter().map(|path| (path.clone(), files_beside(self.signatures, self.matchers, path, &listed))).filter(|(_, others)| !others.is_empty()).collect();
        if judged.is_empty() {
            return;
        }
        let objects = GitRepo::new(root, access.git, access.pass);
        let (Some(written), Some(merges)) = (written_versions(&objects, None), merge_commits(&objects, None)) else {
            tally.unread.extend(judged.keys().map(SurrogateText::with_surrogates_replaced));
            return;
        };
        let wanted: BTreeSet<&SurrogateText> = judged.iter().flat_map(|(path, others)| std::iter::once(path).chain(others)).collect();
        let through_links = || stored.through_links().iter().filter(|version| wanted.contains(&version.path));
        let writing = written.iter().filter(|version| wanted.contains(&version.path)).map(|version| &version.commit);
        let commits: Vec<String> = writing.chain(through_links().map(|version| &version.commit)).chain(&merges).collect::<BTreeSet<_>>().into_iter().cloned().collect();
        let mut seen = BTreeSet::new();
        let as_written = written.iter().map(|version| Introduced { path: version.path.clone(), oid: version.blob.clone(), link: false, executable: false, commit: version.commit.clone(), role: Role::History });
        let versions: Vec<Introduced> = as_written.chain(through_links().cloned()).filter(|version| judged.contains_key(&version.path) && seen.insert((version.path.clone(), version.oid.clone()))).collect();
        let held = held_together(&objects, |path| judged.get(path).cloned().unwrap_or_default(), &versions, &commits);
        tally.unread.extend(held.unread.iter().map(SurrogateText::with_surrogates_replaced));
        let signatures = self.signatures.without_tests();
        for pair in &held.pairs {
            self.deadline.stop_if_passed();
            let files: Vec<(String, Vec<String>)> = pair.iter().map(|version| (version.path.with_surrogates_replaced(), vec![version.oid.clone()])).collect();
            let round = StoredVersions::round(root, access, self.options, &files, 0, BTreeMap::new()).without_merges().until(self.deadline);
            let judged_pair = self.judge_round(&round, &signatures);
            let own = files[0].0.as_str();
            tally.unread.extend(judged_pair.unread.iter().filter(|path| path.as_str() == own).cloned());
            for hit in judged_pair.hits.into_iter().filter(|hit| hit.shown_path() == own) {
                if !tally.hits.iter().any(|known| known.signature_id == hit.signature_id && known.shown_path() == hit.shown_path()) {
                    tally.hits.push(hit);
                }
            }
        }
    }
}
