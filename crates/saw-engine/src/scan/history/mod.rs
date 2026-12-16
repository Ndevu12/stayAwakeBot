//! Reads what a repository still stores beyond the files checked out, as main's history read does:
//! one stored version of each path per round, judged, and the sentence the rounds come to.

mod sentences;

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;

use saw_git::own_view::OwnView;
use saw_git::stored::{DEFAULT_LIMIT, holds_its_objects, stored_link_targets, versions_by_path};
use saw_model::finding::{Confidence, Finding};
use saw_model::judgement::Source;
use saw_platform::deadline::reached;

use super::LocalScan;
use crate::examiner::matcher_runs::{MatcherFindings, run_matchers};
use crate::examiner::stored_versions::StoredVersions;
use crate::judge::{Evidence, judge};
use sentences::Covered;

use sentences::HistoryReading;

/// The most stored versions of each path a history read reads.
const ROUNDS: usize = 20;

/// What a history read names when a fault in saw stopped it.
const FAULT: &str = "a fault in saw";

/// What the rounds of a history read found and could not read.
#[derive(Default)]
struct Tally {
    scanned: i64,
    hits: Vec<Finding>,
    unread: BTreeSet<String>,
    elsewhere: BTreeSet<String>,
}

impl LocalScan<'_> {
    /// Read what a repository's history still stores, a fault included. Takes the repository's
    /// root. Returns the sentence the read comes to and whether it found a confirmed payload.
    pub(super) fn history_reading(&self, root: &Path) -> HistoryReading {
        match catch_unwind(AssertUnwindSafe(|| self.read_history(root))) {
            Ok(reading) => reading,
            Err(carried) if reached(&*carried) => resume_unwind(carried),
            Err(_) => sentences::stopped(FAULT),
        }
    }

    fn read_history(&self, root: &Path) -> HistoryReading {
        let offline = !self.options.external_audit;
        let Some(access) = self.git else { return sentences::nothing_stored(false, offline) };
        let view = OwnView::new(access.git, access.pass, root);
        let (versions, complete) = versions_by_path(&view, DEFAULT_LIMIT, offline);
        let (links, every_link) = stored_link_targets(&view, DEFAULT_LIMIT, offline);
        let ask_to_clone = offline && !holds_its_objects(&view);
        if versions.is_empty() && links.is_empty() {
            return sentences::nothing_stored(complete && every_link, ask_to_clone);
        }
        let links: BTreeMap<String, Vec<String>> = links.into_iter().collect();
        let mut tally = Tally::default();
        for index in 0..ROUNDS {
            self.deadline.stop_if_passed();
            let round_links = if index == 0 { links.clone() } else { BTreeMap::new() };
            let round = StoredVersions::round(root, access, self.options, &versions, index, round_links).until(self.deadline);
            if index > 0 && round.is_empty() {
                break;
            }
            tally.scanned += round.len() as i64;
            self.read_round(&round, &mut tally);
        }
        let covered = Covered {
            scanned: tally.scanned,
            paths: versions.len(),
            beyond: versions.iter().map(|(_, ids)| ids.len().saturating_sub(ROUNDS)).sum(),
            past: versions.iter().filter(|(_, ids)| ids.len() > ROUNDS).count(),
            enumerated: complete && every_link,
            ask_to_clone,
            unread: tally.unread.len(),
            elsewhere: tally.elsewhere.len(),
        };
        sentences::of_rounds(&covered, &tally.hits, &links)
    }

    /// Run the matchers over one round and what a checkout of it also holds, judge what they found,
    /// and add it to the tally. Takes the round and the tally.
    fn read_round(&self, round: &StoredVersions<'_>, tally: &mut Tally) {
        let MatcherFindings { order, mut by_matcher, out_of_time } = run_matchers(round, self.matchers, self.signatures);
        if out_of_time {
            self.deadline.stop_if_passed();
        }
        if let Some(beside) = round.beside() {
            let besides = run_matchers(&beside, self.matchers, self.signatures);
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
            target: root_name(round),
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
        let judged = judge(evidence, self.allowlist, &self.signatures.every_signature());
        let confirmed = |finding: &&Finding| finding.confidence == Confidence::Confirmed && finding.commit_sha.as_deref().is_none_or(str::is_empty);
        tally.hits.extend(judged.findings().iter().filter(confirmed).cloned());
        if !read_errors.is_empty() {
            let found: BTreeSet<String> = judged.findings().iter().map(|finding| finding.shown_path().into_owned()).collect();
            tally.unread.extend(round.paths().into_iter().filter(|path| !found.contains(path)));
        }
        tally.unread.extend(read_errors);
        tally.elsewhere.extend(round.kept_elsewhere());
    }
}

fn root_name(round: &StoredVersions<'_>) -> String {
    round.root().to_string_lossy().into_owned()
}
