//! Scans the checkout the operator is standing in, clears what it confirms and keeps their
//! uncommitted work on a branch of its own.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use saw_detect::dependencies::installed::layout::INSTALLED_DIR;
use saw_git::working_tree::left_out::left_out_by_a_sparse_checkout;
use saw_model::finding::{Confidence, Finding, Remediation};
use saw_platform::files::{passes_through_a_link, path_of_bytes_lossy, path_of_text, with_every_folder_there};
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};

use super::clean::clean;
use super::inputs::{CheckoutChoices, CheckoutRead, LiveCheckout};
use super::index_state::{carries_where_it_leads, committed_payloads_among, index_payloads, is_absent, lexists, payloads_behind_links, removed_committed_payloads, still_staged, tracked_as_committed, unstage_confirmed};
use super::result::{CheckoutResult, LiveResult};
use super::scope::{digests, kept_within, skipped_within, unread};
use super::staged_links::{AgainstTheLastCommit, WithLinksToPayloads};
use super::behind_links::InfectedBehindLinks;
use super::stored_content::StoredContent;
use crate::remediation::installed::{Report, remove_installed};
use crate::remediation::kept_copies::copies_behind_a_link;
use crate::remediation::linked_folders::{ByEveryName, LinkedFolders};
use crate::remediation::links_git_does_not_store::opened_by_links_git_does_not_store;
use crate::remediation::manifest::{drop_dependencies, dropping, manifests_cleared};
use crate::remediation::oracle::ContentJudge;
use crate::remediation::preserve::{Named, Preserved, can_hold, preserve, uncommitted};
use crate::remediation::stored_links::{NamedWay, files_opened, opened_in_the_last_commit, ways_in_the_index};

const NOT_READ_IN_FULL: &str = "your checkout was not read in full, so it is not clean";
const LINKS_UNREAD: &str = "the links your last commit or your staged changes hold could not be followed";
const HELD_BACK_FOR_A_CONFIRMED_HOOK: &str = "your uncommitted work and staged changes were left as they are, because a confirmed \
     git hook in this repository is still in place; remove it, then run `saw fix` again";

/// The confirmed findings saw removes, each at the file it acts on, one per path and signature, the last read of each kept in first-seen order.
fn confirmed_once(reads: &[CheckoutRead], linked: &LinkedFolders, judge: &dyn ContentJudge) -> Vec<Finding> {
    let mut order: Vec<(SurrogateText, String)> = Vec::new();
    let mut found: BTreeMap<(SurrogateText, String), Finding> = BTreeMap::new();
    for finding in linked.at_their_files(reads.iter().flat_map(|read| read.findings.clone()).collect(), judge) {
        if finding.confidence != Confidence::Confirmed || finding.remediation == Remediation::Report {
            continue;
        }
        let key = (finding.path.clone(), finding.signature_id.clone());
        if !found.contains_key(&key) {
            order.push(key.clone());
        }
        found.insert(key, finding);
    }
    order.into_iter().filter_map(|key| found.remove(&key)).collect()
}

/// Tell what is at a path: whether anything is, and whether a file or folder is, behind a link too.
fn held_at(repo: &Path, path: &SurrogateText) -> (bool, bool) {
    (lexists(repo, path), path_of_text(path).is_some_and(|relative| with_every_folder_there(&repo.join(relative)).exists()))
}

/// The suspicious findings a scan gave, each with what was at its path before the run removed anything.
struct ToReview(Vec<(Finding, (bool, bool))>);

impl ToReview {
    fn before_a_run(repo: &Path, suspicious: &[Finding]) -> ToReview {
        ToReview(suspicious.iter().map(|finding| (finding.clone(), held_at(repo, &finding.path))).collect())
    }

    /// The ones left after the run: all but those whose file it took away.
    fn left(self, repo: &Path) -> Vec<Finding> {
        let is_left = |finding: &Finding, before: (bool, bool)| {
            let now = held_at(repo, &finding.path);
            (now.0 || !before.0) && (now.1 || !before.1)
        };
        self.0.into_iter().filter(|(finding, before)| is_left(finding, *before)).map(|(finding, _)| finding).collect()
    }
}

/// The operator's files restored in the checkout, told apart by a scan that reads the checkout again.
#[derive(Default)]
struct RestoredFiles {
    clean: Vec<SurrogateText>,
    still_carrying: Vec<SurrogateText>,
    suspicious: Vec<Finding>,
    unread: bool,
}

impl RestoredFiles {
    /// Read the checkout again after files were restored, and tell the restored files it confirms nothing in from the rest.
    fn read_again(live: &LiveCheckout<'_>, repo: &Path, restored: Vec<SurrogateText>) -> RestoredFiles {
        if restored.is_empty() {
            return RestoredFiles::default();
        }
        let again = live.scan.read(repo, None);
        let confirms = |path: &SurrogateText| again.findings.iter().any(|finding| finding.confidence == Confidence::Confirmed && finding.path == *path);
        let (still_carrying, clean) = restored.into_iter().partition(|path| again.unread || confirms(path));
        RestoredFiles { clean, still_carrying, suspicious: again.suspicious, unread: again.unread }
    }

    /// Tell whether a suspicious finding the first scan gave is outside the restored files or given again by the second read.
    fn still_suspicious(&self, finding: &Finding) -> bool {
        !self.clean.contains(&finding.path) || self.suspicious.iter().any(|found| found.path == finding.path && found.signature_id == finding.signature_id)
    }
}

/// Join the parts that are not empty, semicolon-separated.
fn joined(first: &str, second: &str) -> String {
    [first, second].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("; ")
}

/// Keep each path once, in first-seen order.
fn once(paths: impl IntoIterator<Item = SurrogateText>) -> Vec<SurrogateText> {
    let mut seen = Vec::new();
    for path in paths {
        if !seen.contains(&path) {
            seen.push(path);
        }
    }
    seen
}

/// The path a finding names.
fn path_of(finding: &Finding) -> SurrogateText {
    finding.path.clone()
}

/// Tell whether a folder on the way to a path is a link.
fn reached_through_a_link(repo: &Path, path: &SurrogateText) -> bool {
    path_of_text(path).is_some_and(|relative| passes_through_a_link(repo, &relative))
}

/// Text read from the strings an engine part names.
fn texts(names: &[String]) -> impl Iterator<Item = SurrogateText> + '_ {
    names.iter().map(SurrogateText::from)
}

/// Scan the checkout, clear what it confirms, and put what the operator had not committed on a branch of its own.
pub fn clean_checkout(live: &LiveCheckout<'_>, choices: &CheckoutChoices<'_>) -> CheckoutResult {
    let (checkout, repo) = (live.checkout, live.checkout.repo);
    let kept_dirs = kept_within(repo, choices.keep);
    let first = skipped_within(repo, live.exclude_dirs, &kept_dirs, &[INSTALLED_DIR]);
    let mut reads = vec![live.scan.read(repo, None)];
    let to_review = ToReview::before_a_run(repo, &reads[0].suspicious);
    reads.extend(kept_dirs.iter().chain(&first).map(|folder| live.scan.read(repo, Some(folder))));
    let mut scan_error = if reads.iter().any(|read| read.unread) { NOT_READ_IN_FULL.to_string() } else { String::new() };
    let (copies_removed, copies_left) = (live.remove_kept_copies)();
    let copies_behind_a_link = copies_behind_a_link(repo);
    let every_first: Vec<Finding> = reads.iter().flat_map(|read| read.findings.clone()).collect();
    let linked = LinkedFolders::in_checkout(checkout.git, repo, &every_first);
    let opened_in_the_last_commit = opened_in_the_last_commit(checkout.git, repo);
    let first_ways = ways_in_the_index(checkout.git, repo);
    let is_every_link_followed = opened_in_the_last_commit.is_some() && first_ways.is_some();
    let (opened_in_the_last_commit, first_ways) = (opened_in_the_last_commit.unwrap_or_default(), first_ways.unwrap_or_default());
    let last_commit = AgainstTheLastCommit::read(checkout, &opened_in_the_last_commit, live.judge).filter(|_| is_every_link_followed);
    let links_to_payloads = last_commit.as_ref().and_then(|last| last.links_to_take_out(&first_ways)).unwrap_or_default();
    let still_opened = |ways: Option<Vec<NamedWay>>| last_commit.as_ref().zip(ways).and_then(|(last, ways)| last.still_opened(&ways)).unwrap_or_else(|| LINKS_UNREAD.to_string());
    let opened_in_the_index = files_opened(&first_ways);
    let no_longer_opened = opened_in_the_last_commit.clone().no_longer_opened(repo);
    let linked_or_committed = linked.clone().and(&no_longer_opened);
    let every_name = linked_or_committed.clone().and(&opened_in_the_index);
    let judge: &dyn ContentJudge = &ByEveryName { judge: live.judge, linked: &linked_or_committed };
    let judge_by_every_name = ByEveryName { judge: live.judge, linked: &every_name };
    let judge_of_staged: &dyn ContentJudge = &WithLinksToPayloads { judge: &judge_by_every_name, links: &links_to_payloads };
    let mut findings = confirmed_once(&reads, &linked, judge);
    let confirmed_behind_links = LinkedFolders::behind_findings(repo, &every_first);
    let infected_behind_links = InfectedBehindLinks::among(repo, &every_first, judge).and_stored(repo, &no_longer_opened.clone().and(&opened_in_the_index.no_longer_opened(repo)), live.judge);
    let settings = (live.take_settings)(&every_first);
    let stored = StoredContent::new(checkout.git, repo, judge);
    let stored_in_the_index = StoredContent::new(checkout.git, repo, judge_of_staged);
    let (staged_payloads, mut committed_payloads, index_unread) = index_payloads(&checkout, &stored, &stored_in_the_index);
    committed_payloads = once(committed_payloads.into_iter().chain(committed_payloads_among(&checkout, &stored, no_longer_opened.files())));
    let on_disk: BTreeSet<SurrogateText> = findings.iter().map(path_of).collect();
    let staged_only: Vec<SurrogateText> = staged_payloads.into_iter().filter(|path| !on_disk.contains(path)).collect();
    if findings.is_empty() && staged_only.is_empty() && !choices.base_confirmed {
        let (behind_a_link, unjudged_links) = payloads_behind_links(&checkout, judge);
        let removed = LiveResult { left_behind: infected_behind_links.left(repo), ..LiveResult::default() };
        return CheckoutResult { suspicious: to_review.left(repo), removed, failure: still_opened(Some(first_ways)), behind_a_link, unjudged_links, scan_error, index_unread, cleared: committed_payloads, copies_removed, copies_left, copies_behind_a_link, linked: every_name, confirmed_behind_links, behind_links_git_does_not_store: opened_by_links_git_does_not_store(checkout.git, repo), ..CheckoutResult::default() };
    }
    let left_out_before = left_out_by_a_sparse_checkout(checkout.git, repo);
    let limit = live.max_file_bytes;
    let mut payload_digests: HashSet<Vec<u8>> = digests(repo, &findings, limit);
    payload_digests.extend(stored.confirmed_digests());
    payload_digests.extend(stored_in_the_index.confirmed_digests());
    links_to_payloads.iter().for_each(|(_, target)| _ = payload_digests.remove(&Sha256::digest(target).to_vec()));
    let (mut report, mut failure): (Option<Report>, String) = (None, String::new());
    let (mut theirs, mut present): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    let mut blocker = can_hold(&checkout);
    if blocker.is_empty() {
        match uncommitted(&checkout) {
            Ok(listed) => theirs = listed,
            Err(error) => blocker = format!("git could not list it ({error})"),
        }
    }
    let on_disk_now = |path: &[u8]| std::fs::symlink_metadata(repo.join(path_of_bytes_lossy(path))).is_ok();
    if !blocker.is_empty() {
        failure = format!("the installed tree was left, because your uncommitted work could not be held: {blocker}");
    } else if !scan_error.is_empty() {
        present = theirs.iter().filter(|path| on_disk_now(path)).cloned().collect();
        failure = "the installed tree was left, because your checkout was not read in full".to_string();
    } else {
        present = theirs.iter().filter(|path| on_disk_now(path)).cloned().collect();
        match remove_installed(repo, choices.remove_lockfiles, choices.lockfile_roots, choices.keep) {
            Ok(done) => report = Some(done),
            Err(error) => failure = format!("could not remove the installed tree ({error})"),
        }
    }
    let skipped: Vec<SurrogateText> = if report.is_some() && failure.is_empty() {
        skipped_within(repo, live.exclude_dirs, &kept_dirs, &[]).into_iter().filter(|folder| !first.contains(folder)).collect()
    } else {
        Vec::new()
    };
    let later: Vec<_> = skipped.iter().map(|folder| live.scan.read(repo, Some(folder))).collect();
    if later.iter().any(|read| read.unread) {
        scan_error = NOT_READ_IN_FULL.to_string();
    }
    let known: BTreeSet<SurrogateText> = findings.iter().map(path_of).collect();
    findings.extend(confirmed_once(&later, &linked, judge).into_iter().filter(|finding| !known.contains(&path_of(finding))));
    payload_digests.extend(digests(repo, &findings, limit));
    let (accepted, condemned): (Vec<Finding>, Vec<Finding>) = findings.iter().cloned().partition(|finding| confirmed_behind_links.leads_to_an_accepted_file(finding, judge));
    let accepted_behind_links = confirmed_behind_links.clone().only(|_, name| accepted.iter().any(|finding| finding.path == *name));
    let (mut removed, not_cleaned) = clean(repo, &condemned, live.markers, judge);
    let own_files: Vec<Finding> = condemned.iter().filter(|finding| !removed.named().contains(&finding.path) && !reached_through_a_link(repo, &finding.path)).cloned().collect();
    let restored = RestoredFiles::read_again(live, repo, (live.restore_own_files)(&own_files));
    removed.stripped.extend(restored.clean.iter().cloned());
    removed.refused.extend(restored.still_carrying.iter().cloned());
    if restored.unread {
        scan_error = NOT_READ_IN_FULL.to_string();
    }
    removed.refused.extend(once(accepted.iter().map(path_of)));
    removed.left_behind = infected_behind_links.left(repo);
    let left_behind_links: Vec<SurrogateText> = removed.unfinished().into_iter().filter(|path| reached_through_a_link(repo, path) || accepted.iter().any(|finding| finding.path == *path)).collect();
    for reason in &not_cleaned {
        failure = joined(&failure, reason);
    }
    if let Some(choose) = choices.choose_dependencies {
        let every: Vec<Finding> = reads.iter().chain(&later).flat_map(|read| read.findings.clone()).collect();
        let chosen = choose(&every);
        let rewritten = drop_dependencies(repo, &chosen, Some(&dropping(&every, &chosen)));
        removed.stripped.extend(manifests_cleared(repo, &every, &rewritten).into_iter().filter(|path| tracked_as_committed(&checkout, path)));
    }
    removed.stripped.extend(texts(&settings.stripped));
    removed.absent.extend(texts(&settings.absent));
    removed.unread.extend(texts(&settings.unread));
    let (committed_behind_links, unjudged_links) = payloads_behind_links(&checkout, judge);
    let behind_a_link = once(committed_behind_links.into_iter().chain(left_behind_links));
    let left_paths: Vec<SurrogateText> = texts(&settings.left_paths).collect();
    let theirs_text: Vec<SurrogateText> = theirs.iter().map(|path| decoded(path)).collect();
    let accounted: BTreeSet<SurrogateText> = theirs_text.iter().chain(&committed_payloads).cloned().collect();
    committed_payloads.extend(removed_committed_payloads(&checkout, &stored, &accounted));
    let read_whole: Vec<SurrogateText> = kept_dirs.iter().chain(&first).chain(&skipped).cloned().collect();
    let unread_paths: Vec<SurrogateText> =
        theirs_text.iter().filter(|path| unread(path, live.exclude_dirs, &read_whole) && lexists(repo, path)).cloned().collect();
    let named: Vec<SurrogateText> = findings
        .iter()
        .map(path_of)
        .chain(removed.named())
        .chain(left_paths.iter().cloned())
        .collect::<BTreeSet<SurrogateText>>()
        .into_iter()
        .collect();
    let acted = !removed.removed.is_empty() || !removed.stripped.is_empty() || report.as_ref().is_some_and(Report::acted);
    let taken: Vec<Vec<u8>> = if blocker.is_empty() { present.into_iter().filter(|path| !on_disk_now(path)).collect() } else { Vec::new() };
    let mut kept = Preserved::default();
    if settings.confirmed_hook_left {
        failure = joined(&failure, HELD_BACK_FOR_A_CONFIRMED_HOOK);
    } else if acted && blocker.is_empty() {
        let bytes = |paths: &[SurrogateText]| paths.iter().filter_map(encoded).collect::<Vec<_>>();
        let named_paths = Named {
            condemned: bytes(&named.iter().chain(&committed_payloads).cloned().collect::<Vec<_>>()),
            removed: taken,
            cleaned: bytes(&removed.stripped),
            unread: bytes(&unread_paths),
        };
        let confirms = |data: &[u8], path: &[u8], is_symlink: bool| {
            payload_digests.contains(&Sha256::digest(data).to_vec())
                || judge_of_staged.confirms(data, &decoded(path).with_surrogates_replaced(), is_symlink).is_some_and(|said| !said.is_empty())
        };
        kept = preserve(checkout, Some(&theirs), &named_paths, Some(&confirms), limit, live.stamp).unwrap_or_else(|error| Preserved {
            reason: format!("git could not list your uncommitted work ({error})"),
            blocked: true,
            ..Preserved::default()
        });
    }
    let left: BTreeSet<&SurrogateText> = left_paths.iter().collect();
    let went_with_a_folder: Vec<SurrogateText> =
        if report.as_ref().is_some_and(Report::acted) { findings.iter().map(path_of).filter(|path| is_absent(repo, path)).collect() } else { Vec::new() };
    let taken_out = || removed.removed.iter().chain(&removed.stripped).chain(&removed.absent).chain(&went_with_a_folder);
    let dealt: BTreeSet<SurrogateText> = taken_out().cloned().chain(removed.unfinished()).filter(|path| !left.contains(path)).collect();
    let cleared: BTreeSet<&SurrogateText> = taken_out().collect();
    let gone = once(named.iter().filter(|path| cleared.contains(path)).cloned().chain(staged_only.iter().cloned()));
    let history_only: Vec<SurrogateText> = committed_payloads.iter().filter(|path| !gone.contains(path)).cloned().collect();
    let (unstaged, untouched) = if settings.confirmed_hook_left { (Vec::new(), false) } else { unstage_confirmed(&checkout, &gone, &stored_in_the_index, &left_out_before) };
    if untouched {
        failure = joined(&failure, "your staged changes could not be rewritten");
    }
    let fresh = StoredContent::new(checkout.git, repo, judge_of_staged);
    let (staged, unasked) = still_staged(&checkout, &gone, &fresh);
    let still_carries = |path: &SurrogateText| carries_where_it_leads(&repo.join(path_of_text(path)?), &path.with_surrogates_replaced(), judge_of_staged);
    let not_taken_out = staged_only.iter().filter(|path| staged.contains(path) || still_carries(path) != Some(false)).cloned().collect();
    CheckoutResult {
        confirmed: findings.len() + staged_only.len(),
        suspicious: to_review.left(repo).into_iter().filter(|finding| restored.still_suspicious(finding)).collect(),
        behind_a_link,
        unjudged_links,
        left_alone: named.iter().filter(|path| !dealt.contains(*path)).cloned().collect(),
        report,
        removed,
        kept,
        failure: joined(&failure, &still_opened(ways_in_the_index(checkout.git, repo))),
        staged,
        not_taken_out,
        cleared: gone.into_iter().chain(history_only).collect(),
        scan_error,
        unstaged,
        index_unread: if unasked.is_empty() { index_unread } else { unasked },
        settings_left: settings.left_reasons.clone(),
        copies_removed,
        copies_left,
        copies_behind_a_link,
        linked: every_name,
        confirmed_behind_links,
        accepted_behind_links,
        behind_links_git_does_not_store: opened_by_links_git_does_not_store(checkout.git, repo),
    }
}
