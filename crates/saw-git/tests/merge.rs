//! Tests for how git reads one merge, over a repository held in memory.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::merge::{
    CLEAN_DEVIATION, ConflictTexts, HistoryError, JudgedResolutions, Limits, Liveness, MergeChecks, MergeEvidence, ParentsWrote, PayloadCheck, RESOLUTION_WROTE_PREFIX, ReadBudget, Unread, introduced_liveness, resolution_reason,
    loosely,
    merge_evidence,
};
use saw_git::history::reads::{AddedHunk, AutoMerge, ConflictVersions, Entry, HistoryReads, ObjectReads, Replay, ReplayError, WrittenVersion};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::PatternError;
use saw_utils::program_text::decoded_text;
use saw_utils::text_forms::listed;

/// A repository held in memory: each commit's parents, each commit or tree's files, and the clean
/// merge git would write.
#[derive(Default)]
struct StandIn {
    parents: BTreeMap<String, Vec<String>>,
    trees: BTreeMap<String, BTreeMap<String, String>>,
    clean_merge: Option<AutoMerge>,
    unreadable_changes: bool,
    replay_error: Option<ReplayError>,
    hunk_reads: std::cell::Cell<usize>,
    unreadable_hunks: std::cell::Cell<bool>,
    unreadable_blobs: BTreeSet<String>,
}

/// The text a stand-in tree holds where a submodule is: an entry with no blob of its own.
const SUBMODULE: &str = "\0submodule";

/// Name the entry a stand-in tree holds for a path's text: a submodule's commit, or a file's blob.
fn entry_for(treeish: &str, path: &str, text: &str) -> Entry {
    match text {
        SUBMODULE => Entry { mode: "160000".into(), oid: "1234567890123456789012345678901234567890".into() },
        _ => Entry { mode: "100644".into(), oid: format!("{treeish}:{path}") },
    }
}

impl StandIn {
    /// Store files at a commit or tree. Takes the commit or tree and the files. Returns the repository.
    fn with(mut self, treeish: &str, files: &[(&str, &str)]) -> StandIn {
        self.trees.insert(treeish.into(), files.iter().map(|(path, text)| (path.to_string(), text.to_string())).collect());
        self
    }

    /// Record a commit's parents. Takes the commit and its parents. Returns the repository.
    fn merged(mut self, merge: &str, parents: &[&str]) -> StandIn {
        self.parents.insert(merge.into(), parents.iter().map(|parent| parent.to_string()).collect());
        self
    }

    /// Read the files a commit or tree stores. Takes it. Returns them by path, none when it is unknown.
    fn files(&self, treeish: &str) -> BTreeMap<String, String> {
        self.trees.get(treeish).cloned().unwrap_or_default()
    }
}

impl ObjectReads for StandIn {
    fn parents(&self, commit: &str) -> Option<Vec<String>> {
        self.parents.get(commit).cloned()
    }

    fn changed_paths(&self, base: &str, target: &str, _diff_filter: &str) -> Option<BTreeSet<SurrogateText>> {
        let before = self.files(base);
        (!self.unreadable_changes).then(|| self.files(target).into_iter().filter(|(path, text)| before.get(path) != Some(text)).map(|(path, _)| SurrogateText::Text(path)).collect())
    }

    fn added_text(&self, base: &str, target: &str, path: &SurrogateText) -> Option<String> {
        let path = path.as_str()?;
        let before = self.files(base).get(path).cloned().unwrap_or_default();
        let after = self.files(target).get(path).cloned().unwrap_or_default();
        let kept: BTreeSet<&str> = before.lines().collect();
        Some(after.lines().filter(|line| !kept.contains(line)).map(|line| format!("{line}\n")).collect())
    }

    fn added_hunks(&self, base: &str, target: &str, path: &SurrogateText) -> Option<Vec<AddedHunk>> {
        self.hunk_reads.set(self.hunk_reads.get() + 1);
        if self.unreadable_hunks.get() {
            return None;
        }
        let old_end = self.files(base).get(path.as_str()?).map_or(0, |text| text.lines().count());
        let lines = self.added_text(base, target, path)?.lines().map(String::from).collect();
        Some(vec![AddedHunk { old_start: 0, old_end, lines }])
    }

    fn merged_with_base(&self, _ours: &str, _base: &str, _theirs: &str) -> Option<String> {
        None
    }

    fn entry_at(&self, treeish: &str, path: &SurrogateText) -> Option<Option<Entry>> {
        let path = path.as_str()?;
        Some(self.files(treeish).get(path).map(|text| entry_for(treeish, path, text)))
    }

    fn entries_at(&self, treeish: &str, paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
        let files = self.files(treeish);
        let wanted = |path: &SurrogateText| paths.is_none_or(|paths| paths.contains(path));
        let named = files.iter().map(|(path, text)| (SurrogateText::Text(path.clone()), entry_for(treeish, path, text)));
        Some(named.filter(|(path, _)| wanted(path)).collect())
    }

    fn blob_text(&self, oid: &str) -> Option<String> {
        if self.unreadable_blobs.contains(oid) {
            return None;
        }
        let (treeish, path) = oid.split_once(':')?;
        self.files(treeish).get(path).cloned()
    }

    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>> {
        oids.iter().map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.len() as u64))).collect()
    }

    fn read_blobs(&self, oids: &[String], _largest: u64, _total: u64) -> BTreeMap<String, Vec<u8>> {
        oids.iter().filter_map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.into_bytes()))).collect()
    }

    fn merge_base(&self, _commits: &[String]) -> String {
        "base".into()
    }
}

impl Replay for StandIn {
    fn objects(&self) -> &dyn ObjectReads {
        self
    }

    fn merge_tree(&self, _first: &str, _second: &str) -> Option<AutoMerge> {
        self.clean_merge.clone()
    }
}

impl HistoryReads for StandIn {
    fn objects(&self) -> &dyn ObjectReads {
        self
    }

    fn is_git_repo(&self) -> bool {
        true
    }

    fn merge_commits(&self) -> Option<Vec<String>> {
        Some(self.parents.iter().filter(|(_, parents)| parents.len() > 1).map(|(merge, _)| merge.clone()).collect())
    }

    fn written_versions(&self) -> Option<Vec<WrittenVersion>> {
        Some(Vec::new())
    }

    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError> {
        Err(self.replay_error.clone().unwrap_or_else(|| ReplayError::Unavailable("no replay in memory".into())))
    }

    fn blob_id_at(&self, revision: &str, path: &SurrogateText) -> Option<String> {
        self.files(revision).get(&path.with_surrogates_replaced()).cloned()
    }

    fn tree_asked(&self, revision: &str) -> bool {
        self.trees.contains_key(revision)
    }

    fn author_email(&self, _commit: &str) -> Option<String> {
        None
    }

    fn refs_containing(&self, _commit: &str) -> Option<Vec<String>> {
        None
    }
}

/// Name no loader in any hunk. Takes the hunk. Returns None.
fn no_loader(_hunk: &str) -> Result<Option<String>, PatternError> {
    Ok(None)
}

/// Name a hunk holding PACKED as packed. Takes the path, the hunk and the file before it. Returns the reason.
fn packed(_path: &str, hunk: &str, _before: &str) -> Result<Option<String>, PatternError> {
    Ok(hunk.contains("PACKED").then(|| "packed".to_string()))
}

/// Read one merge with no loader and no payload check, replaying it through the repository itself.
fn evidence(repo: &StandIn, merge: &str) -> Result<MergeEvidence<()>, HistoryError> {
    evidence_judged(repo, merge, None)
}

/// Read one merge as `evidence` does, keeping its conflict resolutions' judgements in the ones given.
fn evidence_judged(repo: &StandIn, merge: &str, judged: Option<&JudgedResolutions>) -> Result<MergeEvidence<()>, HistoryError> {
    let limits = Limits::default();
    let checks = MergeChecks { loader: &no_loader, obfuscation: &packed, payload: None, limits: &limits, judged };
    merge_evidence(repo, merge, Some(repo), &checks, &ReadBudget::new(&limits), &|_| {})
}

/// Read one merge as `evidence` does, with no replay repository made for the scan. Takes the
/// repository and the merge. Returns the evidence or error, and the warnings left.
fn evidence_without_replay(repo: &StandIn, merge: &str) -> (Result<MergeEvidence<()>, HistoryError>, Vec<String>) {
    let limits = Limits::default();
    let checks = MergeChecks { loader: &no_loader, obfuscation: &packed, payload: None, limits: &limits, judged: None };
    let warnings = std::cell::RefCell::new(Vec::new());
    let read = merge_evidence(repo, merge, None, &checks, &ReadBudget::new(&limits), &|warning| warnings.borrow_mut().push(warning));
    (read, warnings.into_inner())
}

/// Build two parents whose clean merge adds b.js beside app.js. Returns the repository, its merge unrecorded.
fn two_sides() -> StandIn {
    StandIn::default()
        .with("one", &[("app.js", "a\n")])
        .with("two", &[("app.js", "a\n"), ("b.js", "b\n")])
        .with("clean", &[("app.js", "a\n"), ("b.js", "b\n")])
        .merged("merge", &["one", "two"])
}

#[test]
fn a_merge_whose_parents_cannot_be_read_is_named_by_its_first_twelve_characters() {
    let repo = StandIn::default();
    assert_eq!(evidence(&repo, "0123456789abcdef"), Err(HistoryError::Unread(Unread("merge 0123456789ab".into()))));
}

#[test]
fn a_commit_with_one_parent_brings_nothing_in() {
    let repo = StandIn::default().with("c", &[("x", "PACKED\n")]).merged("c", &["p"]);
    assert_eq!(evidence(&repo, "c"), Ok(MergeEvidence::default()));
}

#[test]
fn a_merge_that_records_the_clean_merge_is_not_flagged() {
    let repo = StandIn { clean_merge: Some(AutoMerge { tree: "clean".into(), conflicted: BTreeMap::new() }), ..two_sides() }.with("merge", &[("app.js", "a\n"), ("b.js", "b\n")]);
    assert_eq!(evidence(&repo, "merge").map(|read| read.flagged), Ok(BTreeMap::new()));
}

#[test]
fn an_edit_where_the_clean_merge_did_not_conflict_is_flagged_as_one_git_cannot_produce() {
    let repo = StandIn { clean_merge: Some(AutoMerge { tree: "clean".into(), conflicted: BTreeMap::new() }), ..two_sides() }
        .with("merge", &[("app.js", "a\nsteal()\n"), ("b.js", "b\n")]);
    let flagged = evidence(&repo, "merge").map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.get(&SurrogateText::from("app.js")).map(String::as_str), Some(CLEAN_DEVIATION));
}

/// Build two parents that conflict at app.js, the clean merge holding both sides and the merge unrecorded.
fn conflicting_sides() -> StandIn {
    let versions = ConflictVersions { base: None, ours: Some("one:app.js".into()), theirs: Some("two:app.js".into()) };
    let conflicted = AutoMerge { tree: "clean".into(), conflicted: BTreeMap::from([("app.js".into(), versions)]) };
    StandIn { clean_merge: Some(conflicted), ..StandIn::default() }
        .with("one", &[("app.js", "main side\n")])
        .with("two", &[("app.js", "feat side\n")])
        .with("clean", &[("app.js", "<<<<<<< one\nmain side\n=======\nfeat side\n>>>>>>> two\n")])
        .merged("merge", &["one", "two"])
}

#[test]
fn a_conflict_resolved_from_what_the_sides_wrote_is_not_flagged() {
    let honest = conflicting_sides().with("merge", &[("app.js", "feat side\nmain side\n")]);
    assert_eq!(evidence(&honest, "merge").map(|read| read.flagged), Ok(BTreeMap::new()));
}

#[test]
fn a_conflict_resolution_that_writes_text_no_version_holds_is_flagged() {
    let edited = conflicting_sides().with("merge", &[("app.js", "feat side\nmain side\nconst stolen = readSecrets();\n")]);
    let flagged = evidence(&edited, "merge").map(|read| read.flagged).unwrap_or_default();
    let reason = format!("{RESOLUTION_WROTE_PREFIX} text no version of the conflict holds: const, readSecrets, stolen");
    assert_eq!(flagged.get(&SurrogateText::from("app.js")), Some(&reason));
}

#[test]
fn a_later_round_reuses_a_conflict_resolution_judged_in_the_same_object_store() {
    let edited = conflicting_sides().with("merge", &[("app.js", "feat side\nmain side\nconst stolen = readSecrets();\n")]);
    let judged = JudgedResolutions::default();
    let first = evidence_judged(&edited, "merge", Some(&judged));
    assert!(first.as_ref().is_ok_and(|read| !read.flagged.is_empty()), "{first:?}");
    let reads = edited.hunk_reads.get();
    assert_eq!(evidence_judged(&edited, "merge", Some(&judged)), first);
    assert_eq!(edited.hunk_reads.get(), reads, "a later round read the resolution again");
    assert_eq!(evidence_judged(&edited, "merge", Some(&JudgedResolutions::default())), first);
    assert_eq!(edited.hunk_reads.get(), reads * 2, "another object store's judgements were reused");
}

#[test]
fn a_conflict_resolution_that_could_not_be_read_is_read_again_in_a_later_round() {
    let edited = conflicting_sides().with("merge", &[("app.js", "feat side\nmain side\nconst stolen = readSecrets();\n")]);
    let judged = JudgedResolutions::default();
    edited.unreadable_hunks.set(true);
    let unread = evidence_judged(&edited, "merge", Some(&judged));
    assert_eq!(unread.map(|read| (read.flagged, read.resolutions_unread)), Ok((BTreeMap::new(), vec![Unread("app.js".into())])));
    edited.unreadable_hunks.set(false);
    let read = evidence_judged(&edited, "merge", Some(&judged));
    assert!(read.as_ref().is_ok_and(|read| !read.flagged.is_empty()), "{read:?}");
}

#[test]
fn an_obfuscated_conflict_resolution_is_flagged_as_obfuscated() {
    let packed = conflicting_sides().with("merge", &[("app.js", "feat side\nmain side PACKED\n")]);
    let flagged = evidence(&packed, "merge").map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.get(&SurrogateText::from("app.js")).map(String::as_str), Some("obfuscated merge-introduced hunk: packed"));
}

#[test]
fn a_file_no_parent_has_is_flagged_as_absent_from_every_parent() {
    let repo = StandIn { clean_merge: Some(AutoMerge { tree: "clean".into(), conflicted: BTreeMap::new() }), ..two_sides() }
        .with("merge", &[("app.js", "a\n"), ("b.js", "b\n"), ("new.js", "x\n")]);
    let flagged = evidence(&repo, "merge").map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.get(&SurrogateText::from("new.js")).map(String::as_str), Some("introduced file absent from every parent (review-evading)"));
}

#[test]
fn a_merge_of_more_than_two_parents_is_read_against_its_first_parent_as_if_every_path_conflicted() {
    let repo = StandIn::default()
        .with("one", &[("app.js", "a\n")])
        .with("merge", &[("app.js", "a\nPACKED\n"), ("calm.js", "c\n")])
        .with("three", &[("calm.js", "c\n")])
        .merged("merge", &["one", "two", "three"]);
    let flagged = evidence(&repo, "merge").map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.keys().collect::<Vec<_>>(), [&SurrogateText::from("app.js")]);
}

/// Names a file holding PAYLOAD as carrying one.
struct PayloadText;

impl PayloadCheck for PayloadText {
    type Payload = ();

    fn check(&self, _path: &str, merged: &str, _earlier: &mut dyn FnMut() -> Result<Vec<String>, HistoryError>, _parents: &ParentsWrote<'_>) -> Result<Option<()>, HistoryError> {
        Ok(merged.contains("PAYLOAD").then_some(()))
    }
}

/// Read one merge with no replay, checking each file for PAYLOAD.
fn evidence_with_payloads(repo: &StandIn, merge: &str) -> Result<MergeEvidence<()>, HistoryError> {
    evidence_replayed_with_payloads(repo, merge, None)
}

/// Read one merge through the replay given, checking each file for PAYLOAD.
fn evidence_replayed_with_payloads(repo: &StandIn, merge: &str, replay: Option<&dyn Replay>) -> Result<MergeEvidence<()>, HistoryError> {
    let limits = Limits::default();
    let checks = MergeChecks { loader: &no_loader, obfuscation: &packed, payload: Some(&PayloadText as &dyn PayloadCheck<Payload = ()>), limits: &limits, judged: None };
    merge_evidence(repo, merge, replay, &checks, &ReadBudget::new(&limits), &|_| {})
}

#[test]
fn a_conflict_resolution_git_cannot_read_leaves_the_rest_of_the_paths_judgement_standing() {
    let deleted = ConflictVersions { base: Some("gone".into()), ours: Some("one:.gitignore".into()), theirs: None };
    let repo = StandIn {
        clean_merge: Some(AutoMerge { tree: "clean".into(), conflicted: BTreeMap::from([(SurrogateText::from(".gitignore"), deleted)]) }),
        unreadable_blobs: BTreeSet::from(["gone".to_string(), "merge:.gitignore".to_string()]),
        ..StandIn::default()
    }
    .with("one", &[(".gitignore", "node_modules/\n")])
    .with("two", &[])
    .with("clean", &[(".gitignore", "node_modules/\n")])
    .with("merge", &[(".gitignore", "node_modules/\nPAYLOAD\n")])
    .merged("merge", &["one", "two"]);
    let read = evidence_replayed_with_payloads(&repo, "merge", Some(&repo)).expect("the merge is read");
    assert_eq!((read.unjudged, read.resolutions_unread), (Vec::new(), vec![Unread(".gitignore".into())]));
    assert_eq!(read.unread, vec![".gitignore".to_string()]);
}

#[test]
fn a_parent_holding_a_path_as_a_submodule_holds_no_file_text_there_and_every_path_is_judged() {
    let repo = StandIn::default()
        .with("one", &[("app.js", "a\n"), (".gitignore", "node_modules/\n")])
        .with("two", &[("app.js", SUBMODULE), (".gitignore", "node_modules/\n")])
        .with("merge", &[("app.js", "a\nextra line\n"), (".gitignore", "node_modules/\nPAYLOAD\n")])
        .merged("merge", &["one", "two"]);
    let read = evidence_with_payloads(&repo, "merge").expect("the merge is read");
    assert_eq!(read.unjudged, Vec::<Unread>::new());
    assert!(read.flagged.get(&SurrogateText::from("app.js")).is_some_and(|reason| reason.starts_with(RESOLUTION_WROTE_PREFIX)), "{read:?}");
    assert_eq!(read.payloads.keys().collect::<Vec<_>>(), [&SurrogateText::from(".gitignore")]);
}

#[test]
fn a_path_that_cannot_be_read_is_named_unread_beside_the_payload_another_path_carries() {
    let repo = StandIn { unreadable_blobs: BTreeSet::from(["one:app.js".to_string()]), ..StandIn::default() }
        .with("one", &[("app.js", "a\n"), (".gitignore", "node_modules/\n")])
        .with("two", &[("app.js", "a\n"), (".gitignore", "node_modules/\n")])
        .with("merge", &[("app.js", "a\nextra line\n"), (".gitignore", "node_modules/\nPAYLOAD\n")])
        .merged("merge", &["one", "two", "three"]);
    let read = evidence_with_payloads(&repo, "merge").expect("the merge is read");
    assert_eq!(read.unjudged, vec![Unread("app.js".into())]);
    assert_eq!(read.payloads.keys().collect::<Vec<_>>(), [&SurrogateText::from(".gitignore")]);
}

#[test]
fn a_merge_git_cannot_replay_is_read_against_its_first_parent() {
    let repo = two_sides().with("merge", &[("app.js", "a\nPACKED\n"), ("b.js", "b\n")]);
    let flagged = evidence(&repo, "merge").map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.get(&SurrogateText::from("app.js")).map(String::as_str), Some("obfuscated merge-introduced hunk: packed"));
}

#[test]
fn a_replay_main_cannot_borrow_leaves_its_warning_and_reads_against_the_first_parent() {
    let unavailable = ReplayError::Unavailable("saw: the clean merge could not be replayed for /repo: why".into());
    let repo = StandIn { replay_error: Some(unavailable), ..two_sides() }.with("merge", &[("app.js", "a\nPACKED\n"), ("b.js", "b\n")]);
    let (read, warnings) = evidence_without_replay(&repo, "merge");
    assert_eq!(warnings, ["saw: the clean merge could not be replayed for /repo: why"]);
    let flagged = read.map(|read| read.flagged).unwrap_or_default();
    assert_eq!(flagged.get(&SurrogateText::from("app.js")).map(String::as_str), Some("obfuscated merge-introduced hunk: packed"));
}

#[test]
fn a_replay_that_fails_where_main_raises_stops_the_merge_with_no_fallback() {
    let repo = StandIn { replay_error: Some(ReplayError::Failed("no scratch folder".into())), ..two_sides() }.with("merge", &[("app.js", "a\nPACKED\n")]);
    let (read, warnings) = evidence_without_replay(&repo, "merge");
    assert_eq!(read, Err(HistoryError::ReplayFailed("no scratch folder".into())));
    assert!(warnings.is_empty());
}

#[test]
fn a_merge_whose_changes_cannot_be_listed_is_named_by_its_first_twelve_characters() {
    let repo = StandIn { unreadable_changes: true, ..two_sides() };
    assert_eq!(evidence(&repo, "merge"), Err(HistoryError::Unread(Unread("what merge changes".into()))));
}

#[test]
fn the_budget_refuses_every_read_once_one_asks_more_than_it_holds() {
    let budget = ReadBudget::new(&Limits { scan_files: 2, scan_bytes: 10, ..Limits::default() });
    assert_eq!(budget.take(1, 4, "a"), Ok(()));
    assert_eq!(budget.take(1, 7, "b"), Err(Unread("b".into())));
    assert_eq!(budget.take(0, 0, "c"), Ok(()));
    assert_eq!(budget.take(1, 0, "d"), Err(Unread("d".into())));
}

#[test]
fn liveness_compares_the_blob_the_merge_recorded_with_the_one_at_head() {
    let repo = StandIn::default().with("merge", &[("kept", "k"), ("edited", "e"), ("gone", "g")]).with("HEAD", &[("kept", "k"), ("edited", "e2")]);
    assert_eq!(introduced_liveness(&repo, "merge", &"kept".into()), Liveness::Present);
    assert_eq!(introduced_liveness(&repo, "merge", &"edited".into()), Liveness::Changed);
    assert_eq!(introduced_liveness(&repo, "merge", &"gone".into()), Liveness::Gone);
    assert_eq!(introduced_liveness(&repo, "merge", &"never".into()), Liveness::Unknown);
    assert_eq!(introduced_liveness(&StandIn::default().with("merge", &[("x", "x")]), "merge", &"x".into()), Liveness::Unknown);
}

#[test]
fn loose_text_folds_case_and_collapses_spacing() {
    let points = |text: &str| text.chars().map(u32::from).collect::<Vec<_>>();
    assert_eq!(loosely(&points("  Node\t\n SETUP_Straße  ")), points("node setup_strasse"));
}

#[test]
fn git_output_is_read_with_every_line_ending_a_newline_and_bad_bytes_replaced() {
    assert_eq!(decoded_text(b"a\r\nb\rc\xff\n"), "a\nb\nc\u{fffd}\n");
    assert_eq!(listed(&["a'b".to_string(), "c".to_string()]), "[\"a'b\", 'c']");
}

/// Judge one resolution of a file with one conflict between `<x>` and `<y>`, below a clean line `keep();`.
fn written(lines_at: (usize, usize), lines: &[&str], with_base: Option<&str>) -> Option<String> {
    written_beside(lines_at, lines, with_base, &[])
}

/// Judge lines written at a place in the marked file as `written` does, beside the parents' whole files.
fn written_beside(lines_at: (usize, usize), lines: &[&str], with_base: Option<&str>, sides: &[&str]) -> Option<String> {
    let marked = "keep();\n<<<<<<< ours\nexec(cmd);\n=======\nrun(\"https://a.test\", opts);\n>>>>>>> theirs\ntail();\n";
    let texts = ConflictTexts { marked, versions: Vec::new(), with_base, whole_file: false, sides: sides.to_vec() };
    resolution_reason(&texts, &[AddedHunk { old_start: lines_at.0, old_end: lines_at.1, lines: lines.iter().map(|line| line.to_string()).collect() }])
}

#[test]
fn a_resolution_line_is_judged_by_its_conflict_s_versions_strongest_reason_first() {
    let wrote = |reason: &str| Some(format!("{RESOLUTION_WROTE_PREFIX} {reason}"));
    assert_eq!(written((1, 6), &["exec(cmd);", "  run( \"https://a.test\",opts);"], None), None);
    assert_eq!(written((1, 6), &["exec(\"https://a.test\", opts);"], None), wrote("a line no version of the conflict holds: exec(\"https://a.test\", opts);"));
    assert_eq!(written((1, 6), &["const isAdmin = true;"], None), wrote("text no version of the conflict holds: const, isAdmin, true"));
    assert_eq!(written((7, 7), &["exec(cmd);", "steal();"], None), wrote("a line outside every conflict, where git merged cleanly: steal();"));
    assert_eq!(written((7, 7), &["exec(cmd);"], None), None);
    let base = "keep();\n<<<<<<< ours\nexec(cmd);\n||||||| base\nverify(sig);\n=======\nrun(1);\n>>>>>>> theirs\n";
    assert_eq!(written((1, 6), &["verify(sig);"], Some(base)), None);
    assert_eq!(written((1, 6), &["verify(sig);"], None), wrote("text no version of the conflict holds: sig, verify"));
}

#[test]
fn a_resolution_line_a_parent_s_file_holds_elsewhere_is_not_one_the_resolution_wrote() {
    let sides = ["keep();\nexec(cmd);\nlog(\"done\");\ntail();\n", "keep();\nrun(\"https://a.test\", opts);\nhelper(cmd);\ntail();\n"];
    assert_eq!(written_beside((7, 7), &["log(\"done\");"], None, &sides), None);
    assert_eq!(written_beside((1, 6), &["helper(cmd);"], None, &sides), None);
    let wrote = format!("{RESOLUTION_WROTE_PREFIX} a line outside every conflict, where git merged cleanly: steal();");
    assert_eq!(written_beside((7, 7), &["log(\"done\");", "steal();"], None, &sides), Some(wrote));
}
