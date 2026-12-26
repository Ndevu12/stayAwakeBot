//! Tests for the findings of payloads commits wrote, over verdicts held in memory.

use std::collections::{BTreeMap, BTreeSet};

use saw_model::finding::{Confidence, Severity};

use saw_detect::matchers::git_history::{COMMIT_PAYLOAD_VECTOR, CommitPayloads, HistoryNote, PayloadSignatures, Recorded, VersionVerdict, VersionVerdicts, commit_payload_findings};
use saw_detect::signatures::{Signature, load_signatures};
use saw_git::history::reads::{AddedHunk, Entry, HistoryReads, ObjectReads, Replay, ReplayError, WrittenVersion};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// A repository held in memory: the folder its objects are stored in, its blobs and the versions its commits wrote.
struct Stored {
    store: &'static str,
    blobs: BTreeMap<String, String>,
    versions: Vec<WrittenVersion>,
}

impl ObjectReads for Stored {
    fn parents(&self, _commit: &str) -> Option<Vec<String>> {
        None
    }

    fn changed_paths(&self, _base: &str, _target: &str, _diff_filter: &str) -> Option<BTreeSet<SurrogateText>> {
        None
    }

    fn added_text(&self, _base: &str, _target: &str, _path: &SurrogateText) -> Option<String> {
        None
    }

    fn added_hunks(&self, _base: &str, _target: &str, _path: &SurrogateText) -> Option<Vec<AddedHunk>> {
        None
    }

    fn merged_with_base(&self, _ours: &str, _base: &str, _theirs: &str) -> Option<String> {
        None
    }

    fn entry_at(&self, _treeish: &str, _path: &SurrogateText) -> Option<Option<Entry>> {
        None
    }

    fn entries_at(&self, _treeish: &str, _paths: Option<&[SurrogateText]>) -> Option<Vec<(SurrogateText, Entry)>> {
        None
    }

    fn blob_text(&self, oid: &str) -> Option<String> {
        self.blobs.get(oid).cloned()
    }

    fn blob_sizes(&self, oids: &[String]) -> Option<BTreeMap<String, u64>> {
        oids.iter().map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.len() as u64))).collect()
    }

    fn read_blobs(&self, oids: &[String], _largest: u64, _total: u64) -> BTreeMap<String, Vec<u8>> {
        oids.iter().filter_map(|oid| self.blob_text(oid).map(|text| (oid.clone(), text.into_bytes()))).collect()
    }

    fn merge_base(&self, _commits: &[String]) -> String {
        String::new()
    }
}

impl HistoryReads for Stored {
    fn objects(&self) -> &dyn ObjectReads {
        self
    }

    fn is_git_repo(&self) -> bool {
        true
    }

    fn merge_commits(&self) -> Option<Vec<String>> {
        Some(Vec::new())
    }

    fn written_versions(&self) -> Option<Vec<WrittenVersion>> {
        Some(self.versions.clone())
    }

    fn object_store(&self) -> Option<String> {
        Some(self.store.to_string())
    }

    fn replay(&self) -> Result<Box<dyn Replay + '_>, ReplayError> {
        Err(ReplayError::Unavailable("no replay in memory".into()))
    }

    fn blob_id_at(&self, _revision: &str, _path: &SurrogateText) -> Option<String> {
        None
    }

    fn tree_asked(&self, _revision: &str) -> bool {
        false
    }

    fn author_email(&self, _commit: &str) -> Option<String> {
        None
    }

    fn refs_containing(&self, _commit: &str) -> Option<Vec<String>> {
        None
    }
}

/// The severity and confidence a judgement gave each signature it named, by id.
type Named = BTreeMap<String, (Severity, Confidence)>;

/// The verdicts a judgement of the stored versions gave, by blob: the signatures named, or None for a version not read.
struct Judged(BTreeMap<&'static str, Option<Named>>);

impl VersionVerdicts for Judged {
    fn verdict(&self, _path: &str, blob: &str) -> VersionVerdict {
        match self.0.get(blob) {
            Some(Some(named)) => VersionVerdict::Read(named.clone()),
            _ => VersionVerdict::Unread,
        }
    }
}

/// Build a loader's seed variable from parts.
fn payload() -> String {
    format!("var _{}_ab12 = 1;\n", "$")
}

fn version(commit: &str, blob: &str, before: Option<&str>) -> WrittenVersion {
    WrittenVersion { commit: commit.into(), path: SurrogateText::Text("index.js".into()), blob: blob.into(), before: before.map(String::from) }
}

fn stored(blobs: &[(&str, String)], versions: Vec<WrittenVersion>) -> Stored {
    Stored { store: "/one/objects", blobs: blobs.iter().map(|(blob, text)| (blob.to_string(), text.clone())).collect(), versions }
}

/// The packaged signatures.
fn signatures() -> Vec<Signature> {
    load_signatures(None).expect("the packaged signatures load").every_signature().into_iter().cloned().collect()
}

/// The id of the first payload signature a version of `index.js` is held to.
fn held_at_index_js(signatures: &[Signature]) -> String {
    PayloadSignatures::new(signatures, &[]).expect("the signatures read").at("index.js").expect("index.js is held to signatures")[0].id()
}

fn named(ids: &[&str]) -> Option<BTreeMap<String, (Severity, Confidence)>> {
    named_at(ids, Severity::Critical)
}

/// The verdict naming each signature at one severity, confirmed.
fn named_at(ids: &[&str], severity: Severity) -> Option<BTreeMap<String, (Severity, Confidence)>> {
    Some(ids.iter().map(|id| (id.to_string(), (severity, Confidence::Confirmed))).collect())
}

/// Attribute the verdicts to the commits that wrote them: the commits named, the reads it could not make and its notes.
fn attributed(history: &Stored, judged: &Judged) -> (Vec<String>, Vec<String>, Vec<HistoryNote>) {
    let signatures = signatures();
    let held_to = PayloadSignatures::new(&signatures, &[]).expect("the signatures read");
    let mut found = CommitPayloads::default();
    commit_payload_findings(history, &history.versions, &held_to, judged, &mut found);
    assert!(found.findings.iter().all(|finding| finding.vector.as_deref() == Some(COMMIT_PAYLOAD_VECTOR)));
    let commits = found.findings.into_iter().filter_map(|finding| finding.commit_sha).collect();
    let mut unread = Vec::new();
    let mut notes = Vec::new();
    for recorded in found.recorded {
        match recorded {
            Recorded::Unread(why) => unread.push(why),
            Recorded::Note(note) => notes.push(note),
        }
    }
    (commits, unread, notes)
}

#[test]
fn a_payload_is_reported_at_the_severity_the_judgement_gave_it_never_a_fixed_critical() {
    let signatures = signatures();
    let id = held_at_index_js(&signatures);
    let held_to = PayloadSignatures::new(&signatures, &[]).expect("the signatures read");
    let history = stored(&[("b1", "console.log(1);\n".to_string())], vec![version("c1", "b1", None)]);
    let mut found = CommitPayloads::default();
    commit_payload_findings(&history, &history.versions, &held_to, &Judged(BTreeMap::from([("b1", named_at(&[&id], Severity::Medium))])), &mut found);
    let judged: Vec<(Severity, Confidence)> = found.findings.iter().map(|finding| (finding.severity, finding.confidence)).collect();
    assert_eq!(judged, vec![(Severity::Medium, Confidence::Confirmed)]);
}

#[test]
fn a_version_judged_clean_is_never_flagged_whatever_it_holds() {
    let history = stored(&[("b1", payload())], vec![version("c1", "b1", None)]);
    let (commits, unread, notes) = attributed(&history, &Judged(BTreeMap::from([("b1", named(&[]))])));
    assert!(commits.is_empty() && unread.is_empty() && notes.is_empty(), "{commits:?} {unread:?} {notes:?}");
}

#[test]
fn a_version_judged_to_hold_a_payload_is_flagged_on_the_commit_that_wrote_it() {
    let id = held_at_index_js(&signatures());
    let history = stored(&[("b1", "console.log(1);\n".to_string())], vec![version("c1", "b1", None)]);
    let (commits, _, _) = attributed(&history, &Judged(BTreeMap::from([("b1", named(&[&id]))])));
    assert_eq!(commits, vec!["c1".to_string()]);
}

#[test]
fn a_payload_the_parent_version_was_judged_to_hold_is_not_the_commits() {
    let id = held_at_index_js(&signatures());
    let history = stored(&[], vec![version("c1", "b1", None), version("c2", "b2", Some("b1"))]);
    let (commits, _, _) = attributed(&history, &Judged(BTreeMap::from([("b1", named(&[&id])), ("b2", named(&[&id]))])));
    assert_eq!(commits, vec!["c1".to_string()]);
}

#[test]
fn a_signature_the_path_is_not_held_to_is_never_attributed() {
    let history = stored(&[], vec![version("c1", "b1", None)]);
    let (commits, _, _) = attributed(&history, &Judged(BTreeMap::from([("b1", named(&["a-signature-no-path-is-held-to"]))])));
    assert!(commits.is_empty(), "{commits:?}");
}

#[test]
fn an_unread_version_adds_a_note_and_names_no_commit() {
    let history = stored(&[], vec![version("c1", "b1", None)]);
    let (commits, _, notes) = attributed(&history, &Judged(BTreeMap::from([("b1", None)])));
    assert!(commits.is_empty(), "{commits:?}");
    assert!(matches!(notes.as_slice(), [HistoryNote::NotKnownClean(_)]), "{notes:?}");
}

#[test]
fn an_unreadable_parent_is_noted_only_where_a_payload_needs_it() {
    let id = held_at_index_js(&signatures());
    let versions = vec![version("c1", "b1", Some("gone1")), version("c2", "b2", Some("gone2"))];
    let history = stored(&[], versions);
    let (commits, unread, notes) = attributed(&history, &Judged(BTreeMap::from([("b1", named(&[&id])), ("b2", named(&[]))])));
    assert!(commits.is_empty(), "{commits:?}");
    assert_eq!(unread, vec!["commit c1: index.js could not be read".to_string()]);
    assert!(notes.is_empty(), "{notes:?}");
}
