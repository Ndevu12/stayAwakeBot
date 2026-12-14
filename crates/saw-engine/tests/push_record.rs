//! Tests for the push record: what it keeps across a policy, what it reads back, and where it
//! refuses to read or write.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use saw_engine::ledger::push_record::{MAX_VERIFIED, PushRecord, version_key};
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_platform::env::{Environment, XDG_CACHE_HOME};
use saw_git::{Folders, Git};
use saw_engine::records::Records;
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

struct Ledger {
    _isolated: Isolated,
    git: Git,
    folder: PathBuf,
    record: PathBuf,
    policies: [PolicyFingerprint; 2],
}

impl Ledger {
    fn new(name: &str, cache: &str) -> Ledger {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut inherited: BTreeMap<String, String> = isolated.sandbox().env().variables().clone();
        inherited.insert(XDG_CACHE_HOME.into(), isolated.root().join(cache).display().to_string());
        let environment = Environment::from_variables(inherited.clone());
        let stores = Stores::new(&environment);
        let record = stores.push_record(&isolated.folder("checkout/.git").unwrap());
        let config = isolated.root().join("policy.yml");
        fs::write(&config, "settings:\n  max_file_bytes: 1000\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the current repository", switches: Switches::default() };
        let policy = resolve(&request).policy.expect("a policy");
        let policies = ["1", "2"].map(|digit| policy.fingerprint(&BuildIdentity::from_commit(&digit.repeat(40)).unwrap(), &AdvisoryDatabase::Absent).unwrap());
        Ledger { git: Git::new(folders, saw_platform::env::os_variables_from(&inherited)), folder: stores.records_folder(), record, policies, _isolated: isolated }
    }

    fn records(&self) -> Records<'_> {
        Records::new(&self.folder, &self.git)
    }

    fn load(&self, policy: Option<usize>) -> PushRecord {
        let loaded = PushRecord::load(&self.records(), self.record.clone(), policy.map(|index| &self.policies[index]));
        assert!(loaded.problem.is_none(), "{:?}", loaded.problem);
        loaded.record
    }

    fn seed(&self, text: &str) {
        fs::create_dir_all(self.record.parent().unwrap()).unwrap();
        fs::write(&self.record, text.replace('~', "\\u")).unwrap();
    }

    fn policy_text(&self, index: usize) -> &str {
        self.policies[index].as_text()
    }
}

fn text(written: &str) -> SurrogateText {
    SurrogateText::Text(written.to_string())
}

fn json(written: &str) -> Value {
    loads(&written.replace('~', "\\u")).unwrap()
}

const PENDING: &str = r#"[{"path": "a.js", "oid": "o1", "commit": "c1", "link": true, "role": "served", "extra": {"n": [1, 2.5, null], "~00fc": "~65e5"}}]"#;
const MIXED_PENDING: &str = concat!(
    r#"[{"path": "a", "oid": "o", "commit": "c"}, {"path": 1, "oid": "o", "commit": "c"}, "#,
    r#"{"path": "a", "oid": "o"}, "text", 7]"#,
);
const MIXED_UNLISTED: &str = concat!(
    r#"[{"commit": "c", "role": "r", "parents": []}, {"commit": "c", "role": "r", "parents": ["p", 3]}, "#,
    r#"{"commit": "c", "role": "r", "parents": "p"}, {"commit": "c", "parents": []}, ["list"]]"#,
);
const UNLISTED: &str = r#"[{"commit": "c3", "role": "pushed", "parents": ["p1"], "note": "~00e9"}]"#;

#[test]
fn a_version_is_named_as_main_names_it() {
    assert_eq!(version_key(&text("a.js"), &text("abc")).as_deref(), Some("742929caf6dc6b7ba9c66824b9b3562987aba0d9"));
    let escaped = SurrogateText::CodePoints("dir/\u{fc}".chars().map(u32::from).chain([0xdc80]).chain(".js".chars().map(u32::from)).collect());
    assert_eq!(version_key(&escaped, &text("abc")).as_deref(), Some("34fb81bbda10616f7575e7a658f22bf2cff53695"));
    assert_eq!(version_key(&SurrogateText::CodePoints(vec![0xd800]), &text("abc")), None);
    assert_eq!(version_key(&text("a.js"), &SurrogateText::CodePoints(vec![0xdc80])), None);
}

#[test]
fn a_saved_record_reads_back_whole_under_the_same_policy() {
    let ledger = Ledger::new("same-policy", "cache");
    let mut record = ledger.load(Some(0));
    record.mark_verified(&text("a.js"), &text("o1"));
    record.mark_verified(&text("b.js"), &text("o2"));
    record.pending = json(PENDING).as_list().unwrap().iter().collect();
    record.unlisted = json(UNLISTED).as_list().unwrap().iter().collect();
    record.save(&ledger.records()).unwrap();
    assert_eq!(fs::metadata(&ledger.record).unwrap().permissions().mode() & 0o777, 0o600);
    let read = ledger.load(Some(0));
    assert!(read.is_verified(&text("a.js"), &text("o1")) && read.is_verified(&text("b.js"), &text("o2")));
    assert!(!read.is_verified(&text("a.js"), &text("o2")));
    assert_eq!((read.pending.clone(), read.unlisted.clone()), (record.pending.clone(), record.unlisted.clone()));
    assert_eq!(read.written_form(), record.written_form());
    assert_eq!(fs::read_to_string(&ledger.record).unwrap(), record.written_form().unwrap());
}

#[test]
fn another_policy_drops_the_verified_versions_and_keeps_what_is_still_to_read() {
    let ledger = Ledger::new("other-policy", "cache");
    ledger.seed(&format!(r#"{{"policy": "{}", "verified": ["k1"], "pending": {PENDING}, "unlisted": {UNLISTED}}}"#, ledger.policy_text(0)));
    let read = ledger.load(Some(1));
    assert_eq!((read.verified_count(), read.pending.len(), read.unlisted.len()), (0, 1, 1));
    assert_eq!(ledger.load(Some(0)).verified_count(), 1);
}

#[test]
fn a_policy_with_no_name_never_holds_a_verified_version() {
    let ledger = Ledger::new("no-name", "cache");
    ledger.seed(&format!(r#"{{"policy": "{}", "verified": ["k1"], "pending": {PENDING}, "unlisted": []}}"#, ledger.policy_text(0)));
    let mut read = ledger.load(None);
    read.mark_verified(&text("a.js"), &text("o1"));
    assert_eq!((read.verified_count(), read.pending.len()), (0, 1));
    assert!(!read.is_verified(&text("a.js"), &text("o1")));
    read.save(&ledger.records()).unwrap();
    let written = fs::read_to_string(&ledger.record).unwrap();
    assert!(written.starts_with(r#"{"policy": null, "verified": [], "pending": [{"path": "a.js""#), "{written}");
}

#[test]
fn only_entries_of_main_s_shapes_are_kept() {
    let ledger = Ledger::new("shapes", "cache");
    ledger.seed(&format!(
        r#"{{"policy": "{}", "verified": ["k1", 2, null, true, "k1", "~dc80"], "pending": {}, "unlisted": {}}}"#,
        ledger.policy_text(0), MIXED_PENDING, MIXED_UNLISTED
    ));
    let read = ledger.load(Some(0));
    assert_eq!((read.verified_count(), read.pending.len(), read.unlisted.len()), (2, 1, 1));
    ledger.seed(r#"{"policy": null, "verified": "not a list", "pending": {"a": 1}, "unlisted": "text"}"#);
    let odd = ledger.load(Some(0));
    assert_eq!((odd.verified_count(), odd.pending.len(), odd.unlisted.len()), (0, 0, 0));
}

#[test]
fn the_record_is_written_in_code_point_order_with_ascii_only() {
    let ledger = Ledger::new("order", "cache");
    ledger.seed(&format!(r#"{{"policy": "{}", "verified": ["b", "~d83d~de00", "~dc80", "~00e9", "a"]}}"#, ledger.policy_text(0)));
    let expected = format!(r#"{{"policy": "{}", "verified": ["a", "b", "~00e9", "~dc80", "~d83d~de00"], "pending": [], "unlisted": []}}"#, ledger.policy_text(0));
    assert_eq!(ledger.load(Some(0)).written_form(), Some(expected.replace('~', "\\u")));
}

#[test]
fn the_verified_versions_stop_at_the_cap() {
    let ledger = Ledger::new("cap", "cache");
    let keys: Vec<String> = (0..MAX_VERIFIED - 1).map(|number| format!("\"k{number}\"")).collect();
    ledger.seed(&format!(r#"{{"policy": "{}", "verified": [{}]}}"#, ledger.policy_text(0), keys.join(", ")));
    let mut record = ledger.load(Some(0));
    record.mark_verified(&text("a.js"), &text("o1"));
    record.mark_verified(&text("b.js"), &text("o2"));
    assert_eq!(record.verified_count(), MAX_VERIFIED);
    assert!(record.is_verified(&text("a.js"), &text("o1")) && !record.is_verified(&text("b.js"), &text("o2")));
}
