//! A records folder of its own for each test of the record of trees checked clean, a named policy,
//! and judgements to record.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::judge::{judge, Evidence, Judgement};
use saw_engine::ledger::clean_trees::{self, CleanKey, CleanTrees, Remembered, TreesRecord};
use saw_engine::ledger::record_file::Loaded;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_model::judgement::Source;
use saw_platform::env::{Environment, XDG_CACHE_HOME};
use saw_git::{Folders, Git};
use saw_engine::records::Records;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;

pub struct Shelf {
    pub isolated: Isolated,
    pub git: Git,
    pub environment: Environment,
    pub folder: PathBuf,
    pub policy: PolicyFingerprint,
}

impl Shelf {
    pub fn new(name: &str, cache: &str) -> Shelf {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let mut inherited: BTreeMap<String, String> = isolated.sandbox().env().variables().clone();
        inherited.insert(XDG_CACHE_HOME.into(), isolated.root().join(cache).display().to_string());
        let config = isolated.root().join("policy.yml");
        fs::write(&config, "settings:\n  max_file_bytes: 1000\n").unwrap();
        let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the current repository", switches: Switches::default() };
        let build = BuildIdentity::from_commit(&"1".repeat(40)).unwrap();
        let policy = resolve(&request).policy.expect("a policy").fingerprint(&build, &AdvisoryDatabase::Absent).unwrap();
        let environment = Environment::from_variables(inherited.clone());
        let folder = Stores::new(&environment).records_folder();
        Shelf { environment, git: Git::new(folders, saw_platform::env::os_variables_from(&inherited)), folder, policy, isolated }
    }

    pub fn records(&self) -> Records<'_> {
        Records::new(&self.folder, &self.git)
    }

    pub fn stores(&self) -> Stores<'_> {
        Stores::new(&self.environment)
    }

    pub fn load_with_problem(&self, which: TreesRecord) -> Loaded<CleanTrees> {
        CleanTrees::load(&self.records(), &self.stores(), which)
    }

    pub fn seed(&self, which: TreesRecord, bytes: &[u8]) {
        let record = self.load_with_problem(which).record;
        fs::create_dir_all(record.path().parent().unwrap()).unwrap();
        fs::write(record.path(), bytes).unwrap();
    }

    pub fn written(&self, which: TreesRecord) -> String {
        fs::read_to_string(self.load_with_problem(which).record.path()).unwrap()
    }

    pub fn remember_clean(&self, which: TreesRecord, root: &Path, key: &CleanKey, judgement: &Judgement) -> Remembered {
        clean_trees::remember_clean(&self.records(), &self.stores(), which, root, key, judgement)
    }

    pub fn remember_not_clean(&self, which: TreesRecord, root: &Path) -> Remembered {
        clean_trees::remember_not_clean(&self.records(), &self.stores(), which, root)
    }

    pub fn recorded_clean_commit(&self, root: &Path) -> Option<String> {
        clean_trees::recorded_clean_commit(&self.records(), &self.stores(), root, &self.policy)
    }

    pub fn scanned_clean(&self, root: &Path, key: &CleanKey) -> bool {
        clean_trees::scanned_clean(&self.records(), &self.stores(), root, key)
    }

    pub fn key(&self, digit: char) -> CleanKey {
        CleanKey::of(&digit.to_string().repeat(40), Some(&self.policy)).unwrap()
    }

    pub fn real(&self, relative: &str) -> PathBuf {
        fs::canonicalize(self.isolated.folder(relative).unwrap()).unwrap()
    }
}

/// Judge the changes after a commit with nothing found.
pub fn judged_changes_since(commit: &str) -> Judgement {
    let mut evidence = judged_evidence(&[], None);
    evidence.changes_since = Some(commit.to_string());
    judge(evidence, &[], &[])
}

/// Judge a subject read in part with nothing found, narrowed to one part.
pub fn judged_narrowed_to(part: &str) -> Judgement {
    let whole = judged(&[], None);
    let mut narrowed = judged_evidence(&[], None);
    narrowed.narrowed_to = vec![part.to_string()];
    assert_eq!(whole.outcome(), judge(narrowed.clone(), &[], &[]).outcome());
    judge(narrowed, &[], &[])
}

/// Judge a subject. Takes the files that could not be read and the confidence of one finding, if
/// any. Returns the judgement.
pub fn judged(read_errors: &[&str], found: Option<Confidence>) -> Judgement {
    judge(judged_evidence(read_errors, found), &[], &[])
}

fn judged_evidence(read_errors: &[&str], found: Option<Confidence>) -> Evidence {
    let by_matcher = found.map(|confidence| HashMap::from([("probe".to_string(), vec![finding(confidence)])])).unwrap_or_default();
    let evidence = Evidence {
        target: "probe".into(),
        source: Source::Local,
        by_matcher,
        matcher_order: vec!["probe".into()],
        read_errors: read_errors.iter().map(|error| error.to_string()).collect(),
        coverage_notes: Vec::new(),
        merges_left_unchecked: Vec::new(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    };
    evidence
}

fn finding(confidence: Confidence) -> Finding {
    Finding {
        signature_id: "probe-signature".into(),
        category: "probe".into(),
        severity: Severity::High,
        path: "a.js".into(),
        description: "a probe finding".into(),
        remediation: Remediation::Manual,
        line: None,
        evidence: None,
        vector: None,
        confidence,
        related_paths: Vec::new(),
        payload_paths: Vec::new(),
        commit_sha: None,
        refs: Vec::new(),
        composed_evidence: false,
        advisory_only: false,
        fix_advice: None,
        fixed_version: None,
        dependency_state: None,
        fix_command: None,
        package: None,
        package_name: None,
        reference: None,
        also_reads: Vec::new(),
        went_in: None,
        pre_existing: None, outside_checked_out_history: false,
        matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    }
}
