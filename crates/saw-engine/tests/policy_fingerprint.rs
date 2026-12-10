//! Tests for the fingerprint that names a policy, the build that judges and the advisory database.

use std::fs;
use std::path::Path;

use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, Policy, PolicyFingerprint, PolicyRequest, Switches, resolve, this_target};
use saw_platform::sandbox::Isolated;

const SIGNATURES: &str = "signatures:\n  - {id: own-one, category: c, severity: high, matcher: content, description: d, confidence: heuristic}\n";
const BASE: &str = "settings:\n  max_file_bytes: 1000\n";

struct World {
    sandbox: Isolated,
}

impl World {
    fn new(name: &str) -> World {
        let sandbox = Isolated::new(name).unwrap();
        fs::write(sandbox.root().join("own.yml"), SIGNATURES).unwrap();
        fs::write(sandbox.root().join("changed.yml"), SIGNATURES.replace("severity: high", "severity: low")).unwrap();
        World { sandbox }
    }

    fn policy(&self, config: &str, switches: Switches) -> Policy {
        let path = self.sandbox.root().join(format!("{}.yml", config.len() + fs::read_dir(self.sandbox.root()).unwrap().count()));
        fs::write(&path, config).unwrap();
        let request = PolicyRequest { named_config: Some(&path), installed_with: None, working_folder: self.sandbox.root(), acts_on: "the current repository", switches };
        resolve(&request).policy.unwrap_or_else(|| panic!("a policy from {config:?}"))
    }

    fn named(&self, config: &str) -> PolicyFingerprint {
        self.named_with(config, Switches::default())
    }

    fn named_with(&self, config: &str, switches: Switches) -> PolicyFingerprint {
        self.policy(config, switches).fingerprint(&build("1111111111111111111111111111111111111111"), &AdvisoryDatabase::Absent).expect("a fingerprint")
    }

}

fn build(commit: &str) -> BuildIdentity {
    BuildIdentity::from_commit(commit).expect("a commit")
}

#[test]
fn the_same_policy_is_named_the_same_and_as_hex() {
    let world = World::new("fingerprint-same");
    let first = world.named(BASE);
    assert_eq!(first, world.named(BASE));
    assert_eq!(first.as_text().len(), 64);
    assert!(first.as_text().bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
}

#[test]
fn every_part_of_the_policy_changes_the_name() {
    let world = World::new("fingerprint-parts");
    let base = world.named(BASE);
    let changed = [
        "settings:\n  max_file_bytes: 1001\n",
        "settings:\n  max_file_bytes: 1000\n  exclude_dirs: [vendor]\n",
        "settings:\n  max_file_bytes: 1000\n  keep_dirs: [dist]\n",
        "settings:\n  max_file_bytes: 1000\n  remote_clone_depth: 3\n",
        "settings:\n  max_file_bytes: 1000\n  scan_build_outputs: true\n",
        "settings:\n  max_file_bytes: 1000\n  deep: true\n",
        "settings:\n  max_file_bytes: 1000\n  history: true\n",
        "settings:\n  max_file_bytes: 1000\n  dependency_advisories: false\n",
        "settings:\n  max_file_bytes: 1000\n  require_db: true\n",
        "settings:\n  max_file_bytes: 1000\n  signatures_path: own.yml\n",
        "allowlist:\n  - {signature: x, path_glob: a/*}\nsettings:\n  max_file_bytes: 1000\n",
    ];
    for config in changed {
        assert_ne!(world.named(config), base, "{config:?}");
    }
    let own = world.named("settings:\n  max_file_bytes: 1000\n  signatures_path: own.yml\n");
    assert_ne!(world.named("settings:\n  max_file_bytes: 1000\n  signatures_path: changed.yml\n"), own);
    for switches in [Switches { deep: true, ..Switches::default() }, Switches { history: true, ..Switches::default() }, Switches { no_advisories: true, ..Switches::default() }] {
        assert_ne!(world.named_with(BASE, switches), base, "{switches:?}");
    }
}

#[test]
fn the_worker_count_leaves_the_name_and_the_order_of_a_rule_s_keys_changes_it() {
    let world = World::new("fingerprint-same-meaning");
    assert_eq!(world.named("settings:\n  max_file_bytes: 1000\n  jobs: 4\n"), world.named(BASE));
    assert_eq!(world.named_with(BASE, Switches { jobs: Some(2), ..Switches::default() }), world.named(BASE));
    let rule = |text: &str| world.named(&format!("allowlist:\n  - {text}\n{BASE}"));
    assert_ne!(rule("{signature: x, path_glob: a/*}"), rule("{path_glob: a/*, signature: x}"));
}

#[test]
fn the_build_and_the_database_change_the_name() {
    let world = World::new("fingerprint-build");
    let policy = world.policy(BASE, Switches::default());
    let (own, changed) = (build("1111111111111111111111111111111111111111"), build("2222222222222222222222222222222222222222"));
    let named = |build: &BuildIdentity, database: &AdvisoryDatabase| policy.fingerprint(build, database).expect("a fingerprint");
    let absent = named(&own, &AdvisoryDatabase::Absent);
    assert_ne!(named(&changed, &AdvisoryDatabase::Absent), absent);
    let elsewhere = BuildIdentity::for_target("1111111111111111111111111111111111111111", "windows-windows-x86_64").expect("a build");
    assert_ne!(named(&elsewhere, &AdvisoryDatabase::Absent), absent);
    let one = named(&own, &AdvisoryDatabase::Manifest("aa".into()));
    let other = named(&own, &AdvisoryDatabase::Manifest("bb".into()));
    assert!(one != absent && other != absent && one != other);
    assert_ne!(named(&own, &AdvisoryDatabase::Manifest("absent".into())), absent);
}

#[test]
fn what_saw_cannot_name_gives_no_fingerprint() {
    let world = World::new("fingerprint-none");
    let policy = world.policy(BASE, Switches { external_audit: true, ..Switches::default() });
    assert_eq!(policy.fingerprint(&build("1111111111111111111111111111111111111111"), &AdvisoryDatabase::Absent), None);
    let policy = world.policy(BASE, Switches::default());
    assert_eq!(policy.fingerprint(&build("1111111111111111111111111111111111111111"), &AdvisoryDatabase::Unreadable), None);
}

#[test]
fn the_database_is_named_by_its_manifest() {
    let world = World::new("fingerprint-database");
    let folder = world.sandbox.root().join("advisories");
    fs::create_dir(&folder).unwrap();
    assert_eq!(AdvisoryDatabase::in_folder(&folder), AdvisoryDatabase::Absent);
    fs::write(folder.join("manifest.json"), b"{\"snapshot\": \"one\"}").unwrap();
    let one = AdvisoryDatabase::in_folder(&folder);
    assert!(matches!(&one, AdvisoryDatabase::Manifest(digest) if digest.len() == 64));
    fs::write(folder.join("manifest.json"), b"{\"snapshot\": \"two\"}").unwrap();
    assert_ne!(AdvisoryDatabase::in_folder(&folder), one);
    fs::remove_file(folder.join("manifest.json")).unwrap();
    fs::create_dir(folder.join("manifest.json")).unwrap();
    assert_eq!(AdvisoryDatabase::in_folder(&folder), AdvisoryDatabase::Unreadable);
    assert_eq!(AdvisoryDatabase::in_folder(Path::new(&world.sandbox.root().join("missing"))), AdvisoryDatabase::Absent);
}

#[test]
fn a_build_is_named_only_by_a_full_commit() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let named = BuildIdentity::from_commit(commit).expect("a commit");
    assert_eq!((named.commit(), named.target()), (commit, this_target().as_str()));
    assert_eq!(this_target(), format!("{}-{}-{}", std::env::consts::FAMILY, std::env::consts::OS, std::env::consts::ARCH));
    assert_eq!(BuildIdentity::for_target(commit, ""), None);
    assert!(BuildIdentity::from_commit(&"a".repeat(64)).is_some());
    for refused in ["", "0.0.0", "unknown", &commit[..39], &commit.to_uppercase(), &format!("{commit}0"), &format!("{} ", &commit[..39])] {
        assert_eq!(BuildIdentity::from_commit(refused), None, "{refused:?}");
    }
    match option_env!("SAW_BUILD_COMMIT") {
        None => assert_eq!(BuildIdentity::of_this_build(), None),
        Some(named) => assert_eq!(BuildIdentity::of_this_build(), BuildIdentity::from_commit(named)),
    }
}
