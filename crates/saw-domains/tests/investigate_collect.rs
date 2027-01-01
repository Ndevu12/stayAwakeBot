//! Tests collecting evidence from local fixture repositories through stand-ins for GitHub: recovery,
//! the manifest and its verification, an empty repository, and one failure among several.

#[allow(dead_code)]
mod support {
    pub mod fixture_github;
}

use std::fs;
use std::path::Path;

use saw_domains::investigate::collect::{CollectRun, collect_accounts, verify_evidence};
use saw_model::documents::evidence_manifest::{EvidenceFile, EvidenceManifest};
use saw_platform::network::github::repositories::Account;
use saw_platform::sandbox::Isolated;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use support::fixture_github::{EMPTY_SLUG, FixtureGithub, SLUG, UNSERVED, collect, infected_repository, must};

#[test]
fn a_commit_only_the_push_log_names_is_pinned_and_an_unserved_one_is_unretrievable() {
    let isolated = Isolated::new("investigate-collect-recovery").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    let (erased, pulled) = infected_repository(&isolated, &mut github);
    let (collected, evidence, warnings) = collect(&isolated, &github, &[SLUG]);
    let record = &collected.repositories[0].1;
    assert_eq!((record.recovered.clone(), record.unretrievable.clone()), (vec![erased.clone()], vec![UNSERVED.to_string()]));
    assert!(record.failure.is_none() && !record.empty_repository && warnings.is_empty(), "{record:?} {warnings:?}");
    let heads = must(&github.git, &evidence, &["bundle", "list-heads", "your-org/your-repo.bundle"]);
    assert!(heads.contains(&format!("{erased} refs/recovered/{erased}")), "{heads}");
    assert!(heads.contains(&format!("{pulled} refs/pull/1/head")) && !heads.contains(&format!("refs/recovered/{pulled}")), "{heads}");
    let written: Value = loads(&fs::read_to_string(evidence.join("your-org/your-repo.pushlog.json")).unwrap()).unwrap();
    assert_eq!(written.as_list().map(|events| events.iter().count()), Some(3));
}

#[test]
fn the_manifest_verifies_and_a_changed_byte_names_the_file_that_changed() {
    let isolated = Isolated::new("investigate-collect-manifest").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
    let paths: Vec<&str> = collected.manifest.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["your-org/your-repo.bundle", "your-org/your-repo.collect.json", "your-org/your-repo.pushlog.json"]);
    assert_eq!(verify_evidence(&evidence).map(|verified| verified.manifest), Ok(collected.manifest.clone()));
    let changed = evidence.join("your-org/your-repo.pushlog.json");
    let mut bytes = fs::read(&changed).unwrap();
    bytes[3] ^= 1;
    fs::write(&changed, bytes).unwrap();
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "your-org/your-repo.pushlog.json");
}

#[test]
fn an_empty_repository_holds_no_bundle_and_says_so_and_a_failed_one_leaves_the_rest() {
    let isolated = Isolated::new("investigate-collect-empty").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    let empty = isolated.folder("origins/empty-repo").unwrap();
    must(&github.git, &empty, &["init", "-q", "-b", "main"]);
    github.origins.push((EMPTY_SLUG.into(), empty, Some("[]".into())));
    let unread = isolated.folder("origins/unread-repo").unwrap();
    github.origins.push(("your-org/unread-repo".into(), unread, None));
    let (collected, evidence, warnings) = collect(&isolated, &github, &["your-org/unread-repo", EMPTY_SLUG]);
    let (unread_record, empty_record) = (&collected.repositories[0].1, &collected.repositories[1].1);
    assert!(unread_record.failure.as_deref().is_some_and(|failure| failure.contains("push log could not be read")), "{unread_record:?}");
    assert!(warnings.iter().any(|said| said.contains("your-org/unread-repo")), "{warnings:?}");
    assert!(empty_record.empty_repository && empty_record.failure.is_none(), "{empty_record:?}");
    assert!(!evidence.join("your-org/empty-repo.bundle").exists());
    assert!(verify_evidence(&evidence).is_ok());
}

#[test]
fn a_named_repository_is_collected_alone_or_once_beside_its_account() {
    let isolated = Isolated::new("investigate-collect-named").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    for (folder, accounts) in [("both", vec![Account::Organization("your-org")]), ("alone", Vec::new())] {
        let mirrors = isolated.sandbox().scratch().new_dir("an investigation", None).unwrap();
        let evidence = isolated.folder(folder).unwrap().join("evidence");
        let run = CollectRun { saw_version: "9.9.9", collected_at: "2026-12-31T00:00:00Z", evidence: &evidence, mirrors: &mirrors };
        let named = [SLUG.to_string(), SLUG.to_uppercase()];
        let collected = collect_accounts(&github, &github, &accounts, &named, &run, &mut |_: &str| {}).unwrap();
        let slugs: Vec<&str> = collected.repositories.iter().map(|(slug, _)| slug.as_str()).collect();
        assert_eq!((slugs, collected.manifest.accounts.clone()), (vec![SLUG], vec!["your-org".to_string()]), "{folder}");
        assert!(evidence.join("your-org").join("your-repo.bundle").is_file(), "{folder}");
    }
}

/// Write a collected manifest back with a change.
fn rewritten(evidence: &Path, manifest: &EvidenceManifest, change: &dyn Fn(&mut EvidenceManifest)) {
    let mut manifest = manifest.clone();
    change(&mut manifest);
    fs::write(evidence.join("manifest.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[cfg(unix)]
#[test]
fn a_link_in_the_evidence_is_refused_before_any_digest() {
    let isolated = Isolated::new("investigate-collect-link").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
    let outside = isolated.folder("outside").unwrap();
    fs::write(outside.join("id_rsa"), "not a real key\n").unwrap();
    std::os::unix::fs::symlink(&outside, evidence.join("leak")).unwrap();
    rewritten(&evidence, &collected.manifest, &|manifest| manifest.files.push(EvidenceFile { path: "leak/id_rsa".into(), sha256: EMPTY_SHA256.into(), bytes: 15, source: "x".into(), collected_at: "x".into() }));
    let refusal = verify_evidence(&evidence).unwrap_err();
    assert_eq!((refusal.file.as_str(), refusal.reason.as_str()), ("leak", "is a link: an evidence folder holds none"));
}

#[test]
fn an_outside_path_an_unlisted_folder_or_accounts_that_differ_from_its_folders_are_refused_before_any_digest() {
    let isolated = Isolated::new("investigate-collect-hostile").unwrap();
    let mut github = FixtureGithub::new(&isolated);
    infected_repository(&isolated, &mut github);
    let (collected, evidence, _) = collect(&isolated, &github, &[SLUG]);
    let sha256 = EMPTY_SHA256.to_string();
    let rewrite = |change: &dyn Fn(&mut EvidenceManifest)| rewritten(&evidence, &collected.manifest, change);

    rewrite(&|manifest| manifest.files.push(EvidenceFile { path: "../outside/id_rsa".into(), sha256: sha256.clone(), bytes: 15, source: "x".into(), collected_at: "x".into() }));
    assert_eq!(verify_evidence(&evidence).unwrap_err().reason, "names a place outside the evidence folder");

    rewrite(&|manifest| manifest.accounts.push("other-org".into()));
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "other-org");
    rewrite(&|_| {});
    fs::create_dir(evidence.join("stray")).unwrap();
    assert_eq!(verify_evidence(&evidence).unwrap_err().file, "stray");
    fs::remove_dir(evidence.join("stray")).unwrap();
    let account = SLUG.split('/').next().unwrap();
    fs::create_dir_all(evidence.join(account).join("unlisted").join("deeper")).unwrap();
    let refusal = verify_evidence(&evidence).unwrap_err();
    assert_eq!((refusal.file, refusal.reason.as_str()), (format!("{account}/unlisted"), "is a folder the manifest lists no file in: it was added after collection"));
    fs::remove_dir_all(evidence.join(account).join("unlisted")).unwrap();
    assert_eq!(verify_evidence(&evidence).map(|verified| verified.manifest), Ok(collected.manifest.clone()));
}
