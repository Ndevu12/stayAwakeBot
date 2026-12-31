#![cfg(unix)]
//! `saw investigate --from` analyses an evidence folder with no network: it writes the report folder
//! beside the evidence, and refuses a folder whose files changed after collection.

mod support;
#[allow(dead_code)]
#[path = "../../saw-domains/tests/support/evidence_folders.rs"]
mod evidence_folders;

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use evidence_folders::{collected, committed, loader_line, logged, manifested, repository};
use saw_platform::sandbox::Isolated;
use support::kept::Home;
use support::run_in;

const SAW: &str = env!("CARGO_BIN_EXE_saw");

const NO_COMMIT: &str = "0000000000000000000000000000000000000000";

#[test]
fn an_evidence_folder_is_reported_beside_it_and_a_changed_byte_is_refused() {
    let home = Home::new(Isolated::new("investigate-from-evidence").unwrap());
    let isolated = &home.sandbox;
    let case = isolated.folder("case").unwrap();
    let evidence = case.join("evidence");
    let repo = repository(isolated, "web");
    let root = committed(isolated, &repo, &[("README.md", Some("web\n"))], "start");
    let infected = committed(isolated, &repo, &[("app/run.js", Some(&loader_line()))], "update");
    collected(isolated, &repo, &evidence, "acct", "web", &format!("[{}]", logged("push", "mallory", "2025-01-01T00:10:00Z", &root, &infected)));
    manifested(&evidence, &["acct"]);
    let evidence_text = evidence.display().to_string();

    let done = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    let printed = String::from_utf8_lossy(&done.stdout);
    assert!(printed.starts_with("acct/web: infected now: a branch or tag tip holds a payload. Follow its steps in cleanup.md.\n"), "{}", done.said());
    let report = printed.lines().find_map(|line| line.strip_prefix("Report: ")).map(PathBuf::from).expect("the report folder is named");
    assert!(report.starts_with(home.dir.join("saw-investigations")) && report.ends_with("report"), "{}", done.said());
    let manifest_sha256: String = Sha256::digest(fs::read(evidence.join("manifest.json")).unwrap()).iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(printed.ends_with(&format!("Evidence: {evidence_text}\nEvidence manifest SHA-256: {manifest_sha256}\n")), "{}", done.said());
    for name in ["investigation.json", "incident.md", "incident.html", "cleanup.md", "indicators.csv", "timeline.csv"] {
        assert!(report.join(name).is_file(), "{name} missing: {}", done.said());
    }
    assert!(fs::read_to_string(report.join("investigation.json")).unwrap().contains(&manifest_sha256));
    assert!(!case.join("report").exists() && !done.said().contains("goes online"), "{}", done.said());

    let log = evidence.join("acct").join("web.pushlog.json");
    let original = fs::read(&log).unwrap();
    let mut bytes = original.clone();
    bytes[0] = b' ';
    fs::write(&log, bytes).unwrap();
    let refused = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text, "-o", "."], &case, &home.variables());
    assert!(!refused.success(), "{}", refused.said());
    assert!(refused.said().contains("the evidence file acct/web.pushlog.json does not have the sha256 the manifest records"), "{}", refused.said());
    assert!(!case.join("report").exists(), "{}", refused.said());

    fs::write(&log, original).unwrap();
    fs::write(evidence.join("acct").join("added.pushlog.json"), "[]").unwrap();
    let added = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    assert!(added.said().contains("the evidence file acct/added.pushlog.json is not one the manifest lists"), "{}", added.said());
}

#[test]
fn a_named_repository_is_refused_beside_from_and_when_it_is_not_owner_and_name() {
    let home = Home::new(Isolated::new("investigate-named-repository").unwrap());
    let case = home.sandbox.folder("case").unwrap();
    for (args, said) in [
        (vec!["--repo", "your-org/web", "--from", "evidence"], "--from reads the accounts and repositories its evidence folder holds: leave out --org, --user and --repo."),
        (vec!["--repo", "web"], "--repo takes OWNER/NAME, not web"),
        (vec!["--org", "your-org", "--repo", "your-org/web/extra"], "--repo takes OWNER/NAME, not your-org/web/extra"),
    ] {
        let argv: Vec<&str> = ["investigate"].into_iter().chain(args.iter().copied()).collect();
        let done = run_in(Path::new(SAW), &argv, &case, &home.variables());
        assert!(!done.success() && done.said().contains(said), "{args:?}: {}", done.said());
        assert!(!done.said().contains("goes online"), "{args:?}: {}", done.said());
    }
}

#[test]
fn a_hostile_file_name_or_account_in_the_evidence_reaches_the_terminal_without_hidden_characters() {
    let hostile = "x\u{1b}]0;PWNED\u{7}\u{1b}[2J\u{7f}\u{9b}31m\u{202e}\u{2066}\u{200e}y";
    let hidden = ['\u{1b}', '\u{7}', '\u{7f}', '\u{9b}', '\u{202e}', '\u{2066}', '\u{200e}'];
    let home = Home::new(Isolated::new("investigate-hostile-names").unwrap());
    let isolated = &home.sandbox;
    let case = isolated.folder("case").unwrap();
    let evidence = case.join("evidence");
    let repo = repository(isolated, "web");
    let root = committed(isolated, &repo, &[("README.md", Some("web\n"))], "start");
    collected(isolated, &repo, &evidence, "acct", "web", &format!("[{}]", logged("push", "dev", "2025-01-01T00:10:00Z", NO_COMMIT, &root)));
    manifested(&evidence, &["acct"]);
    let evidence_text = evidence.display().to_string();

    let added = evidence.join("acct").join(format!("{hostile}.pushlog.json"));
    fs::write(&added, "[]").unwrap();
    let named_file = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    fs::remove_file(&added).unwrap();
    let mut manifest = saw_model::documents::evidence_manifest::EvidenceManifest::from_json(&fs::read(evidence.join("manifest.json")).unwrap()).unwrap();
    manifest.accounts.push(hostile.into());
    fs::write(evidence.join("manifest.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    let named_account = run_in(Path::new(SAW), &["investigate", "--from", &evidence_text], &case, &home.variables());
    for done in [named_file, named_account] {
        assert!(!done.success() && done.said().contains("PWNED"), "{}", done.said());
        assert!(!done.said().contains(hidden), "{:?}", done.said());
    }
}
