//! Seam excisions keep every clean byte, only payload-only appends recover, marker strips keep the
//! rest, the oracle reads files on disk, and a folder outside git gets a fix for review.

use std::path::Path;

use saw_act::remediation::footprint::line_marker_strip;
use saw_act::remediation::oracle::{ABSENT, CARRIES, CHANGED, ContentJudge, UNREADABLE, still_condemned};
use saw_act::remediation::{FileHistory, LoaderFingerprints, Remedy, classify_recovery, safe_to_recover, seam_strip};
use saw_detect::signatures::Signature;
use saw_git::history::file_versions::CommitSummary;
use saw_model::finding::Finding;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::Pattern;

const BLOB: &str = "q8Zr1Xv0TnYp3Lk7Wb2Hc9Jd4Mf6Gs5Ae0Rt8Uy1Io3Pa7Sd2Fg9Hj4Kl6Zx5Cv0Bn8Mq1We3Rt7Yu2Io9Pa4Sd6Fg5Hj0Kl8Zx1Cv3Bn7Mq2We9Rt4Yu6Io5Pa0Sd8Fg1Hj3Kl7Zx2Cv9Bn4Mq6We5Rt0Yu8Io1Pa3Sd7Fg2Hj9Kl4Zx6Cv5Bn0Mq8We1Rt3Yu7Io2Pa9Sd4Fg6Hj5Kl0Zx8Cv1";

fn fingerprints() -> LoaderFingerprints {
    let every: Vec<Signature> = saw_engine::policy::packaged_signatures().unwrap().every_signature().into_iter().cloned().collect();
    LoaderFingerprints::new(&every).unwrap()
}

fn payload() -> String {
    format!("{}bal['!']='{BLOB}';", "glo")
}

/// Confirms what holds `EVIL`.
struct Marked;

impl ContentJudge for Marked {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        content.windows(4).any(|part| part == b"EVIL").then(|| "evil".into())
    }
}

/// A folder no repository holds.
struct NoRepository;

impl FileHistory for NoRepository {
    fn is_repository(&self) -> bool {
        false
    }
    fn tracks(&self, _path: &SurrogateText) -> bool {
        false
    }
    fn first_parent_commits(&self, _path: &SurrogateText) -> Option<Vec<String>> {
        None
    }
    fn stores_path(&self, _commit: &str, _path: &SurrogateText) -> Option<bool> {
        None
    }
    fn file_text_at(&self, _commit: &str, _path: &SurrogateText) -> Option<(String, String)> {
        None
    }
    fn commit_summary(&self, _commit: &str) -> CommitSummary {
        CommitSummary::default()
    }
}

#[test]
fn a_seam_excision_keeps_the_clean_prefix_and_drops_the_dead_shim() {
    let _sandbox = Isolated::new("remediation-seam").unwrap();
    let shim = "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n\n";
    let work = format!("{shim}export default config;{}{}\n", " ".repeat(20), payload());
    assert_eq!(seam_strip(&work, ".mjs", &fingerprints()).unwrap().as_deref(), Some("export default config;\n"));
    assert_eq!(seam_strip("export default config;\n", ".mjs", &fingerprints()).unwrap(), None);
}

#[test]
fn only_a_payload_only_append_is_safe_to_recover() {
    let _sandbox = Isolated::new("remediation-recover").unwrap();
    let clean = "const a = 1;\n";
    assert!(safe_to_recover(&format!("{clean}{}\n", payload()), clean, &fingerprints()).unwrap());
    assert!(!safe_to_recover(&format!("{clean}run();{}\n", payload()), clean, &fingerprints()).unwrap());
    assert!(!safe_to_recover(clean, clean, &fingerprints()).unwrap());
}

#[test]
fn a_marker_strip_keeps_every_other_line() {
    let _sandbox = Isolated::new("remediation-markers").unwrap();
    let patterns = vec![Pattern::ignoring_case_by_line(r"config\.bat").unwrap()];
    let stripped = line_marker_strip("node_modules\nCONFIG.BAT\n/.gitignore\n", &patterns, &[".gitignore", "/.gitignore"]).unwrap();
    assert_eq!(stripped.as_deref(), Some("node_modules\n"));
    assert_eq!(line_marker_strip("node_modules\n", &patterns, &[]).unwrap(), None);
}

#[test]
fn the_oracle_reads_a_file_as_it_is_now() {
    let sandbox = Isolated::new("remediation-oracle").unwrap();
    sandbox.file("repo/bad.txt", b"EVIL").unwrap();
    sandbox.file("repo/good.txt", b"clean").unwrap();
    sandbox.folder("repo/sub").unwrap();
    let root = sandbox.root().join("repo");
    let asked: Vec<&str> = ["bad.txt", "good.txt", "missing", "sub"].iter().map(|path| still_condemned(&root, &(*path).into(), &Marked)).collect();
    assert_eq!(asked, [CARRIES, CHANGED, ABSENT, UNREADABLE]);
}

#[test]
fn a_folder_outside_git_offers_a_seam_excision_for_review() {
    let sandbox = Isolated::new("remediation-no-repository").unwrap();
    sandbox.file("plain/a.js", format!("export default config;{}{}\n", " ".repeat(20), payload()).as_bytes()).unwrap();
    let finding: Finding = serde_json::from_value(serde_json::json!({
        "signature_id": "loader-global-bang", "category": "code-loader", "severity": "high", "path": "a.js", "description": "", "remediation": "recover",
        "line": 1, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [],
        "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null,
        "package": null, "package_name": null, "reference": null, "also_reads": [],
    })).unwrap();
    let found = classify_recovery(&sandbox.root().join("plain"), &NoRepository, &finding, &fingerprints(), None).unwrap();
    let Remedy::Suggested(suggested) = found else { panic!("expected a suggested fix, got {found:?}") };
    assert_eq!((suggested.reason.as_str(), suggested.excised_text.as_str()), ("no-vcs", "export default config;\n"));
    assert!(classify_recovery(Path::new("/nonexistent-folder"), &NoRepository, &finding, &fingerprints(), None).is_ok());
}
