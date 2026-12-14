//! A suspect folder is content-verified with every matcher: a confirmed marker wins, a clean folder
//! read whole is clean, and a folder not read whole never is.

use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_domains::host::host_artifacts::FolderScan;
use saw_domains::host::verify_folder::{FolderVerdict, FolderVerifier, UNREAD_EXCLUDED};
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::registry::{MatcherInputs, every_matcher};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };

fn payload() -> String {
    ["const x = String.from", "CharCode(127) + String.from", "CharCode(127); ev", "al(x);"].concat()
}

/// Verify each folder of a sandbox with the shipped signatures. Takes the sandbox, the most files a
/// scan takes and the folders. Returns each verdict.
fn verified(isolated: &Isolated, max_files: usize, folders: &[&str]) -> Vec<FolderVerdict> {
    let config = isolated.file("config.yml", b"").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
    let env = isolated.sandbox().env();
    let matchers = every_matcher(&MatcherInputs { every_signature: &every, environment: env, advisories: isolated.path("advisories").unwrap(), now: NOW, warn: Rc::new(|_| {}) });
    let git = Git::new(Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() }, env.os_variables().clone());
    let verifier = FolderVerifier { signatures: policy.signatures(), matchers: &matchers, git: GitAccess { git: &git, pass: None, scratch: isolated.sandbox().scratch() }, home: env.home(), max_files };
    folders.iter().map(|folder| verifier.verify(&isolated.path(folder).unwrap())).collect()
}

#[test]
fn a_confirmed_marker_inside_dependencies_is_found_and_a_clean_tree_is_clean() {
    let isolated = Isolated::new("verify-folder-markers").unwrap();
    isolated.file("evil/node_modules/evil/index.js", payload().as_bytes()).unwrap();
    isolated.file("clean/node_modules/lib/index.js", b"module.exports = 1;\n").unwrap();
    let [evil, clean] = <[FolderVerdict; 2]>::try_from(verified(&isolated, 4000, &["evil", "clean"])).unwrap();
    assert_eq!(evil.markers, vec!["loader-fromcharcode-127".to_string()]);
    assert!(!evil.scanned_clean);
    assert_eq!((clean.files, clean.scanned_clean, clean.markers.len()), (1, true, 0));
}

#[test]
fn a_folder_not_read_whole_is_never_clean() {
    let isolated = Isolated::new("verify-folder-coverage").unwrap();
    for index in 0..4 {
        isolated.file(&format!("many/f{index}.js"), b"x").unwrap();
    }
    isolated.file("repository/.git/HEAD", b"ref: refs/heads/main\n").unwrap();
    isolated.file("repository/index.js", b"module.exports = 1;\n").unwrap();
    isolated.file("a-file.js", b"x").unwrap();
    let [many, repository, file] = <[FolderVerdict; 3]>::try_from(verified(&isolated, 3, &["many", "repository", "a-file.js"])).unwrap();
    assert!(many.too_large && !many.scanned_clean);
    assert_eq!((repository.partial, repository.unread.clone()), (true, vec![UNREAD_EXCLUDED.to_string()]));
    assert_eq!(file.error.as_deref(), Some("not a directory"));
    assert!(!FolderScan::from(&repository).scanned_clean);
}
