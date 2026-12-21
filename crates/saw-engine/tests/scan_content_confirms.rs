//! Tests for asking whether content written alone at a path still confirms a payload.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_engine::scan::{ContentVerdict, ScanSession, WrittenAs};
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

/// 2026-12-15T12:00:00Z.
const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

/// Build the inert loader sample saw confirms, from its pieces, like the suite's samples.
fn loader_line() -> String {
    ["glo", "bal['!']='inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s",
     "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"]
        .concat()
}

/// Resolve the policy of an empty config and open a session over the sandbox.
fn opened(isolated: &Isolated) -> (Policy, ScanSession) {
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let session = ScanSession::open(isolated.sandbox().env().clone(), &policy, NOW, Deadline::none(), Arc::new(NoneInstalled)).unwrap();
    (policy, session)
}

#[test]
fn a_loader_confirms_and_clean_content_does_not() {
    let isolated = Isolated::new("content-confirms").unwrap();
    let (policy, session) = opened(&isolated);
    let infected = session.content_confirms(&policy, loader_line().as_bytes(), Path::new("app/run.js"), WrittenAs::File);
    assert!(matches!(infected, ContentVerdict::Confirms(_)), "{infected:?}");
    let clean = session.content_confirms(&policy, b"export const two = 1 + 1;\n", Path::new("app/run.js"), WrittenAs::File);
    assert_eq!(clean, ContentVerdict::Clean);
    assert!(!clean.could_not_judge() && !infected.could_not_judge());
    assert!(session.release().is_empty());
}

#[test]
fn a_lockfile_that_only_raises_an_advisory_is_clean() {
    let isolated = Isolated::new("content-confirms").unwrap();
    let (policy, session) = opened(&isolated);
    let lock = br#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.4"}}}"#;
    assert_eq!(session.content_confirms(&policy, lock, Path::new("package-lock.json"), WrittenAs::File), ContentVerdict::Clean);
}

#[test]
fn a_link_into_a_sensitive_place_confirms() {
    let isolated = Isolated::new("content-confirms").unwrap();
    let (policy, session) = opened(&isolated);
    let named = isolated.sandbox().env().home().join(".ssh/authorized_keys");
    let verdict = session.content_confirms(&policy, named.to_str().unwrap().as_bytes(), Path::new("keys"), WrittenAs::Link);
    assert_eq!(verdict, ContentVerdict::Confirms("symlink-write-redirect".to_string()));
}

#[test]
fn content_that_cannot_be_written_goes_unjudged() {
    let isolated = Isolated::new("content-confirms").unwrap();
    let (policy, session) = opened(&isolated);
    let root = session.scratch().root().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
    let verdict = session.content_confirms(&policy, loader_line().as_bytes(), Path::new("run.js"), WrittenAs::File);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(verdict, ContentVerdict::CouldNotWrite);
    assert!(verdict.could_not_judge());
    assert_eq!(session.content_confirms(&policy, b"x", Path::new("/etc/escaped"), WrittenAs::File), ContentVerdict::CouldNotWrite);
    assert_eq!(session.content_confirms(&policy, b"x", Path::new("../escaped"), WrittenAs::File), ContentVerdict::CouldNotWrite);
}
