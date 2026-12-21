//! Tests that a fix judges content through the engine's scan, and never reads unjudged content as clean.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use saw_act::remediation::oracle::{CARRIES, CHANGED, UNREADABLE, could_not_judge, still_condemned};
use saw_act::fix::FixEngine;
use saw_act::remediator::{ScanJudge, judged};
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_engine::scan::{ContentVerdict, ScanSession};
use saw_platform::deadline::Deadline;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_platform::sandbox::Isolated;
use saw_utils::encodings::surrogate_text::SurrogateText;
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

/// Build the inert loader sample saw confirms, from its pieces.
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
fn a_file_is_judged_by_the_engine_scan() {
    let isolated = Isolated::new("remediator-engine").unwrap();
    let (policy, session) = opened(&isolated);
    let judge = ScanJudge { session: &session, policy: &policy };
    let checkout = isolated.root().join("checkout");
    let path = SurrogateText::from("app/run.js");
    isolated.file("checkout/app/run.js", loader_line().as_bytes()).unwrap();
    assert_eq!(still_condemned(&checkout, &path, &judge), CARRIES);
    fs::write(checkout.join("app/run.js"), "export const two = 1 + 1;\n").unwrap();
    assert_eq!(still_condemned(&checkout, &path, &judge), CHANGED);
}

#[test]
fn content_the_engine_could_not_judge_is_never_clean() {
    let isolated = Isolated::new("remediator-engine").unwrap();
    let (policy, session) = opened(&isolated);
    let judge = ScanJudge { session: &session, policy: &policy };
    let checkout = isolated.root().join("checkout");
    let path = SurrogateText::from("run.js");
    isolated.file("checkout/run.js", b"export const two = 1 + 1;\n").unwrap();
    let scratch = session.scratch().root().unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o500)).unwrap();
    let verdict = still_condemned(&checkout, &path, &judge);
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(verdict, UNREADABLE);
    for unjudged in [ContentVerdict::CouldNotWrite, ContentVerdict::CouldNotScan] {
        assert!(could_not_judge(judged(unjudged).as_deref()));
    }
    assert_eq!(judged(ContentVerdict::Clean), None);
}

#[test]
fn the_fix_command_judges_with_the_engine_scan() {
    let isolated = Isolated::new("remediator-engine").unwrap();
    let (policy, session) = opened(&isolated);
    let engine = FixEngine::open(&session, &policy).unwrap();
    let checkout = isolated.root().join("checkout");
    let path = SurrogateText::from("app/run.js");
    isolated.file("checkout/app/run.js", loader_line().as_bytes()).unwrap();
    assert_eq!(still_condemned(&checkout, &path, &engine.judge), CARRIES);
    fs::write(checkout.join("app/run.js"), "export const two = 1 + 1;\n").unwrap();
    assert_eq!(still_condemned(&checkout, &path, &engine.judge), CHANGED);
}
