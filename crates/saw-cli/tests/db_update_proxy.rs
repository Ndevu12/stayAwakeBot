//! `saw db update` never passes over an https proxy setting that is not UTF-8: the update stops
//! before any request is sent.

#![cfg(unix)]

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::db::{self, DbRun};
use saw_engine::policy::advisory_update::OsvExports;
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_796_828_400_000_000, local_offset_seconds: 0 };

#[test]
fn an_https_proxy_that_is_not_utf8_stops_the_update_before_a_request() {
    if saw_platform::network::find_curl().is_err() {
        return;
    }
    let isolated = Isolated::new("db-update-proxy").unwrap();
    let folder = isolated.folder("cache").unwrap();
    let argv: Vec<String> = ["db", "update", "-e", "npm", "--cache-dir"].iter().map(|word| word.to_string()).chain([folder.display().to_string()]).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let exports = OsvExports {
        environment: vec![
            (OsString::from("HTTPS_PROXY"), OsString::from("http://127.0.0.1:9")),
            (OsString::from("https_proxy"), OsString::from_vec(b"http://pr\xffoxy:8080".to_vec())),
        ],
    };
    let environment = Environment::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = db::run(&parsed, &DbRun { environment: &environment, now: NOW, exports: &exports, output_is_terminal: false, error_is_terminal: false }, &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    assert_ne!(status, 0);
    assert!(err.contains("the https proxy setting is not text"), "{err}");
}
