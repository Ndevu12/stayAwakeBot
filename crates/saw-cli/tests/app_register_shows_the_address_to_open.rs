//! Tests that `saw auth app register --no-browser` shows each address to open in place of opening a
//! browser.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::auth::{self, AuthRun};
use saw_cli::commands::scan::signed_out;
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::{run, Invocation};
use saw_platform::sandbox::Isolated;
use saw_utils::local_time::Now;

const NOW: Now = Now { utc_microseconds: 1_797_336_000_000_000, local_offset_seconds: 0 };
const CONVERTED: &str = r#"{"id": 123, "slug": "sandbox-app", "name": "Sandbox App", "pem": "-----BEGIN RSA PRIVATE KEY-----\nnot-a-real-key\n-----END RSA PRIVATE KEY-----\n"}"#;
const SHOWN: &str = "open in your browser: ";

/// Fetch a loopback address with curl and give the page.
fn curl(url: &str) -> String {
    let args = ["-s", "--noproxy", "*", url].map(String::from).to_vec();
    let env = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
    let invocation = Invocation { program: PathBuf::from("/usr/bin/curl"), args, env, timeout: Duration::from_secs(20), ..Invocation::default() };
    String::from_utf8(run(&invocation).unwrap().stdout).unwrap()
}

/// The output stream, standing in for the person who reads each address shown and opens it.
#[derive(Default)]
struct Reader {
    written: Vec<u8>,
    line: Vec<u8>,
    server: Option<(String, String)>,
}

impl Reader {
    fn open(&mut self, url: &str) {
        if let Some(base) = url.strip_suffix("/start") {
            let page = curl(url);
            let state = page.split("apps/new?state=").nth(1).and_then(|rest| rest.split('"').next()).unwrap().to_string();
            curl(&format!("{base}/callback?state={state}&code=abc"));
            self.server = Some((base.to_string(), state));
        } else if let Some((base, state)) = self.server.clone() {
            curl(&format!("{base}/setup?state={state}&installation_id=987&setup_action=install"));
        }
    }
}

impl Write for Reader {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        for byte in bytes {
            if *byte != b'\n' {
                self.line.push(*byte);
                continue;
            }
            let line = String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned();
            if let Some(address) = line.strip_prefix(SHOWN) {
                self.open(address);
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn with_no_browser_each_address_is_shown_and_none_is_opened() {
    let isolated = Isolated::new("app-register-shown").unwrap();
    let argv: Vec<String> = ["auth", "app", "register", "--no-browser"].map(String::from).to_vec();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { panic!("refused: {argv:?}") };
    let github = |_: &Request| -> Result<Response, NetworkError> { Ok(Response { status: 201, headers: Vec::new(), body: CONVERTED.as_bytes().to_vec() }) };
    let needs = AuthRun {
        environment: isolated.sandbox().env(),
        now: NOW,
        output_is_terminal: false,
        transport: &github,
        sign_in: &signed_out,
        open_browser: &|url| panic!("a browser was opened at {url}"),
    };
    let (mut out, mut err) = (Reader::default(), Vec::new());
    let status = auth::run(&parsed, &needs, &mut out, &mut err);
    let said = String::from_utf8(out.written).unwrap();
    let shown: Vec<&str> = said.lines().filter_map(|line| line.strip_prefix(SHOWN)).collect();
    assert_eq!(status, 0, "{said}{}", String::from_utf8_lossy(&err));
    assert!(shown.len() == 2 && shown[0].starts_with("http://127.0.0.1:") && shown[1].contains("sandbox-app"), "{said}");
    assert!(said.contains("installed (installation_id=987)"), "{said}");
    assert!(said.contains("open each address below in a browser") && !said.contains("a browser will open"), "{said}");
}
