//! Sweep `saw fix` or `saw discard` across GitHub repositories served from the caller's folder, against GitHub
//! answers given in JSON lines, and answer with what it said, each request it sent and each outcome.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_act::remediator::{FixVerdict, Grade, Progress};
use saw_cli::commands::discard::discard_remote;
use saw_cli::commands::fix::{RemoteFixWorkers, fix_remote};
use saw_cli::commands::remote_sweep::SweepReach;
use saw_cli::commands::remote_targets::NamedOnLine;
use saw_engine::policy::GithubAccounts;
use saw_git::remote::GitRunner;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::network::github::API;
use saw_platform::network::github::sign_in::{SignIn, TokenSource};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::sandbox::scratch::Scratch;
use serde_json::{Value, json};

/// The verdict the probe gives for each clone it is handed.
/// What a sweep on several workers clones with and opens: the probe's git and folder, each fix answered as submitted.
struct ProbeWorkers<'a> {
    git: &'a Git,
    scratch: &'a Scratch,
}

impl RemoteFixWorkers for ProbeWorkers<'_> {
    type Verdict = Submitted;
    type Worker = ();
    fn worker(&self) -> Result<(), String> {
        Ok(())
    }
    fn cloning<'w>(&'w self, _worker: &'w ()) -> (&'w dyn GitRunner, &'w Scratch) {
        (self.git, self.scratch)
    }
    fn say_config_left_out(&self, _slugs: &[String], _err: &mut dyn Write) -> io::Result<()> {
        Ok(())
    }
    fn submit(&self, _worker: &(), _clone: &Path, slug: &str, _token: Option<&str>) -> Result<Submitted, String> {
        Ok(Submitted(format!("{slug}: submitted")))
    }
}

struct Submitted(String);

impl FixVerdict for Submitted {
    fn grade(&self) -> Grade {
        Grade::Done
    }

    fn acted(&self) -> bool {
        true
    }

    fn render(&self, _attended: bool) -> String {
        self.0.clone()
    }
}

/// Keeps what a sweep writes and reports, in order.
#[derive(Default)]
struct Said(Mutex<String>);

impl Progress for Said {
    fn enabled(&self) -> bool {
        false
    }

    fn line(&self, text: &str) {
        self.0.lock().unwrap().push_str(&format!("{text}\n"));
    }

    fn target(&self, _label: &str, _index: usize, _of: usize) {}

    fn start(&self, _steps: usize) {}
}

impl Write for &Said {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().push_str(&String::from_utf8_lossy(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().map(|text| text.as_str().unwrap().to_string()).collect()
}

fn swept(value: &Value) -> Value {
    let work = PathBuf::from(value["work"].as_str().unwrap());
    let answers = RefCell::new(value["answers"].as_array().cloned().unwrap_or_default());
    let sent = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let body = request.body.as_ref().map(|body| String::from_utf8_lossy(body).to_string());
        sent.borrow_mut().push(json!([request.method, request.url.trim_start_matches(API), body]));
        let mut answers = answers.borrow_mut();
        let answer = if answers.is_empty() { json!([404, "{}"]) } else { answers.remove(0) };
        let headers = answer[2].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), value.as_str().unwrap().to_string())).collect();
        Ok(Response { status: u16::try_from(answer[0].as_u64().unwrap()).unwrap(), headers, body: answer[1].as_str().unwrap().as_bytes().to_vec() })
    };
    let folders = Folders { empty_hooks: work.join("hooks"), neutral: work.join("neutral") };
    let inherited: BTreeMap<OsString, OsString> = value["env"].as_object().into_iter().flatten().map(|(name, text)| (OsString::from(name), OsString::from(text.as_str().unwrap()))).collect();
    let git = Git::new(folders, inherited);
    let scratch = Scratch::new(work.join("tmp"), work.join("kept"));
    let environment = Environment::from_variables(BTreeMap::new());
    let (users, orgs) = (texts(&value["configured_users"]), texts(&value["configured_orgs"]));
    let accounts = GithubAccounts { named: !(users.is_empty() && orgs.is_empty()), users, orgs, include_forks: false, include_archived: false, unusable: None };
    let sign_in = SignIn { token: value["token"].as_str().map(str::to_string), source: Some(TokenSource::Variable("GH_SECURITY_TOKEN")), reported: Vec::new() };
    let reach = SweepReach { fetch: &fetch, git: &git, scratch: &scratch, environment: &environment, accounts: &accounts, sign_in };
    let (slugs, users, orgs) = (texts(&value["slugs"]), texts(&value["users"]), texts(&value["orgs"]));
    let named = NamedOnLine { slugs: &slugs, users: &users, orgs: &orgs };
    let said = Said::default();
    let outcomes: Vec<String> = if value["command"] == "fix" {
        let submit = |_clone: &Path, slug: &str, _token: Option<&str>, _spin: bool| Ok(Submitted(format!("{slug}: submitted")));
        fix_remote(&reach, &named, &submit, &ProbeWorkers { git: &git, scratch: &scratch }, &said, 1, false, &mut &said).unwrap().unwrap_or_default().into_iter().map(|outcome| outcome.summary).collect()
    } else {
        discard_remote(&reach, &named, value["branch"].as_bool().unwrap_or(false), value["pr"].as_bool().unwrap_or(false), false, &mut &said).unwrap().outcomes.into_iter().map(|outcome| outcome.line).collect()
    };
    json!({"said": said.0.into_inner().unwrap(), "requests": sent.into_inner(), "outcomes": outcomes})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", swept(&value));
    }
}
