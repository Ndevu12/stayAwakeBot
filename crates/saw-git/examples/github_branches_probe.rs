//! List a GitHub repository's fix branches over scripted transports, given in JSON lines, and answer
//! with each transport tried and the branches listed, once per time asked.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead};
use std::sync::Mutex;

use saw_git::remote::{GitRunner, GithubCloner, GithubToken};
use saw_git::{GitError, Request};
use saw_platform::programs::Finished;
use serde_json::{Value, json};

/// Runs no git: lists the scripted branches over the transports said to reach GitHub, keeping each transport tried, HTTPS the one that carries saw's settings.
struct ScriptedTransports {
    inherited: BTreeMap<OsString, OsString>,
    reaching: Vec<String>,
    listed: String,
    tried: Mutex<Vec<String>>,
}

impl GitRunner for ScriptedTransports {
    fn run(&self, request: &Request<'_>) -> Result<Finished, GitError> {
        let transport = if request.saw_settings.is_some() { "https" } else { "ssh" };
        self.tried.lock().unwrap().push(transport.to_string());
        let reached = self.reaching.iter().any(|reaching| reaching == transport);
        Ok(Finished { code: Some(if reached { 0 } else { 128 }), stdout: if reached { self.listed.clone().into_bytes() } else { Vec::new() }, stderr: Vec::new() })
    }

    fn inherited(&self) -> &BTreeMap<OsString, OsString> {
        &self.inherited
    }
}

fn answer(value: &Value) -> Value {
    let runner = ScriptedTransports {
        inherited: BTreeMap::new(),
        reaching: value["reaching"].as_array().into_iter().flatten().map(|transport| transport.as_str().unwrap().to_string()).collect(),
        listed: value["listed"].as_str().unwrap_or_default().to_string(),
        tried: Mutex::new(Vec::new()),
    };
    let cloner = GithubCloner::new(&runner, value["token"].as_str().map(|token| GithubToken::new(token.to_string())));
    let slug = value["slug"].as_str().unwrap();
    let listed: Vec<Option<Vec<String>>> = (0..value["times"].as_u64().unwrap_or(1)).map(|_| cloner.branches_starting(slug, "security/auto-clean")).collect();
    json!({"tried": runner.tried.into_inner().unwrap(), "listed": listed})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&request));
    }
}
