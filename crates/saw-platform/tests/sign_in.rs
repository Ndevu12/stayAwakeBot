//! Tests for finding the GitHub sign-in.

use std::cell::Cell;
use std::collections::BTreeMap;

use saw_platform::env::Environment;
use saw_platform::network::github::app_installation::{AppMinting, Rs256Signer};
use saw_platform::network::github::sign_in::{resolve_token, TokenSource, GITHUB_HOST};
use saw_platform::network::{NetworkError, Request, Response};
use saw_platform::programs::{Asker, Finished};
use saw_platform::sandbox::Isolated;

struct NoSigner;

impl Rs256Signer for NoSigner {
    fn sign(&self, _private_key_pem: &str, _message: &[u8]) -> Result<Vec<u8>, String> {
        Err("no key".into())
    }
}

struct CountingAsker(Cell<usize>);

impl Asker for CountingAsker {
    fn ask(&self, _argv: &[String]) -> Option<Finished> {
        self.0.set(self.0.get() + 1);
        None
    }
}

fn offline(_request: &Request) -> Result<Response, NetworkError> {
    panic!("no request is made without an App")
}

fn environment(sandbox: &Isolated, extra: &[(&str, &str)]) -> Environment {
    let mut variables: BTreeMap<String, String> =
        sandbox.sandbox().env().variables().iter().filter(|(name, _)| name.as_str() != "PATH").map(|(n, v)| (n.clone(), v.clone())).collect();
    let no_programs = sandbox.root().join("no-programs");
    std::fs::create_dir_all(&no_programs).unwrap();
    variables.insert("PATH".into(), no_programs.display().to_string());
    variables.extend(extra.iter().map(|(name, value)| (name.to_string(), value.to_string())));
    Environment::from_variables(variables)
}

#[test]
fn a_token_variable_wins_and_nothing_else_is_asked() {
    let sandbox = Isolated::new("sign-in-variable").unwrap();
    let env = environment(&sandbox, &[("GITHUB_TOKEN", " secret-value "), ("GH_APP_ID", "7")]);
    let asker = CountingAsker(Cell::new(0));
    let app = AppMinting { env: &env, fetch: &offline, signer: &NoSigner, now_seconds: 0 };
    let found = resolve_token(&env, &asker, &app, GITHUB_HOST);
    assert_eq!((found.token.as_deref(), found.source), (Some("secret-value"), Some(TokenSource::Variable("GITHUB_TOKEN"))));
    assert_eq!(asker.0.get(), 0);
    assert!(!format!("{found:?}").contains("secret-value"));
}

#[test]
fn no_sign_in_without_the_cli_or_an_app() {
    let sandbox = Isolated::new("sign-in-none").unwrap();
    let env = environment(&sandbox, &[]);
    let asker = CountingAsker(Cell::new(0));
    let app = AppMinting { env: &env, fetch: &offline, signer: &NoSigner, now_seconds: 0 };
    let found = resolve_token(&env, &asker, &app, GITHUB_HOST);
    assert_eq!((found.token, found.source, found.reported.len()), (None, None, 0));
    assert_eq!(asker.0.get(), 0);
}
