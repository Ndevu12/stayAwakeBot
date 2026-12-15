//! Signs a JWT's signing input with RS256 through `openssl`, the key fed through a pipe.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::location::find_openssl;
use crate::env::Environment;
use crate::network::github::app_installation::Rs256Signer;
use crate::programs::secret_pipe::run_reading_secret;
use crate::programs::{Invocation, RunError};

pub const OPENSSL_TIME_LIMIT: Duration = Duration::from_secs(10);
const ENCRYPTED: &str = "encrypted private keys are unsupported — provide an unencrypted PEM";
const SMALLEST_SIGNATURE: usize = 62;
const LARGEST_SIGNATURE: usize = 2048;
const MOST_REPORTED: usize = 300;
const SHORTEST_KEY_LINE_CHECKED: usize = 16;

#[cfg(windows)]
const INSTALL_OPENSSL: &str = "winget install --id Git.Git -e";
#[cfg(target_os = "macos")]
const INSTALL_OPENSSL: &str = "brew install openssl";
#[cfg(not(any(windows, target_os = "macos")))]
const INSTALL_OPENSSL: &str = "sudo apt install openssl";

/// Signs with the `openssl` found for saw, or reports that there is none.
#[derive(Debug, Clone)]
pub struct OpensslSigner {
    pub openssl: Option<PathBuf>,
    pub timeout: Duration,
}

impl OpensslSigner {
    /// Use the `openssl` found for saw's environment and the git saw runs.
    pub fn found(env: &Environment, git: Option<&Path>) -> Self {
        OpensslSigner { openssl: find_openssl(env, git), timeout: OPENSSL_TIME_LIMIT }
    }
}

impl Rs256Signer for OpensslSigner {
    fn sign(&self, private_key_pem: &str, message: &[u8]) -> Result<Vec<u8>, String> {
        if private_key_pem.contains("ENCRYPTED") {
            return Err(ENCRYPTED.into());
        }
        let Some(openssl) = &self.openssl else {
            return Err(format!("the GitHub App key needs openssl, which is not installed; run `{INSTALL_OPENSSL}`"));
        };
        let invocation = Invocation {
            program: openssl.clone(),
            env: crate::network::minimal_env(),
            stdin: Some(message.to_vec()),
            timeout: self.timeout,
            ..Invocation::default()
        };
        let arguments = |key: &str| ["dgst", "-sha256", "-binary", "-passin", "pass:", "-sign", key].map(String::from).to_vec();
        let done = run_reading_secret(&invocation, private_key_pem.as_bytes(), &arguments).map_err(|error| match error {
            RunError::TimedOut(limit) => format!("openssl did not sign within {limit:?}"),
            RunError::NotStarted(why) => format!("openssl at {} could not start: {why}", openssl.display()),
            RunError::Io(why) => format!("openssl could not be given the key: {why}"),
        })?;
        if !done.succeeded() {
            return Err(format!("openssl refused the private key: {}", reported_error(&done.stderr, private_key_pem)));
        }
        if !(SMALLEST_SIGNATURE..=LARGEST_SIGNATURE).contains(&done.stdout.len()) {
            return Err(format!("openssl answered {} bytes, which is not an RS256 signature", done.stdout.len()));
        }
        Ok(done.stdout)
    }
}

/// Word what openssl wrote on standard error, holding back any of the key. Takes it and the key.
fn reported_error(stderr: &[u8], private_key_pem: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let key_lines: Vec<&str> = private_key_pem.lines().map(str::trim).filter(|line| line.len() >= SHORTEST_KEY_LINE_CHECKED && !line.starts_with("-----")).collect();
    if lines.is_empty() || lines.iter().any(|line| key_lines.iter().any(|key| line.contains(key))) {
        return "it gave no reason that can be shown".into();
    }
    let joined = lines.join("; ");
    match joined.char_indices().nth(MOST_REPORTED) {
        Some((cut, _)) => format!("{}…", &joined[..cut]),
        None => joined,
    }
}
