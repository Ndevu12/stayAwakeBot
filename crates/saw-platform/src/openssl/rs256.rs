//! Signs a JWT's signing input with RS256 through `openssl`, the key fed through a pipe.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::config::{configuration_for, OPENSSL_CONF};
use super::key_size::modulus_bytes;
use super::location::{find_openssl, resolved};
use crate::env::Environment;
use crate::network::github::app_installation::Rs256Signer;
use crate::programs::secret_pipe::run_reading_secret;
use crate::programs::{Invocation, RunError};

pub const OPENSSL_TIME_LIMIT: Duration = Duration::from_secs(10);
const ENCRYPTED: &str = "encrypted private keys are unsupported — provide an unencrypted PEM";
const MOST_REPORTED: usize = 300;
const SHORTEST_KEY_PIECE_CHECKED: usize = 16;

#[cfg(windows)]
const MISSING_OPENSSL: &str =
    "the GitHub App key needs openssl from Git for Windows or Program Files, and none is installed; run `winget install --id Git.Git -e`";
#[cfg(target_os = "macos")]
const MISSING_OPENSSL: &str = "the GitHub App key needs the system's openssl at /usr/bin/openssl, which is missing";
#[cfg(not(any(windows, target_os = "macos")))]
const MISSING_OPENSSL: &str = "the GitHub App key needs openssl, which is not installed; run `sudo apt install openssl`";

/// Signs with the `openssl` found for saw, or reports that there is none.
#[derive(Debug, Clone)]
pub struct OpensslSigner {
    pub openssl: Option<PathBuf>,
    pub timeout: Duration,
}

impl OpensslSigner {
    /// Use the `openssl` found for saw's environment and the git it runs.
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
            return Err(MISSING_OPENSSL.into());
        };
        let mut env = crate::network::minimal_env();
        if cfg!(windows) {
            env.insert(OPENSSL_CONF.into(), configuration_for(openssl)?);
        }
        let install_folder = resolved(openssl).and_then(|found| found.parent().map(Path::to_path_buf));
        let Some(install_folder) = install_folder else {
            return Err(format!("openssl at {} cannot be found where it leads", openssl.display()));
        };
        let invocation = Invocation {
            program: openssl.clone(),
            env,
            cwd: Some(install_folder),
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
        let Some(expected) = modulus_bytes(private_key_pem) else {
            return Err("the private key is not an unencrypted RSA key in PEM".into());
        };
        if done.stdout.len() != expected {
            return Err(format!("openssl answered {} bytes, not the key's {expected}-byte RS256 signature", done.stdout.len()));
        }
        Ok(done.stdout)
    }
}

/// Word openssl's own error lines, holding back any of the key. Takes standard error and the key.
fn reported_error(stderr: &[u8], private_key_pem: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| line.contains(":error:")).collect();
    let key_pieces: Vec<&str> = private_key_pem.split(|c: char| c.is_whitespace() || c == '-').filter(|piece| piece.len() >= SHORTEST_KEY_PIECE_CHECKED).collect();
    if lines.is_empty() || lines.iter().any(|line| key_pieces.iter().any(|piece| line.contains(piece))) {
        return "it gave no reason that can be shown".into();
    }
    let joined = lines.join("; ");
    match joined.char_indices().nth(MOST_REPORTED) {
        Some((cut, _)) => format!("{}…", &joined[..cut]),
        None => joined,
    }
}
