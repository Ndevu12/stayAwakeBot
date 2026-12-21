//! Finds the GitHub sign-in a remote scan clones with, in main's order: a token variable, the GitHub
//! App's installation token, then the GitHub CLI's.

use saw_platform::env::Environment;
use saw_platform::network::Fetch;
use saw_platform::network::github::app_installation::AppMinting;
use saw_platform::network::github::sign_in::{GH_TIME_LIMIT, GITHUB_HOST, SignIn, resolve_token};
use saw_platform::openssl::rs256::OpensslSigner;
use saw_platform::programs::SystemAsker;
use saw_utils::local_time::Now;

/// The microseconds in one second.
const MICROSECONDS_PER_SECOND: i128 = 1_000_000;

/// Find the GitHub sign-in on this machine from the environment, the sender of the App's requests
/// and the moment an App token is minted at.
pub fn github_sign_in(environment: &Environment, fetch: Fetch<'_>, now: Now) -> SignIn {
    with_app_minting(environment, fetch, now, |app| resolve_token(environment, &SystemAsker { timeout: GH_TIME_LIMIT }, app, GITHUB_HOST))
}

/// Run work with what minting a GitHub App token needs: the environment, the sender of the App's
/// requests, the system's signer and the moment given.
pub fn with_app_minting<T>(environment: &Environment, fetch: Fetch<'_>, now: Now, work: impl FnOnce(&AppMinting<'_>) -> T) -> T {
    let signer = OpensslSigner::found(environment, None);
    let now_seconds = i64::try_from(now.utc_microseconds / MICROSECONDS_PER_SECOND).unwrap_or_default();
    work(&AppMinting { env: environment, fetch, signer: &signer, now_seconds })
}

/// Give no sign-in, for a run that finds none.
pub fn signed_out() -> SignIn {
    SignIn { token: None, source: None, reported: Vec::new() }
}
