//! Credential-exposure hygiene: a github.com token cached in the operating system's credential store
//! (the macOS Keychain, the Secret Service on Linux, Windows Credential Manager) or kept in plaintext
//! in `~/.git-credentials`. Nothing here reads or prints a secret.

pub mod finding;
pub mod helpers;
pub mod settings;
pub mod stores;

use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_platform::credential_stores::CredentialStoreQuestions;
use saw_platform::env::Environment;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::SurrogateTextBuilder;
use saw_utils::characters::upper;

use super::models::{GIT_CREDENTIALS_UNREAD_ID, HygieneIssue, WIPER_NOTE};

pub use stores::{keychain_predicate, KeychainStore};

/// The documentation page every credential finding links to.
pub const CREDENTIAL_HYGIENE_DOC: &str = "https://saw-docs.ndevuspace.com/go/credential-hygiene/";

/// The operating systems whose credential store the check reads, as main tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSystem {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl HostSystem {
    /// Name the system this program was built for. Returns it.
    pub fn current() -> HostSystem {
        if cfg!(target_os = "macos") {
            HostSystem::MacOs
        } else if cfg!(target_os = "linux") {
            HostSystem::Linux
        } else if cfg!(windows) {
            HostSystem::Windows
        } else {
            HostSystem::Other
        }
    }
}

/// What the credential check looks at: the account's environment, which system it is, the stores
/// to ask, the git to read settings with, and the repositories saw's hooks have seen.
pub struct CredentialHost<'a> {
    pub env: &'a Environment,
    pub system: HostSystem,
    pub stores: &'a dyn CredentialStoreQuestions,
    pub git: &'a Git,
    pub seeded_repositories: Vec<PathBuf>,
}

impl CredentialHost<'_> {
    /// Return where git keeps plaintext credentials for this account.
    pub fn git_credentials_path(&self) -> PathBuf {
        self.env.home().join(".git-credentials")
    }
}

/// List the credential findings for this account. Takes what the check looks at. Returns a finding
/// for a github.com token cached in the platform's store and one for a token kept in plaintext in
/// `~/.git-credentials`, and a finding for each of the two that could not be read.
pub fn check_credentials(host: &CredentialHost) -> Vec<HygieneIssue> {
    let mut issues = Vec::new();
    if let Some((store, present)) = stores::detect_cached_credential(host) {
        match present {
            Some(true) => issues.push(finding::keychain_finding(host, &store)),
            Some(false) => {}
            None => issues.push(store_unread(&store)),
        }
    }
    match plaintext_file_names_github(host) {
        Some(true) => issues.push(plaintext_finding(&host.git_credentials_path())),
        Some(false) => {}
        None => issues.push(with_reference(HygieneIssue::new(
            GIT_CREDENTIALS_UNREAD_ID,
            "unknown",
            "The git credential file was not read",
            "Whether it stores a github.com credential is not known.",
            "Run the audit again once your git credential file is readable.",
        ))),
    }
    issues
}

/// Tell whether `~/.git-credentials` names github.com, searched without saw reading the file. Takes
/// what the check looks at. Returns the answer: false for a missing file, none for a file that
/// could not be searched.
pub fn plaintext_file_names_github(host: &CredentialHost) -> Option<bool> {
    let path = host.git_credentials_path();
    if !settings::is_file(&path)? {
        return Some(false);
    }
    std::fs::File::open(&path).ok()?;
    match host.stores.file_mentions(&path, "github.com", host.system == HostSystem::Windows)? {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

fn store_unread(store: &KeychainStore) -> HygieneIssue {
    let first_length = store.name.chars().next().map_or(0, char::len_utf8);
    let capitalized = format!("{}{}", upper(&store.name[..first_length]), &store.name[first_length..]);
    with_reference(HygieneIssue::new(
        "cached-github-keychain-unread",
        "unknown",
        &format!("{capitalized} was not read"),
        "Whether it holds git's github.com token is not known.",
        &format!("Run the audit again in a desktop session with {} unlocked.", store.name),
    ))
}

/// Build the warning for a github.com credential kept in a plaintext credential file. Takes the
/// file's path. Returns the finding.
pub fn plaintext_finding(path: &Path) -> HygieneIssue {
    let mut detail = SurrogateTextBuilder::default();
    detail.push_view(path_text(path).view());
    detail.push_str(
        " stores a github.com credential in PLAINTEXT (credential.helper=store) — any process running as you can \
         read it. The git-HTTPS store only; your gh token and SSH keys are separate.",
    );
    let mut issue = with_reference(HygieneIssue::new(
        "git-credentials-plaintext",
        "warning",
        "Plaintext GitHub credential in ~/.git-credentials",
        detail.finish(),
        format!("Switch to a keychain helper or SSH, then delete the file. Rotate the token LAST: {WIPER_NOTE}."),
    ));
    issue.command = Some(
        "git config --global credential.helper osxkeychain   # or: gh auth setup-git\n\
         rm ~/.git-credentials                                # after the helper is switched"
            .into(),
    );
    issue
}

fn with_reference(mut issue: HygieneIssue) -> HygieneIssue {
    issue.reference = Some(CREDENTIAL_HYGIENE_DOC.into());
    issue
}
