//! The credential check, on prepared homes with stores that answer as each platform's would.

use std::collections::BTreeMap;
use std::path::Path;

use saw_domains::host::credentials::{check_credentials, keychain_predicate, CredentialHost, HostSystem};
use saw_domains::host::models::{ids_of, HygieneIssue};
use saw_git::{Folders, Git};
use saw_platform::credential_stores::{CredentialStoreQuestions, StoreAnswer};
use saw_platform::env::Environment;
use saw_platform::sandbox::Isolated;

/// Stores that answer from fixed replies: the keychain's exit code, Credential Manager's listing,
/// and the file search's exit code.
#[derive(Default)]
struct FixedStores {
    keychain: BTreeMap<String, Option<i32>>,
    targets: Option<String>,
    file_search: Option<i32>,
}

impl CredentialStoreQuestions for FixedStores {
    fn keychain_exit(&self, args: &[&str]) -> Option<Option<i32>> {
        self.keychain.get(&args.join(" ")).copied()
    }

    fn session_bus(&self, _args: &[&str]) -> Option<StoreAnswer> {
        None
    }

    fn credential_manager_targets(&self) -> Option<StoreAnswer> {
        self.targets.clone().map(|stdout| StoreAnswer { code: Some(0), stdout })
    }

    fn file_mentions(&self, _path: &Path, _text: &str, _windows: bool) -> Option<Option<i32>> {
        Some(self.file_search)
    }

    fn process_command_name(&self, _pid: &str) -> Option<Vec<u8>> {
        None
    }
}

fn checked(isolated: &Isolated, system: HostSystem, stores: &FixedStores) -> (Vec<HygieneIssue>, Option<String>) {
    let mut variables = isolated.sandbox().env().variables().clone();
    variables.insert("GIT_CONFIG_SYSTEM".into(), "/dev/null".into());
    let env = Environment::from_variables(variables);
    let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
    let git = Git::new(folders, env.os_variables().clone());
    let host = CredentialHost { env: &env, system, stores, git: &git, seeded_repositories: Vec::new() };
    (check_credentials(&host), keychain_predicate(&host))
}

const GIT_ITEM: &str = "-s github.com -r htps -t dflt";
const IMPOSSIBLE_ITEM: &str = "-s saw-selftest-no-such-host.invalid";

#[test]
fn a_keychain_token_git_reads_is_in_use_and_names_no_removal() {
    let isolated = Isolated::new("credentials-macos").unwrap();
    isolated.file("home/.gitconfig", b"[credential]\n\thelper = osxkeychain\n").unwrap();
    let stores = FixedStores { keychain: BTreeMap::from([(GIT_ITEM.into(), Some(0)), (IMPOSSIBLE_ITEM.into(), Some(44))]), ..Default::default() };
    let (issues, predicate) = checked(&isolated, HostSystem::MacOs, &stores);
    assert_eq!(ids_of(&issues), ["cached-github-keychain"]);
    assert_eq!(issues[0].title, "GitHub token cached in the macOS login Keychain — review its lifetime/scope".into());
    assert!(issues[0].detail.with_surrogates_replaced().contains("HTTPS auth is IN USE"));
    assert_eq!(issues[0].command, None);
    assert_eq!(predicate, None);
}

#[test]
fn a_keychain_that_answers_yes_to_everything_is_not_read() {
    let isolated = Isolated::new("credentials-macos-lies").unwrap();
    let stores = FixedStores { keychain: BTreeMap::from([(IMPOSSIBLE_ITEM.into(), Some(0))]), ..Default::default() };
    let (issues, predicate) = checked(&isolated, HostSystem::MacOs, &stores);
    assert_eq!(ids_of(&issues), ["cached-github-keychain-unread"]);
    assert_eq!(issues[0].title, "The macOS login Keychain was not read".into());
    assert_eq!(predicate.as_deref(), Some("This host's credential store did not answer as expected, so the keychain was not read."));
    let silent = checked(&isolated, HostSystem::MacOs, &FixedStores::default());
    assert!(silent.1.unwrap().contains("`security` did not run"));
}

#[test]
fn an_unused_keychain_token_names_the_verified_removal() {
    let isolated = Isolated::new("credentials-unused").unwrap();
    isolated.file("home/.gitconfig", b"[credential]\n\thelper = cache\n").unwrap();
    isolated.file("home/.ssh/id_ed25519", b"key").unwrap();
    let stores = FixedStores { keychain: BTreeMap::from([(GIT_ITEM.into(), Some(0))]), ..Default::default() };
    let (issues, _) = checked(&isolated, HostSystem::MacOs, &stores);
    assert!(issues[0].detail.with_surrogates_replaced().contains("Git does not read it, so it looks unused. This machine also has an SSH key,"));
    let command = issues[0].command.as_ref().unwrap().with_surrogates_replaced();
    let command = command.as_str();
    assert!(command.starts_with("ssh -T git@github.com"));
    assert!(command.contains("\nsecurity delete-internet-password -s github.com -r htps -t dflt"));
    assert!(command.ends_with("no credential is cached any more"));
}

#[test]
fn windows_targets_are_each_named_for_removal() {
    let isolated = Isolated::new("credentials-windows").unwrap();
    let listing = "Currently stored credentials:\r\n\r\n    Target: LegacyGeneric:target=git:https://me@github.com\r\n    \
                   Target: LegacyGeneric:target=git:https://gitlab.com\r\n";
    let stores = FixedStores { targets: Some(listing.into()), ..Default::default() };
    let (issues, predicate) = checked(&isolated, HostSystem::Windows, &stores);
    assert_eq!(ids_of(&issues), ["cached-github-keychain"]);
    assert!(issues[0].command.as_ref().unwrap().with_surrogates_replaced().contains(
        "\nMSYS_NO_PATHCONV=1 cmdkey /delete:git:https://me@github.com   # remove it from Windows Credential Manager\n"
    ));
    assert_eq!(predicate, None);
    let unread = checked(&isolated, HostSystem::Windows, &FixedStores::default()).0;
    assert_eq!(unread[0].title, "Windows Credential Manager was not read".into());
}

#[test]
fn a_plaintext_credential_file_is_a_warning_and_an_unsearchable_one_is_unknown() {
    let isolated = Isolated::new("credentials-plaintext").unwrap();
    let file = isolated.file("home/.git-credentials", b"https://u:t@github.com\n").unwrap();
    let found = checked(&isolated, HostSystem::Other, &FixedStores { file_search: Some(0), ..Default::default() }).0;
    assert_eq!(ids_of(&found), ["git-credentials-plaintext"]);
    assert!(found[0].detail.with_surrogates_replaced().starts_with(&format!("{} stores a github.com credential in PLAINTEXT", file.display())));
    assert!(!found[0].detail.with_surrogates_replaced().contains("u:t"));
    let elsewhere = checked(&isolated, HostSystem::Other, &FixedStores { file_search: Some(1), ..Default::default() }).0;
    assert!(elsewhere.is_empty());
    let failed = checked(&isolated, HostSystem::Other, &FixedStores { file_search: Some(2), ..Default::default() }).0;
    assert_eq!(ids_of(&failed), ["git-credentials-unread"]);
    assert_eq!(failed[0].severity, "unknown");
}
