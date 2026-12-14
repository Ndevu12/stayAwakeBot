//! Asks this account's credential stores read-only questions: the macOS Keychain, the Secret
//! Service on the session bus, Windows Credential Manager, and whether a file names a host. Each
//! question reads names, attributes or exit statuses only, never a stored secret.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_utils::program_text::decoded_text;

use crate::env::Environment;
use crate::files::{read_regular, Follow};
use crate::programs::{run, Invocation};

/// How long each question may take, as main allows.
const QUESTION_TIMEOUT: Duration = Duration::from_secs(10);

/// The most bytes read of a process's command name.
const MOST_COMMAND_NAME_BYTES: u64 = 4096;

/// What a store's program answered: its exit code, none when a signal ended it, and its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreAnswer {
    pub code: Option<i32>,
    pub stdout: String,
}

/// The read-only questions the credential check asks, injected for tests to answer.
pub trait CredentialStoreQuestions {
    /// Ask the macOS `security` tool about a keychain item. Takes its arguments. Returns its exit
    /// code, or none when it did not run.
    fn keychain_exit(&self, args: &[&str]) -> Option<Option<i32>>;

    /// Call a method on the session bus with `gdbus call --session`. Takes the arguments that
    /// follow. Returns the answer, or none when gdbus did not run.
    fn session_bus(&self, args: &[&str]) -> Option<StoreAnswer>;

    /// List Windows Credential Manager's target names with `cmdkey /list`. Returns the answer, or
    /// none when cmdkey did not run.
    fn credential_manager_targets(&self) -> Option<StoreAnswer>;

    /// Search a file for text without saw reading it: `findstr` on Windows, `grep` elsewhere. Takes
    /// the file, the text and whether this is Windows. Returns the search's exit code, or none when
    /// it did not run.
    fn file_mentions(&self, path: &Path, text: &str, windows: bool) -> Option<Option<i32>>;

    /// Read the command name of a running process from `/proc`. Takes its id as text. Returns the
    /// name's bytes, or none when it could not be read.
    fn process_command_name(&self, pid: &str) -> Option<Vec<u8>>;
}

/// Asks this machine's own credential stores, with the environment saw was given.
pub struct SystemCredentialStores {
    env: BTreeMap<String, String>,
}

impl SystemCredentialStores {
    /// Build the questioner. Takes the environment the programs run with, git's terminal prompt
    /// turned off. Returns it.
    pub fn new(env: &Environment) -> SystemCredentialStores {
        let mut variables = env.variables().clone();
        variables.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
        SystemCredentialStores { env: variables }
    }

    fn ask(&self, program: &str, args: &[&str]) -> Option<StoreAnswer> {
        let invocation = Invocation {
            program: PathBuf::from(program),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            env: self.env.clone(),
            timeout: QUESTION_TIMEOUT,
            ..Invocation::default()
        };
        let done = run(&invocation).ok()?;
        Some(StoreAnswer { code: done.code, stdout: decoded_text(&done.stdout) })
    }
}

impl CredentialStoreQuestions for SystemCredentialStores {
    fn keychain_exit(&self, args: &[&str]) -> Option<Option<i32>> {
        let mut asked = vec!["find-internet-password"];
        asked.extend_from_slice(args);
        self.ask("security", &asked).map(|answer| answer.code)
    }

    fn session_bus(&self, args: &[&str]) -> Option<StoreAnswer> {
        let mut asked = vec!["call", "--session"];
        asked.extend_from_slice(args);
        self.ask("gdbus", &asked)
    }

    fn credential_manager_targets(&self) -> Option<StoreAnswer> {
        self.ask("cmdkey", &["/list"])
    }

    fn file_mentions(&self, path: &Path, text: &str, windows: bool) -> Option<Option<i32>> {
        let shown = path.display().to_string();
        let needle = format!("/C:{text}");
        let search: Vec<&str> =
            if windows { vec!["findstr", "/M", &needle, &shown] } else { vec!["grep", "-q", "-F", text, &shown] };
        self.ask(search[0], &search[1..]).map(|answer| answer.code)
    }

    fn process_command_name(&self, pid: &str) -> Option<Vec<u8>> {
        read_regular(&Path::new("/proc").join(pid).join("comm"), MOST_COMMAND_NAME_BYTES, Follow::Links, None).ok()
    }
}
