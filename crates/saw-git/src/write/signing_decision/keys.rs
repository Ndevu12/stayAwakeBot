//! Finds the signing keys the operator already has: those their ssh-agent holds, then those in
//! their `~/.ssh` folder that open without a passphrase.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use saw_platform::programs::{self, Invocation};
use saw_platform::system_programs::system_program;

use crate::write::commit_signing::refusing_to_prompt;

const SSH_ADD: [&str; 2] = ["/usr/bin/ssh-add", "/bin/ssh-add"];
const SSH_KEYGEN: [&str; 2] = ["/usr/bin/ssh-keygen", "/bin/ssh-keygen"];
const KEY_FILES: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];
const PUBLIC_KEY_TYPES: [&str; 3] = ["ssh-", "ecdsa-", "sk-"];
const KEY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A key on this machine that can sign a commit: its public key, the value `user.signingkey` takes
/// for it, and where it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub public_key: String,
    pub signing_key: String,
    pub found_in: String,
}

/// Read the key type and body of an OpenSSH public key line, joined by one space.
pub fn public_key_of(line: &str) -> Option<String> {
    let fields: Vec<&str> = line.split_whitespace().take(2).collect();
    let [kind, body] = fields[..] else { return None };
    PUBLIC_KEY_TYPES.iter().any(|prefix| kind.starts_with(prefix)).then(|| format!("{kind} {body}"))
}

/// List the signing keys found on this machine, in the order they are tried.
pub fn keys_you_have(env: &BTreeMap<OsString, OsString>) -> Vec<SigningKey> {
    let mut keys = keys_in_agent(env);
    keys.extend(keys_in_ssh_folder(env));
    keys
}

/// List the software keys the operator's ssh-agent holds, none when no agent answers.
fn keys_in_agent(env: &BTreeMap<OsString, OsString>) -> Vec<SigningKey> {
    let (Some(ssh_add), true) = (system_program(&SSH_ADD), env.get(&OsString::from("SSH_AUTH_SOCK")).is_some_and(|socket| !socket.is_empty())) else { return Vec::new() };
    let Some(listed) = read(ssh_add, &["-L"], None, env) else { return Vec::new() };
    let agent_keys = listed.lines().filter_map(public_key_of).filter(|key| !key.starts_with("sk-"));
    agent_keys.map(|public_key| SigningKey { signing_key: if public_key.starts_with("ssh-") { public_key.clone() } else { format!("key::{public_key}") }, public_key, found_in: "your ssh-agent".into() }).collect()
}

/// List the keys in the operator's `.ssh` folder that open without a passphrase.
fn keys_in_ssh_folder(env: &BTreeMap<OsString, OsString>) -> Vec<SigningKey> {
    let (Some(ssh_keygen), Some(home)) = (system_program(&SSH_KEYGEN), env.get(&OsString::from("HOME"))) else { return Vec::new() };
    let folder = PathBuf::from(home).join(".ssh");
    let mut keys = Vec::new();
    for name in KEY_FILES {
        let private = folder.join(name);
        if !private.is_file() {
            continue;
        }
        let public_key = read(ssh_keygen.clone(), &["-y", "-P", "", "-f"], Some(private.clone().into_os_string()), env).and_then(|text| public_key_of(&text));
        if let Some(public_key) = public_key {
            keys.push(SigningKey { public_key, signing_key: private.to_string_lossy().into_owned(), found_in: format!("~/.ssh/{name}") });
        }
    }
    keys
}

/// Run an ssh program that never prompts, giving what it printed, None when it failed.
fn read(program: PathBuf, args: &[&str], path: Option<OsString>, env: &BTreeMap<OsString, OsString>) -> Option<String> {
    let invocation = Invocation {
        program, leading_args: Vec::new(), args: args.iter().map(|arg| arg.to_string()).collect(), paths: path.into_iter().collect(),
        env: refusing_to_prompt(env.clone()), cwd: None, stdin: None, timeout: KEY_READ_TIMEOUT,
    };
    programs::run(&invocation).ok().filter(|done| done.code == Some(0)).map(|done| String::from_utf8_lossy(&done.stdout).into_owned())
}
