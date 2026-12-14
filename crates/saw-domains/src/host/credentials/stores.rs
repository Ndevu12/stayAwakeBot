//! Asks the platform's credential store whether it holds git's github.com entry, reading names and
//! attributes only, and names the store and the command that removes the entry.

use std::path::PathBuf;

use saw_utils::characters::lowercase_text;
use saw_utils::program_text::{split_lines, stripped, words};

use super::{CredentialHost, HostSystem};

/// The credential store that holds a cached github.com credential on one platform: its name in the
/// finding's words, the commands that remove git's entry, and the git credential helpers that read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainStore {
    pub name: String,
    pub delete_command: String,
    pub helpers: &'static [&'static str],
}

impl KeychainStore {
    /// Build the store of one platform. Takes the system. Returns the store, or none for a system
    /// whose store saw does not read.
    pub fn of(system: HostSystem) -> Option<KeychainStore> {
        let (name, delete_command, helpers): (&str, &str, &'static [&'static str]) = match system {
            HostSystem::MacOs => (
                "the macOS login Keychain",
                "security delete-internet-password -s github.com -r htps -t dflt   # remove git's cached entry",
                &["osxkeychain"],
            ),
            HostSystem::Linux => (
                "the system secret store (libsecret / gnome-keyring)",
                "secret-tool clear server github.com protocol https     # remove git's entry from libsecret/gnome-keyring",
                &["libsecret", "gnome-keyring"],
            ),
            HostSystem::Windows => (
                "Windows Credential Manager",
                "MSYS_NO_PATHCONV=1 cmdkey /delete:git:https://github.com   # remove it from Windows Credential Manager",
                &["manager", "manager-core", "wincred"],
            ),
            HostSystem::Other => return None,
        };
        Some(KeychainStore { name: name.to_string(), delete_command: delete_command.to_string(), helpers })
    }
}

const MACOS_GIT_ITEM: &[&str] = &["-s", "github.com", "-r", "htps", "-t", "dflt"];
const KEYCHAIN_ITEM_NOT_FOUND: i32 = 44;
const IMPOSSIBLE_KEYCHAIN_HOST: &str = "saw-selftest-no-such-host.invalid";
const SECRET_SERVICE: &[&str] = &["--dest", "org.freedesktop.secrets"];
const SECRET_SERVICE_PATH: &str = "/org/freedesktop/secrets";
const PROPERTY: &str = "org.freedesktop.DBus.Properties.Get";
const GIT_ITEM_ATTRIBUTES: &str = "{'server': 'github.com', 'protocol': 'https'}";
const WINDOWS_GIT_PREFIX: &str = "git:https://";
const WINDOWS_TARGET_USER_CHARACTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+-@";

/// Ask the keychain for an item that cannot be there, and require it to say no. Takes what the
/// check looks at. Returns why the keychain cannot be read, or none for a keychain that answers or
/// a system other than macOS.
pub fn keychain_predicate(host: &CredentialHost) -> Option<String> {
    if host.system != HostSystem::MacOs {
        return None;
    }
    match host.stores.keychain_exit(&["-s", IMPOSSIBLE_KEYCHAIN_HOST]) {
        None => Some(
            "The keychain could not be read because `security` did not run, so whether it holds a GitHub \
             credential is not known."
                .to_string(),
        ),
        Some(Some(0)) => Some("This host's credential store did not answer as expected, so the keychain was not read.".to_string()),
        Some(_) => None,
    }
}

/// Name this platform's store and whether it holds git's github.com entry, none when the store could
/// not be read. Takes what the check looks at. Returns them, or none on a platform with no store saw reads.
pub fn detect_cached_credential(host: &CredentialHost) -> Option<(KeychainStore, Option<bool>)> {
    let store = KeychainStore::of(host.system)?;
    match host.system {
        HostSystem::MacOs => Some((store, macos_keychain_has_github(host))),
        HostSystem::Linux => Some((store, linux_secret_has_github(host))),
        HostSystem::Windows => match windows_git_targets(host) {
            None => Some((store, None)),
            Some(targets) if targets.is_empty() => Some((store, Some(false))),
            Some(targets) => Some((KeychainStore { delete_command: windows_removal(&targets), ..store }, Some(true))),
        },
        HostSystem::Other => None,
    }
}

fn macos_keychain_has_github(host: &CredentialHost) -> Option<bool> {
    match host.stores.keychain_exit(MACOS_GIT_ITEM)? {
        Some(0) => Some(true),
        Some(KEYCHAIN_ITEM_NOT_FOUND) => Some(false),
        _ => None,
    }
}

fn secret_store_on_disk(host: &CredentialHost) -> bool {
    let data = match host.env.variables().get("XDG_DATA_HOME").filter(|given| !given.is_empty()) {
        Some(given) => PathBuf::from(given),
        None => host.env.home().join(".local").join("share"),
    };
    [("keyrings", ".keyring"), ("kwalletd", ".kwl")].iter().any(|(folder, suffix)| {
        std::fs::read_dir(data.join(folder))
            .map(|entries| entries.flatten().any(|entry| python_suffix(&entry.file_name().to_string_lossy()) == *suffix))
            .unwrap_or(false)
    })
}

fn python_suffix(name: &str) -> &str {
    match name.rfind('.') {
        Some(at) if at > 0 && at < name.len() - 1 => &name[at..],
        _ => "",
    }
}

fn secret_service(host: &CredentialHost, path: &str, method: &str, args: &[&str]) -> Option<String> {
    let mut asked = SECRET_SERVICE.to_vec();
    asked.extend(["--object-path", path, "--method", method]);
    asked.extend_from_slice(args);
    host.stores.session_bus(&asked).filter(|answer| answer.code == Some(0)).map(|answer| answer.stdout)
}

/// List the object paths in a gdbus answer. Takes the answer. Returns the paths, in order.
pub fn object_paths(answer: &str) -> Vec<String> {
    answer.split("'/").skip(1).map(|part| format!("/{}", part.split('\'').next().unwrap_or_default())).collect()
}

fn secret_service_searches_locked_items(host: &CredentialHost) -> bool {
    let asked = [
        "--dest",
        "org.freedesktop.DBus",
        "--object-path",
        "/org/freedesktop/DBus",
        "--method",
        "org.freedesktop.DBus.GetConnectionUnixProcessID",
        "org.freedesktop.secrets",
    ];
    let Some(answer) = host.stores.session_bus(&asked).filter(|answer| answer.code == Some(0)) else { return false };
    let spaced = answer.stdout.replace(',', " ").replace(')', " ");
    let Some(pid) = words(&spaced).last().copied() else { return false };
    if !pid.chars().all(|ch| ch.is_numeric()) {
        return false;
    }
    host.stores.process_command_name(pid).is_some_and(|name| name.starts_with(b"gnome-keyring"))
}

fn linux_secret_has_github(host: &CredentialHost) -> Option<bool> {
    let Some(collections) =
        secret_service(host, SECRET_SERVICE_PATH, PROPERTY, &["org.freedesktop.Secret.Service", "Collections"])
    else {
        return if secret_store_on_disk(host) { None } else { Some(false) };
    };
    let mut locked = Vec::new();
    for path in object_paths(&collections) {
        let answer = secret_service(host, &path, PROPERTY, &["org.freedesktop.Secret.Collection", "Locked"])?;
        locked.push(answer.contains("true"));
    }
    let searches_locked = secret_service_searches_locked_items(host);
    if locked.is_empty() {
        return searches_locked.then_some(false);
    }
    if locked.iter().all(|&shut| shut) && !searches_locked {
        return None;
    }
    let found = secret_service(host, SECRET_SERVICE_PATH, "org.freedesktop.Secret.Service.SearchItems", &[GIT_ITEM_ATTRIBUTES])?;
    if found.contains("'/") {
        return Some(true);
    }
    if locked.iter().any(|&shut| shut) && !searches_locked { None } else { Some(false) }
}

fn windows_git_targets(host: &CredentialHost) -> Option<Vec<String>> {
    let answer = host.stores.credential_manager_targets().filter(|answer| answer.code == Some(0))?;
    let mut targets: Vec<String> = Vec::new();
    for line in split_lines(&answer.stdout) {
        let Some(at) = line.find(WINDOWS_GIT_PREFIX) else { continue };
        let target = stripped(&line[at..]);
        let host_part = target[WINDOWS_GIT_PREFIX.len()..].rsplit('@').next().unwrap_or_default();
        if lowercase_text(host_part) == "github.com" && !targets.iter().any(|kept| kept == target) {
            targets.push(target.to_string());
        }
    }
    Some(targets)
}

/// Write the Git Bash commands that remove targets from Windows Credential Manager. Takes the
/// targets. Returns one command per target, or, when a target's user name holds a character a
/// command cannot carry, commands that name no target and say to take each from `cmdkey /list`.
pub fn windows_removal(targets: &[String]) -> String {
    let carried = targets.iter().all(|target| {
        let after = target.get(WINDOWS_GIT_PREFIX.len()..).unwrap_or_default();
        let user = after.rsplit_once('@').map_or("", |(user, _)| user);
        user.chars().all(|ch| WINDOWS_TARGET_USER_CHARACTERS.contains(ch))
    });
    if carried {
        return targets
            .iter()
            .map(|target| format!("MSYS_NO_PATHCONV=1 cmdkey /delete:{target}   # remove it from Windows Credential Manager"))
            .collect::<Vec<_>>()
            .join("\n");
    }
    "MSYS_NO_PATHCONV=1 cmdkey /list   # find each git:https://...github.com target\n\
     MSYS_NO_PATHCONV=1 cmdkey /delete:<target>   # remove each one it lists"
        .to_string()
}
