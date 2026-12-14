//! Works out which credential helpers git runs for https://github.com, and from that whether git is
//! set up to read a token cached in the platform's store.

use saw_git::operator_settings::SettingEntry;
use saw_platform::network::proxy::unquote;
use saw_utils::characters::lowercase_text;
use saw_utils::program_text::stripped;
use saw_utils::shell_words::{split, Splitting};

use super::settings::{environment_entries, names_git_locations, operator_entries, repeats_settings_variables, repository_entries};
use super::{CredentialHost, KeychainStore};

/// One helper set up for github.com: where it was set, and the value that names it.
pub type HelperOrigin = (String, String);

/// The helpers set up for github.com in one place, and whether that place also holds a setting
/// whose reach is unknown.
pub type PlaceHelpers = (Vec<HelperOrigin>, bool);

const HELPERS_THAT_READ_NO_STORE: &[&str] = &["store", "cache"];
const SYSTEM_CONFIG_PREFIXES: &[&str] =
    &["/library/developer/commandlinetools/", "/applications/xcode.app/", "/usr/local/git/"];
const SYSTEM_CONFIG_EXACT: &[&str] = &["/etc/gitconfig", "/usr/local/etc/gitconfig", "/opt/homebrew/etc/gitconfig"];

fn origin_path(origin: &str) -> &str {
    if lowercase_text(origin).starts_with("file:") { origin.split_once(':').map_or(origin, |(_, path)| path) } else { origin }
}

fn is_system_config(origin: &str) -> bool {
    let path = lowercase_text(origin_path(origin));
    SYSTEM_CONFIG_EXACT.contains(&path.as_str()) || SYSTEM_CONFIG_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

/// Find the read-only system settings file that alone sets the active helper. Takes the helpers in
/// git's order. Returns its path, or none.
pub fn system_default_helper_origin(origins: &[HelperOrigin]) -> Option<String> {
    let set: Vec<&HelperOrigin> = origins.iter().filter(|(_, value)| !value.is_empty()).collect();
    if set.is_empty() || !set.iter().all(|(origin, _)| is_system_config(origin)) {
        return None;
    }
    Some(origin_path(&set[0].0).to_string())
}

/// The characters an argument after `store` or `cache` may hold for the shell to pass it to git
/// unchanged: none of them quotes, expands to a command, or ends one.
const PLAIN_ARGUMENT_CHARACTERS: &[u8] = b" \t-_./=,:@%+~";

/// Name the helper a `credential.helper` value runs, in git's own naming: `osxkeychain` for both
/// `osxkeychain` and `/usr/local/bin/git-credential-osxkeychain`. Takes the value. Returns the name,
/// or none for a shell snippet or a value that does not split.
pub fn helper_name(value: &str) -> Option<String> {
    if value.starts_with('!') {
        return None;
    }
    let words = split(value, Splitting { operators: false, comments: false }).ok()?;
    let first = words.first()?.with_surrogates_replaced().replace('\\', "/");
    let name = lowercase_text(first.rsplit('/').next().unwrap_or_default());
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    Some(name.strip_prefix("git-credential-").unwrap_or(name).to_string())
}

/// Tell whether git runs a `credential.helper` value as its own `store` or `cache` helper with plain
/// arguments, the way `credential_do` builds the command (credential.c lines 484-502): a value
/// starting with `!` runs the shell command after it, an absolute path runs that program, and any
/// other value runs `git credential-<value>` through the shell. Takes the value. Returns the answer.
pub fn runs_a_helper_that_reads_no_store(value: &str) -> bool {
    let (name, arguments) = value.split_at(value.find([' ', '\t']).unwrap_or(value.len()));
    HELPERS_THAT_READ_NO_STORE.contains(&name)
        && arguments.bytes().all(|byte| byte.is_ascii_alphanumeric() || PLAIN_ARGUMENT_CHARACTERS.contains(&byte))
}

/// Tell whether a `credential.<url>` scope applies to https://github.com under git's matching. Takes
/// the `<url>`. Returns the answer.
pub fn scope_reaches_github(scope: &str) -> bool {
    let after_scheme = scope.split_once("://").map_or(scope, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = host_port.split(':').next().unwrap_or_default();
    let host = lowercase_text(&unquote(host));
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 2 && parts.iter().zip(["github", "com"]).all(|(part, want)| *part == "*" || *part == want)
}

fn scope_of(key: &str) -> &str {
    let start = "credential.".len();
    let end = key.len().saturating_sub(".helper".len());
    key.get(start..end.max(start)).unwrap_or_default()
}

/// Pick out the helpers settings set up for https://github.com. Takes settings in git's order.
/// Returns the helpers in git's order, and whether the settings also hold an include, a key with no
/// value, or a key or value that is not git's own bytes, whose reach is unknown.
pub fn github_helpers_in(entries: &[SettingEntry]) -> PlaceHelpers {
    let mut helpers: Vec<HelperOrigin> = Vec::new();
    let mut scoped: Vec<HelperOrigin> = Vec::new();
    let mut reach_unknown = false;
    for SettingEntry { origin, key, value, exact, .. } in entries {
        let Some(value) = value.as_deref().filter(|_| *exact && key != "include.path" && !key.starts_with("includeif.")) else {
            reach_unknown = true;
            continue;
        };
        if key == "credential.helper" {
            if value.is_empty() {
                helpers.clear();
            } else {
                helpers.push((origin.clone(), value.to_string()));
            }
        } else if key.starts_with("credential.") && !value.is_empty() && scope_reaches_github(scope_of(key)) {
            scoped.push((origin.clone(), value.to_string()));
        }
    }
    helpers.extend(scoped);
    (helpers, reach_unknown)
}

/// List the helpers git sets up for https://github.com outside any repository and, when asked,
/// inside each repository saw's hooks have seen. Takes what the check looks at and whether to look
/// in repositories. Returns one entry per place, or none when the operator's settings could not be read.
pub fn github_helpers(host: &CredentialHost, in_repositories: bool) -> Option<Vec<PlaceHelpers>> {
    let operator = operator_entries(host)?;
    let environment = environment_entries(host).filter(|_| !repeats_settings_variables(host));
    let environment_unknown = environment.is_none() || names_git_locations(host);
    let environment = environment.unwrap_or_default();
    let mut places: Vec<Option<Vec<SettingEntry>>> = vec![Some(Vec::new())];
    if in_repositories {
        places.extend(host.seeded_repositories.iter().map(|repo| repository_entries(host, repo)));
    }
    Some(
        places
            .into_iter()
            .map(|local| {
                let local_unknown = local.is_none();
                let combined: Vec<SettingEntry> =
                    operator.iter().chain(local.iter().flatten()).chain(environment.iter()).cloned().collect();
                let (helpers, reach_unknown) = github_helpers_in(&combined);
                (helpers, reach_unknown || environment_unknown || local_unknown)
            })
            .collect(),
    )
}

/// List the helpers git sets up for https://github.com outside any repository. Takes what the check
/// looks at. Returns them in git's order, empty when the settings could not be read.
pub fn credential_helper_origins(host: &CredentialHost) -> Vec<HelperOrigin> {
    github_helpers(host, false).and_then(|places| places.into_iter().next()).map(|(helpers, _)| helpers).unwrap_or_default()
}

/// Tell whether git is set up to read the github.com token cached in a store, from git's settings
/// outside any repository and in each repository saw's hooks have seen. Takes what the check looks
/// at and the store. Returns true when a helper reads it, false when none does, none when that
/// could not be told.
pub fn https_token_status(host: &CredentialHost, store: &KeychainStore) -> Option<bool> {
    let places = github_helpers(host, true)?;
    let values: Vec<&str> = places.iter().flat_map(|(helpers, _)| helpers.iter().map(|(_, value)| value.as_str())).collect();
    if values.iter().filter_map(|value| helper_name(value)).any(|name| store.helpers.contains(&name.as_str())) {
        return Some(true);
    }
    let reads_unknown_store = !values.iter().all(|value| runs_a_helper_that_reads_no_store(value));
    if places.iter().any(|(_, reach_unknown)| *reach_unknown) || reads_unknown_store {
        return None;
    }
    Some(false)
}

/// Tell whether the gh CLI is git's credential helper for github.com, read from git's settings.
/// Takes the helpers in git's order. Returns the answer.
pub fn gh_configured(origins: &[HelperOrigin]) -> bool {
    origins.iter().any(|(_, value)| {
        let value = stripped(value);
        value == "gh" || value.starts_with("!gh ") || value.ends_with("/gh") || value.contains("/gh ") || value.contains("gh auth")
    })
}
