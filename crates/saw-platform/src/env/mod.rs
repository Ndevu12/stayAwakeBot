//! Reads the environment variables saw uses.

mod home;
mod names;
mod os_environ;

pub use names::environment_key;
pub use os_environ::{as_os_environ, process_environment};

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::{float_from_text, int_from_text};

use crate::os_text::{os_string_of_text, os_text};

pub const GH_SECURITY_TOKEN: &str = "GH_SECURITY_TOKEN";
pub const GITHUB_TOKEN: &str = "GITHUB_TOKEN";
pub const GITHUB_REPOSITORY: &str = "GITHUB_REPOSITORY";
pub const SLACK_WEBHOOK_URL: &str = "SLACK_WEBHOOK_URL";
pub const STAYAWAKE_REPORTS_DIR: &str = "STAYAWAKE_REPORTS_DIR";
pub const SAW_ADVISORY_CACHE_DIR: &str = "SAW_ADVISORY_CACHE_DIR";
pub const XDG_CACHE_HOME: &str = "XDG_CACHE_HOME";
pub const XDG_CONFIG_HOME: &str = "XDG_CONFIG_HOME";
pub const XDG_STATE_HOME: &str = "XDG_STATE_HOME";
pub const SAW_AUTORUN_BASELINE: &str = "SAW_AUTORUN_BASELINE";
pub const SAW_HOOK_DISABLED: &str = "SAW_HOOK_DISABLED";
pub const SAW_GOVERN_SYSTEM: &str = "SAW_GOVERN_SYSTEM";
pub const SAW_GOVERN_HOLDING: &str = "SAW_GOVERN_HOLDING";
pub const GOVERN_ACTIVATION: &[&str] = &[SAW_GOVERN_SYSTEM, SAW_GOVERN_HOLDING];
pub const SAW_HOOK_TIMEOUT: &str = "SAW_HOOK_TIMEOUT";
pub const NO_COLOR: &str = "NO_COLOR";
pub const CLICOLOR_FORCE: &str = "CLICOLOR_FORCE";
pub const CI: &str = "CI";
pub const GITHUB_ACTIONS: &str = "GITHUB_ACTIONS";
pub const GITLAB_CI: &str = "GITLAB_CI";
pub const CIRCLECI: &str = "CIRCLECI";
pub const BUILDKITE: &str = "BUILDKITE";
pub const RUNNER_OS: &str = "RUNNER_OS";
pub const TERM: &str = "TERM";
pub const COLORTERM: &str = "COLORTERM";
pub const PAGER: &str = "PAGER";
pub const NO_STREAM: &[&str] = &["STAYAWAKE_NO_STREAM", "NO_STREAM"];
pub const STREAM: &str = "STAYAWAKE_STREAM";

/// Hold variables given in Rust text in the operating system's form. Takes them. Returns them.
pub fn os_variables_from(variables: &BTreeMap<String, String>) -> BTreeMap<OsString, OsString> {
    variables.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
}

/// List each name given more than once, keyed the way `os.environ` keys it. Takes the variables
/// in the order given. Returns the names.
fn names_given_twice(given: &[(OsString, OsString)]) -> BTreeSet<OsString> {
    let mut seen = BTreeSet::new();
    given.iter().map(|(name, _)| environment_key(name)).filter(|key| !seen.insert(key.clone())).collect()
}

const RUNNER_MARKERS: &[&str] = &[GITHUB_ACTIONS, GITLAB_CI, CIRCLECI, BUILDKITE, RUNNER_OS];

/// The environment saw reads, held in a snapshot: every variable in the operating system's form,
/// those whose name and value are UTF-8 in Rust text, and the names it was given more than once.
#[derive(Debug, Clone, Default)]
pub struct Environment {
    os_variables: BTreeMap<OsString, OsString>,
    variables: BTreeMap<String, String>,
    repeated_names: BTreeSet<OsString>,
}

fn truthy(value: Option<&str>) -> bool {
    !matches!(value.unwrap_or("").to_lowercase().as_str(), "" | "0" | "false" | "no" | "off")
}

/// Read an account id from text as Python's `int` reads it. Takes the text. Returns the id, or none
/// when the text is not a whole number or the number is not an account id.
pub fn account_id(text: &str) -> Option<u32> {
    u32::try_from(int_from_text(text, 10).ok()?.to_i64()?).ok()
}

impl Environment {
    /// Take a snapshot of this process's environment, each variable holding the value
    /// `os.environ` gives it, and each name the system gave it more than once noted as repeated.
    /// Returns it.
    pub fn from_process() -> Environment {
        Environment::from_process_entries(std::env::vars_os().collect())
    }

    /// Make an environment from the entries a process was given, in the order the system gives
    /// them: each variable holding the value `os.environ` gives it, and each name given more than
    /// once noted as repeated. Takes the entries. Returns the environment.
    pub fn from_process_entries(entries: Vec<(OsString, OsString)>) -> Environment {
        let repeated_names = names_given_twice(&entries);
        Environment { repeated_names, ..Environment::from_os_variables(as_os_environ(entries)) }
    }

    /// Make an environment from given variables. Takes them. Returns the environment.
    pub fn from_variables(variables: BTreeMap<String, String>) -> Environment {
        Environment::from_os_variables(os_variables_from(&variables))
    }

    /// Make an environment from variables in the operating system's form, each name keyed the way
    /// `os.environ` keys it, a later variable replacing an earlier one of the same key, and each key
    /// given more than once noted as repeated. Takes them. Returns the environment.
    pub fn from_os_variables(given: impl IntoIterator<Item = (OsString, OsString)>) -> Environment {
        let given: Vec<(OsString, OsString)> = given.into_iter().collect();
        let repeated_names = names_given_twice(&given);
        let os_variables: BTreeMap<OsString, OsString> = given.into_iter().map(|(name, value)| (environment_key(&name), value)).collect();
        let variables = os_variables
            .iter()
            .filter_map(|(name, value)| Some((name.to_str()?.to_string(), value.to_str()?.to_string())))
            .collect();
        Environment { os_variables, variables, repeated_names }
    }

    /// Return each name the environment was given more than once, keyed the way `os.environ` keys
    /// it.
    pub fn repeated_names(&self) -> &BTreeSet<OsString> {
        &self.repeated_names
    }

    /// Return every variable whose name and value are UTF-8, as given.
    pub fn variables(&self) -> &BTreeMap<String, String> {
        &self.variables
    }

    /// Return every variable in the operating system's form.
    pub fn os_variables(&self) -> &BTreeMap<OsString, OsString> {
        &self.os_variables
    }

    /// Read one variable in the operating system's form. Takes its name. Returns the value, or none
    /// when it is unset.
    pub fn os_value(&self, name: &str) -> Option<&OsStr> {
        self.os_variables.get(&environment_key(OsStr::new(name))).map(OsString::as_os_str)
    }

    /// Read one variable as Python's `os.environ` holds it. Takes its name. Returns the value, or
    /// none when it is unset.
    pub fn text(&self, name: &str) -> Option<SurrogateText> {
        self.os_value(name).map(os_text)
    }

    /// Read one variable that names a path, trimmed as `get` trims. Takes its name. Returns the
    /// path, or none when it is unset or blank.
    pub fn path(&self, name: &str) -> Option<PathBuf> {
        let text = self.text(name)?;
        let trimmed = text.view().trim_where(|point| char::from_u32(point).is_some_and(is_space));
        if trimmed.is_empty() {
            return None;
        }
        os_string_of_text(&trimmed.to_text()).map(PathBuf::from)
    }

    /// Read one variable that names a path, untrimmed. Takes its name. Returns the path, or none when
    /// it is unset or empty.
    pub fn untrimmed_path(&self, name: &str) -> Option<PathBuf> {
        self.os_value(name).filter(|value| !value.is_empty()).map(PathBuf::from)
    }

    /// Read one variable, trimmed. Takes its name. Returns the value, or none when it is unset or blank.
    pub fn get(&self, name: &str) -> Option<String> {
        let value = self.variables.get(environment_key(OsStr::new(name)).to_str()?)?.trim_matches(is_space);
        (!value.is_empty()).then(|| value.to_string())
    }

    /// Tell whether any of the variables holds a value. Takes their names. Returns the answer.
    pub fn any_set(&self, names: &[&str]) -> bool {
        names.iter().any(|name| self.get(name).is_some())
    }

    /// Return the home folder as Python's `expanduser("~")` finds it.
    pub fn home(&self) -> PathBuf {
        home::home_of(&self.os_variables)
    }

    /// Tell whether this is an ephemeral CI runner. Returns the answer.
    pub fn is_ephemeral_runner(&self) -> bool {
        self.any_set(RUNNER_MARKERS) && !self.has_persistent_home()
    }

    fn has_persistent_home(&self) -> bool {
        let home = self.path("HOME").unwrap_or_else(|| self.home());
        let Ok(entries) = std::fs::read_dir(home.join(".ssh")) else { return false };
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("id_") && !name.ends_with(".pub")
        })
    }

    /// Return the GitHub token, or none.
    pub fn github_token(&self) -> Option<String> {
        self.get(GITHUB_TOKEN)
    }

    /// Return the GitHub repository variable, or none.
    pub fn github_repository(&self) -> Option<String> {
        self.get(GITHUB_REPOSITORY)
    }

    /// Return the owner and name in the GitHub repository variable, or none when it is unset or
    /// malformed.
    pub fn github_slug(&self) -> Option<(String, String)> {
        let repository = self.github_repository()?;
        let (owner, name) = repository.split_once('/')?;
        (!owner.is_empty() && !name.is_empty()).then(|| (owner.to_string(), name.to_string()))
    }

    /// Return the Slack webhook, or none.
    pub fn slack_webhook(&self) -> Option<String> {
        self.get(SLACK_WEBHOOK_URL)
    }

    /// Tell whether colour is switched off.
    pub fn no_color(&self) -> bool {
        self.get(NO_COLOR).is_some()
    }

    /// Tell whether colour is forced on.
    pub fn clicolor_force(&self) -> bool {
        truthy(self.get(CLICOLOR_FORCE).as_deref())
    }

    /// Tell whether this runs under CI, the variable read in the text Python's `os.environ` holds:
    /// a value that is not UTF-8 counts as on, matching main.
    pub fn is_ci(&self) -> bool {
        let value = self.text(CI).map(|value| value.with_surrogates_replaced());
        truthy(value.as_deref().map(|value| value.trim_matches(is_space)))
    }

    /// Tell whether live output was asked off.
    pub fn stream_disabled(&self) -> bool {
        self.any_set(NO_STREAM)
    }

    /// Tell whether live output was asked for.
    pub fn stream_forced(&self) -> bool {
        truthy(self.get(STREAM).as_deref())
    }

    /// Tell whether saw's git hooks are switched off.
    pub fn hook_disabled(&self) -> bool {
        truthy(self.get(SAW_HOOK_DISABLED).as_deref())
    }

    /// Return the time a hook scan may take, in seconds. Takes the hook event. Returns zero for no
    /// limit.
    pub fn hook_timeout(&self, event: Option<&str>) -> f64 {
        let default = if event == Some("pre-push") { 20.0 } else { 60.0 };
        let Some(raw) = self.get(SAW_HOOK_TIMEOUT) else { return default };
        match float_from_text(&raw).ok() {
            Some(value) if value > 0.0 => value,
            Some(_) => 0.0,
            None => default,
        }
    }

    /// Return the configuration folder base.
    pub fn xdg_config_home(&self) -> PathBuf {
        self.path(XDG_CONFIG_HOME).unwrap_or_else(|| self.home().join(".config"))
    }

    /// Return the cache folder base.
    pub fn xdg_cache_home(&self) -> PathBuf {
        self.path(XDG_CACHE_HOME).unwrap_or_else(|| self.home().join(".cache"))
    }

    /// Return the state folder base.
    pub fn xdg_state_home(&self) -> PathBuf {
        self.path(XDG_STATE_HOME).unwrap_or_else(|| self.home().join(".local").join("state"))
    }

    /// Return the autorun baseline file given in the environment, or none.
    pub fn autorun_baseline_path(&self) -> Option<PathBuf> {
        self.path(SAW_AUTORUN_BASELINE)
    }
}
