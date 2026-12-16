//! The contexts a git command runs under.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;

use saw_platform::env::environment_key;

/// Where a context may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    AnyRepository,
    OwnedOrNone,
    NoRepository,
}

/// One context a git command runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Context {
    Untrusted,
    SawOwned,
    OperatorPush,
    OperatorConfig,
}

const NO_EXECUTION: &[(&str, &str)] = &[
    ("core.fsmonitor", "false"), ("diff.external", ""), ("core.pager", "cat"), ("core.editor", "false"),
    ("sequence.editor", "false"), ("protocol.allow", "never"), ("gc.auto", "0"), ("maintenance.auto", "false"),
    ("credential.helper", ""), ("log.showSignature", "false"), ("log.mailmap", "false"),
    ("log.diffMerges", "separate"), ("commit.gpgSign", "false"), ("tag.gpgSign", "false"),
    ("gpg.program", "false"), ("gpg.openpgp.program", "false"), ("gpg.x509.program", "false"),
    ("gpg.ssh.program", "false"), ("gpg.ssh.defaultKeyCommand", "false"), ("core.sshCommand", "false"),
    ("core.askPass", "false"), ("submodule.recurse", "false"), ("fetch.recurseSubmodules", "false"),
    ("diff.submodule", "short"), ("diff.ignoreSubmodules", "dirty"), ("status.submoduleSummary", "false"),
    ("core.alternateRefsCommand", ""), ("core.alternateRefsPrefixes", ""),
];

const OPERATOR_NETWORK: &[(&str, &str)] = &[
    ("core.fsmonitor", "false"), ("core.pager", "cat"), ("core.editor", "false"), ("protocol.allow", "never"),
    ("gc.auto", "0"), ("maintenance.auto", "false"), ("log.showSignature", "false"), ("submodule.recurse", "false"),
    ("fetch.recurseSubmodules", "false"),
];

const OPERATOR_LOCAL: &[(&str, &str)] =
    &[("core.fsmonitor", "false"), ("core.pager", "cat"), ("core.editor", "false"), ("protocol.allow", "never")];

pub const OPERATOR_TRANSPORTS: &[&str] = &["https", "ssh"];

pub const HOOK_NAMES: &[&str] = &[
    "applypatch-msg", "commit-msg", "fsmonitor-watchman", "p4-changelist", "p4-post-changelist", "p4-pre-submit",
    "p4-prepare-changelist", "post-applypatch", "post-checkout", "post-commit", "post-index-change", "post-merge",
    "post-receive", "post-rewrite", "post-update", "pre-applypatch", "pre-auto-gc", "pre-commit", "pre-merge-commit",
    "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "proc-receive", "push-to-checkout",
    "reference-transaction", "sendemail-validate", "update",
];

const LOCATION_VARS: &[&str] = &[
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_PREFIX",
];
const CONFIG_INJECTION_PREFIXES: &[&str] = &["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"];
const ISOLATION_VARS: &[&str] = &["GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"];
const STORED_VIEW: &[(&str, &str)] = &[("GIT_NO_REPLACE_OBJECTS", "1"), (NO_LAZY_FETCH, "1")];
pub const GOVERN_ACTIVATION: &[&str] = &["SAW_GOVERN_SYSTEM", "SAW_GOVERN_HOLDING"];
pub const SAW_HOOK_DISABLED: &str = "SAW_HOOK_DISABLED";

impl Context {
    /// Return the context's name.
    pub fn name(self) -> &'static str {
        match self {
            Context::Untrusted => "UNTRUSTED",
            Context::SawOwned => "SAW_OWNED",
            Context::OperatorPush => "OPERATOR_PUSH",
            Context::OperatorConfig => "OPERATOR_CONFIG",
        }
    }

    /// Return the `-c` pairs this context sets.
    pub fn overrides(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Context::Untrusted | Context::SawOwned => NO_EXECUTION,
            Context::OperatorPush => OPERATOR_NETWORK,
            Context::OperatorConfig => OPERATOR_LOCAL,
        }
    }

    /// Return whether the operator's own configuration is kept.
    pub fn operator_scopes(self) -> bool {
        matches!(self, Context::OperatorPush | Context::OperatorConfig)
    }

    /// Return where this context may run.
    pub fn place(self) -> Where {
        match self {
            Context::Untrusted => Where::AnyRepository,
            Context::SawOwned | Context::OperatorPush => Where::OwnedOrNone,
            Context::OperatorConfig => Where::NoRepository,
        }
    }

    /// Return whether pathspecs are literal.
    pub fn literal_pathspecs(self) -> bool {
        matches!(self, Context::Untrusted | Context::SawOwned)
    }
}

/// Build the options a context places before the caller's arguments, each in the operating system's
/// own form. Takes the context and saw's empty hooks folder. Returns the options.
pub fn config_prefix(context: Context, empty_hooks: &Path) -> Vec<OsString> {
    let mut hooks_setting = OsString::from("core.hooksPath=");
    hooks_setting.push(empty_hooks);
    let mut out = vec![OsString::from("-c"), hooks_setting];
    for event in HOOK_NAMES {
        out.extend(["-c".into(), format!("hook.{event}.enabled=false").into()]);
    }
    for (key, value) in context.overrides() {
        out.extend(["-c".into(), format!("{key}={value}").into()]);
    }
    if context == Context::OperatorPush {
        for transport in OPERATOR_TRANSPORTS {
            out.extend(["-c".into(), format!("protocol.{transport}.allow=always").into()]);
        }
    }
    if context.literal_pathspecs() {
        out.push("--literal-pathspecs".into());
    }
    out
}

fn injects_config(key: &OsStr) -> bool {
    key == "GIT_CONFIG" || CONFIG_INJECTION_PREFIXES.iter().any(|prefix| key.as_encoded_bytes().starts_with(prefix.as_bytes()))
}

/// Return the variables that give git settings, `GIT_CONFIG` left out, keyed as `child_env` keys them.
pub fn environment_settings_variables(source: &BTreeMap<OsString, OsString>) -> BTreeMap<OsString, OsString> {
    source
        .iter()
        .map(|(key, value)| (environment_key(key), value.clone()))
        .filter(|(key, _)| key != "GIT_CONFIG" && injects_config(key))
        .collect()
}

fn is_one_of(key: &OsStr, names: &[&str]) -> bool {
    key.to_str().is_some_and(|key| names.contains(&key))
}

/// The variables a caller may set for a command run outside any repository.
const VARIABLES_A_CALLER_MAY_SET_OUTSIDE_A_REPOSITORY: &[&str] = &["LC_ALL"];
pub const PROGRAM_FOLDER_VARIABLE: &str = "GIT_EXEC_PATH";

/// Return the variables a caller sets or changes from the inherited ones, each keyed, in order.
pub fn variables_a_caller_sets(
    inherited: &BTreeMap<OsString, OsString>,
    callers: Option<&BTreeMap<OsString, OsString>>,
    operator_repository_variables: Option<&BTreeMap<OsString, OsString>>,
) -> Vec<OsString> {
    let inherited: BTreeMap<OsString, &OsString> = inherited.iter().map(|(key, value)| (environment_key(key), value)).collect();
    let changed = callers.into_iter().flatten().filter(|(key, value)| inherited.get(&environment_key(key)) != Some(value));
    let named = operator_repository_variables.into_iter().flatten();
    changed.chain(named).map(|(key, _)| environment_key(key)).collect()
}

/// Return the inherited variables a caller's environment leaves out, each keyed, in order.
pub fn variables_a_caller_drops(inherited: &BTreeMap<OsString, OsString>, callers: Option<&BTreeMap<OsString, OsString>>) -> Vec<OsString> {
    let Some(callers) = callers else { return Vec::new() };
    let kept: BTreeSet<OsString> = callers.keys().map(|key| environment_key(key)).collect();
    inherited.keys().map(|key| environment_key(key)).filter(|key| !kept.contains(key)).collect()
}

/// Return the first of a caller's variables a command run outside any repository refuses, or none.
pub fn refused_outside_a_repository(set: &[OsString]) -> Option<&OsString> {
    set.iter().find(|key| !is_one_of(key, VARIABLES_A_CALLER_MAY_SET_OUTSIDE_A_REPOSITORY))
}

/// Build the environment git runs in, each variable's name first keyed the way `os.environ` keys it
/// on this system. Takes the context, the inherited environment, the caller's
/// environment or none, the variables the operator's own command names its repository with or
/// none, whether the command reads the operator's configuration, and saw's neutral folder or none.
/// Returns the environment.
pub fn child_env(
    context: Context,
    inherited: &BTreeMap<OsString, OsString>,
    callers: Option<&BTreeMap<OsString, OsString>>,
    operator_repository_variables: Option<&BTreeMap<OsString, OsString>>,
    operator_scopes: Option<bool>,
    neutral: Option<&Path>,
) -> BTreeMap<OsString, OsString> {
    let scopes = operator_scopes.unwrap_or(context.operator_scopes());
    let keyed = |given: &BTreeMap<OsString, OsString>| -> BTreeMap<OsString, OsString> {
        given.iter().map(|(key, value)| (environment_key(key), value.clone())).collect()
    };
    let inherited = &keyed(inherited);
    let callers = callers.map(keyed);
    let callers = callers.as_ref();
    let operator_repository_variables = operator_repository_variables.map(keyed);
    let operator_repository_variables = operator_repository_variables.as_ref();
    let source = callers.unwrap_or(inherited);
    let mut out = BTreeMap::new();
    for (key, value) in source {
        if !key.as_encoded_bytes().starts_with(b"GIT_") {
            out.insert(key.clone(), value.clone());
            continue;
        }
        let explicit = callers.is_some() && inherited.get(key) != Some(value);
        if explicit && !injects_config(key) && !is_one_of(key, ISOLATION_VARS) {
            out.insert(key.clone(), value.clone());
        } else if scopes && !is_one_of(key, LOCATION_VARS) && !injects_config(key) {
            out.insert(key.clone(), value.clone());
        }
    }
    for (key, value) in operator_repository_variables.into_iter().flatten() {
        if !injects_config(key) && !is_one_of(key, ISOLATION_VARS) {
            out.insert(key.clone(), value.clone());
        }
    }
    if !scopes {
        for key in ISOLATION_VARS {
            out.remove(OsStr::new(key));
        }
        out.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        out.insert("GIT_CONFIG_GLOBAL".into(), null_device().into());
    }
    out.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    out.insert(SAW_HOOK_DISABLED.into(), "1".into());
    for key in GOVERN_ACTIVATION {
        out.remove(OsStr::new(key));
    }
    let protocols = if context == Context::OperatorPush { OPERATOR_TRANSPORTS.join(":") } else { String::new() };
    out.insert("GIT_ALLOW_PROTOCOL".into(), protocols.into());
    for (key, value) in STORED_VIEW {
        out.insert((*key).into(), (*value).into());
    }
    out.insert("GIT_GRAFT_FILE".into(), Path::new(null_device()).join("grafts").into_os_string());
    if let Some(neutral) = neutral {
        let parent = neutral.parent().unwrap_or(neutral);
        out.insert("GIT_CEILING_DIRECTORIES".into(), parent.as_os_str().to_os_string());
    }
    out
}

const LOCAL_TRANSPORT: &str = "file";
const NO_LAZY_FETCH: &str = "GIT_NO_LAZY_FETCH";

/// Build the options that let a command fetch from a repository on this machine.
pub fn local_fetch_options() -> [OsString; 2] {
    ["-c".into(), format!("protocol.{LOCAL_TRANSPORT}.allow=always").into()]
}

/// Let a command fetch from a repository on this machine, its reads fetching what they lack when asked.
pub fn fetching_locally(env: &mut BTreeMap<OsString, OsString>, reads_fetch_what_they_lack: bool) {
    env.insert("GIT_ALLOW_PROTOCOL".into(), LOCAL_TRANSPORT.into());
    if reads_fetch_what_they_lack {
        env.remove(OsStr::new(NO_LAZY_FETCH));
    }
}

/// Return the path that reads as empty on this system.
pub fn null_device() -> &'static str {
    if cfg!(windows) { "nul" } else { "/dev/null" }
}
