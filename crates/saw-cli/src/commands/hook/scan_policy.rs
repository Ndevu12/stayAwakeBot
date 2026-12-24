//! The policy a git hook judges under: the config saw's hooks were installed with, else saw's own defaults.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{Policy, PolicyRequest, Switches, resolve};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use crate::arguments::Parsed;

/// The most characters a config's path shows.
const CONFIG_LIMIT: usize = 4096;

/// The policy a hook judges under, None for a config it cannot use, and the config it could not find.
pub(super) struct HookPolicy {
    pub(super) policy: Option<Policy>,
    pub(super) missing_config: Option<String>,
}

/// Read the policy of a hook run, writing each notice on the error stream. A config that is not there leaves saw's defaults.
pub(super) fn hook_policy(parsed: &Parsed, environment: &Environment, working_folder: &Path, err: &mut dyn Write) -> io::Result<HookPolicy> {
    let named = parsed.path("config").map(Path::to_path_buf);
    let installed_with = recorded_hook_install(&hook_install_record(environment)).and_then(|install| install.config).map(PathBuf::from);
    let missing = named.as_ref().or(installed_with.as_ref()).filter(|config| !working_folder.join(config).is_file());
    let (named_config, installed_config) = if missing.is_some() { (None, None) } else { (named.as_deref(), installed_with.as_deref()) };
    let resolution = resolve(&PolicyRequest {
        named_config,
        installed_with: installed_config,
        working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    });
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    let missing_config = missing.map(|config| plain(&SurrogateText::from(config.to_string_lossy().as_ref()), CONFIG_LIMIT));
    Ok(HookPolicy { policy: resolution.policy, missing_config })
}
