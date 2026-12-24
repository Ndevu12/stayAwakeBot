//! The policy a git hook judges under: the config saw's hooks were installed with, else saw's own defaults.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::host::mechanism::git_hooks::{hook_install_record, recorded_hook_install};
use saw_engine::policy::{Policy, PolicyRequest, ResolvedForFolders, Switches, resolve, resolve_for_folders};
use saw_platform::env::Environment;
use saw_present::hook_messages::HookReport;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use crate::arguments::Parsed;

/// The most characters a config's path shows.
const CONFIG_LIMIT: usize = 4096;

/// The policy a hook judges under, None for a config it cannot use, and the config it left out.
pub(super) struct HookPolicy {
    pub(super) policy: Option<Policy>,
    pub(super) left_out: Option<LeftOut>,
}

/// The config a hook left out, by its path, and why. The hook judges under saw's own defaults then.
pub(super) enum LeftOut {
    NotFound(String),
    HeldByTheRepository(String),
}

impl LeftOut {
    /// Give the lines saying which config is not in use, and how to name one.
    pub(super) fn said(&self, report: &HookReport<'_>) -> String {
        match self {
            LeftOut::NotFound(config) => report.config_not_found(config),
            LeftOut::HeldByTheRepository(config) => report.config_inside_the_repository(config),
        }
    }
}

/// Read the policy of a hook run, writing each notice on the error stream. A config that is not there, or
/// that the repository judged holds, leaves saw's defaults.
pub(super) fn hook_policy(parsed: &Parsed, environment: &Environment, working_folder: &Path, err: &mut dyn Write) -> io::Result<HookPolicy> {
    let named = parsed.path("config").map(Path::to_path_buf);
    let installed_with = recorded_hook_install(&hook_install_record(environment)).and_then(|install| install.config).map(PathBuf::from);
    let request = PolicyRequest {
        named_config: named.as_deref(),
        installed_with: installed_with.as_deref(),
        working_folder,
        acts_on: "the current repository",
        switches: Switches::default(),
    };
    let shown = |config: &Path| plain(&SurrogateText::from(config.to_string_lossy().as_ref()), CONFIG_LIMIT);
    let (resolution, left_out) = match named.as_deref().or(installed_with.as_deref()) {
        None => (resolve(&request), None),
        Some(config) if !working_folder.join(config).is_file() => {
            (resolve(&PolicyRequest { named_config: None, installed_with: None, ..request }), Some(LeftOut::NotFound(shown(config))))
        }
        Some(config) => {
            let ResolvedForFolders { resolution, held } = resolve_for_folders(&request, config, &[working_folder.to_path_buf()]);
            (resolution, held.map(|file| LeftOut::HeldByTheRepository(shown(&file))))
        }
    };
    for notice in &resolution.notices {
        writeln!(err, "{notice}")?;
    }
    Ok(HookPolicy { policy: resolution.policy, left_out })
}
