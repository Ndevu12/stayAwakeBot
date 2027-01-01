//! What saw's hooks on this account rest on: the install record, saw's own folders, git's template
//! setting and the repositories the hooks have scanned.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::global_settings::global_template_folder;
use saw_platform::env::Environment;
use saw_platform::files::{path_of_value, read_regular, same_place, Follow};
use saw_platform::programs::on_path::{program_on_path, runnable_file};
use saw_platform::sandbox::paths::{expand_user_path, lost_its_root, real_path};
use saw_platform::sandbox::stores::Stores;
use saw_utils::json::reading::loads;
use saw_utils::safe_text::plain;

use crate::host::mechanism::git_hooks::{hook_install_record, installed_hooks_folders, recorded_hook_install, SawsHookInstall};

/// The most characters a sentence shows of a path.
pub(super) const PATH_LIMIT: usize = 4096;

/// The largest hook scan cache read.
const LARGEST_SCAN_CACHE: u64 = 64 << 20;

/// The account saw's hooks serve, read through one git and one environment.
pub struct HookAccount<'a> {
    pub git: &'a Git,
    pub environment: &'a Environment,
    pub recorded: Option<SawsHookInstall>,
    record: PathBuf,
}

impl<'a> HookAccount<'a> {
    /// Read the install record of the account an environment names.
    pub fn new(git: &'a Git, environment: &'a Environment) -> Self {
        let record = hook_install_record(environment);
        HookAccount { git, environment, recorded: recorded_hook_install(&record), record }
    }

    /// Name the folder of the hooks saw installs for itself.
    pub fn saws_hooks_folder(&self) -> PathBuf {
        Stores::new(self.environment).hooks()
    }

    /// Name saw's own template folder.
    pub fn saws_template_folder(&self) -> PathBuf {
        Stores::new(self.environment).git_template()
    }

    /// Read git's global `init.templateDir` with `~` expanded, none when unset or when it is saw's own without its root.
    pub fn configured_template(&self) -> Option<PathBuf> {
        self.template_setting().filter(|folder| !lost_its_root(folder, &self.saws_template_folder()))
    }

    /// Tell whether git's global `init.templateDir` names saw's own template folder, with its root or without.
    pub fn template_setting_is_saws(&self) -> bool {
        let own = self.saws_template_folder();
        self.template_setting().is_some_and(|folder| same_place(&folder, &own) || lost_its_root(&folder, &own))
    }

    fn template_setting(&self) -> Option<PathBuf> {
        global_template_folder(self.git).map(|folder| expand_user_path(&folder, &self.environment.home()))
    }

    /// Name the hooks folder the last install wrote into, none when nothing is recorded.
    pub fn installed_into(&self) -> Option<PathBuf> {
        self.recorded.as_ref()?;
        let text = std::fs::read_to_string(&self.record).ok();
        let named = text.and_then(|text| loads(&text).ok()).and_then(|data| data.get("hooks")).and_then(|value| path_of_value(&value));
        Some(named.filter(|folder| folder.is_absolute()).unwrap_or_else(|| self.saws_hooks_folder()))
    }

    /// List the folders git runs every repository's hooks from that saw installed into.
    pub fn installed_hooks_folders(&self) -> Vec<PathBuf> {
        installed_hooks_folders(&self.record)
    }

    /// Tell whether a recorded `saw` is gone or cannot run.
    pub fn recorded_saw_is_gone(&self) -> bool {
        self.recorded.as_ref().is_some_and(|install| !runnable_file(Path::new(&install.saw)))
    }

    /// Name the `saw` and config saw's hooks are expected to run: the recorded ones, else this saw.
    pub fn expected(&self) -> (String, Option<String>) {
        match &self.recorded {
            Some(install) => (install.saw.clone(), install.config.clone()),
            None => (self.saw_executable(), None),
        }
    }

    fn saw_executable(&self) -> String {
        program_on_path("saw", self.environment)
            .or_else(|| std::env::current_exe().ok().filter(|program| runnable_file(program)))
            .map_or_else(|| "saw".to_string(), |program| program.display().to_string())
    }

    /// List the repositories saw's hooks have scanned, from the hook scan cache.
    pub fn seeded_repositories(&self) -> Vec<PathBuf> {
        let cache = Stores::new(self.environment).hook_scan_cache();
        let Ok(bytes) = read_regular(&cache, LARGEST_SCAN_CACHE, Follow::Links, None) else { return Vec::new() };
        let Some(data) = String::from_utf8(bytes).ok().and_then(|text| loads(&text).ok()) else { return Vec::new() };
        let Some(entries) = data.as_map() else { return Vec::new() };
        let roots: BTreeSet<OsString> = entries.iter().filter_map(|(root, _)| path_of_value(&root).map(PathBuf::into_os_string)).collect();
        roots.into_iter().map(PathBuf::from).filter(|root| root.is_absolute() && root.is_dir() && std::fs::symlink_metadata(root.join(".git")).is_ok()).collect()
    }

    /// Show a path with the home folder as `~`.
    pub fn shown(&self, path: &Path) -> String {
        let home = self.environment.home().display().to_string();
        let shown = plain(&expand_user_path(path, &self.environment.home()).display().to_string().as_str().into(), PATH_LIMIT);
        let separator = std::path::MAIN_SEPARATOR.to_string();
        if shown == home || shown.starts_with(&(home.clone() + &separator)) { format!("~{}", &shown[home.len()..]) } else { shown }
    }

    /// Tell whether a folder is, or lies under, saw's set-aside or template folder.
    pub fn inside_what_saw_keeps(&self, folder: &Path) -> bool {
        let target = real_path(folder);
        let stores = Stores::new(self.environment);
        [stores.set_aside_hooks(), stores.git_template()].iter().any(|kept| target.starts_with(real_path(kept)))
    }
}
