//! What saw recorded placing on this machine, read for the audit: its hooks and the folders git runs
//! them from, and the scheduled item that keeps `saw watch` running.

mod hook_folders;

use std::path::{Path, PathBuf};

use saw_git::hook_scripts::{render, render_earlier};
use saw_git::hook_scripts::EVENTS;
use saw_platform::env::Environment;
use saw_platform::programs::on_path::{program_on_path, runnable_file};
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::stores::Stores;
use saw_platform::watch::schedule::{verdict, ScheduleState};

use super::autorun::provenance::SawsOwn;
use super::mechanism::git_hooks::recorded_hook_install;

pub use super::mechanism::git_hooks::installed_hooks_folders;
pub use hook_folders::{hook_folders, seeded_repositories};

/// saw's own records on this machine, and the command saw runs as.
pub struct SawsRecordsHere {
    pub hook_install: PathBuf,
    pub schedule_item: PathBuf,
    pub watch_install: PathBuf,
    pub own_program: Vec<String>,
    /// The `saw` a hook runs when no install is recorded: the one on PATH, else this program.
    pub running_saw: Option<String>,
}

impl SawsRecordsHere {
    /// Find saw's records for an environment and the command saw runs as.
    pub fn new(env: &Environment, own_program: Vec<String>) -> SawsRecordsHere {
        let stores = Stores::new(env);
        let this_program = own_program.first().map(|program| real_path(Path::new(program)));
        let running_saw = program_on_path("saw", env)
            .into_iter()
            .chain(this_program)
            .find(|program| runnable_file(program))
            .map(|program| program.display().to_string());
        SawsRecordsHere {
            hook_install: stores.hook_install(),
            schedule_item: stores.watch_schedule(),
            watch_install: stores.watch_install(),
            own_program,
            running_saw,
        }
    }
}

impl SawsOwn for SawsRecordsHere {
    fn is_installed_hook(&self, script: &str) -> bool {
        let (saw, config) = match recorded_hook_install(&self.hook_install) {
            Some(install) => (install.saw, install.config),
            None => (self.running_saw.clone().unwrap_or_else(|| "saw".to_string()), None),
        };
        EVENTS.iter().any(|event| {
            let config = config.as_deref();
            render(event, &saw, config).into_iter().chain(render_earlier(event, &saw, config)).any(|written| written == script)
        })
    }

    fn is_saws_schedule(&self, path: &Path) -> bool {
        path == self.schedule_item && verdict(path, &self.watch_install, &self.own_program) == ScheduleState::Pristine
    }
}
