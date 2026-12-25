//! Starts the dependency auditors `saw scan -x/--external` runs, each found in an absolute PATH folder
//! and run in the scanned folder with saw's environment, its search settings kept off the working folder.

use std::path::Path;
use std::time::Duration;

use crate::env::Environment;
use crate::programs::on_path::{program_on_path, resolved};
use crate::programs::started_environment::off_the_working_folder;
use crate::programs::{Invocation, run};
use crate::search_paths::SearchRules;

/// The longest an auditor runs before saw stops it.
pub const AUDITOR_TIME_LIMIT: Duration = Duration::from_secs(120);

/// Tell whether a program lies inside a folder by its own path or the file it leads to, a path that
/// cannot be resolved counting as inside.
pub fn lies_inside(program: &Path, folder: &Path) -> bool {
    let (Ok(program_file), Ok(folder_resolved)) = (program.canonicalize(), folder.canonicalize()) else { return true };
    [program, program_file.as_path()].iter().any(|path| path.starts_with(folder) || path.starts_with(&folder_resolved))
}

/// Starts the dependency auditors installed on a machine.
pub trait AuditorPrograms: Send + Sync {
    /// Tell whether a program is installed in an absolute folder of PATH.
    fn installed(&self, name: &str) -> bool;

    /// Tell whether the program PATH finds by a name lies inside a folder, by its own path or the file
    /// it leads to.
    fn inside(&self, name: &str, folder: &Path) -> bool;

    /// Run an auditor's command in a folder and give its standard output whatever its exit code, or
    /// none when it could not start or ran past its time limit.
    fn printed(&self, argv: &[String], folder: &Path) -> Option<Vec<u8>>;
}

/// The auditors installed on this machine, each stopped at a time limit.
pub struct SystemAuditors {
    environment: Environment,
    time_limit: Duration,
}

impl SystemAuditors {
    /// Build the auditors from saw's environment, the rules its search settings are kept by and the
    /// time limit of each run.
    pub fn new(environment: &Environment, rules: &SearchRules, time_limit: Duration) -> SystemAuditors {
        SystemAuditors { environment: Environment::from_os_variables(off_the_working_folder(environment, rules)), time_limit }
    }
}

impl AuditorPrograms for SystemAuditors {
    fn installed(&self, name: &str) -> bool {
        program_on_path(name, &self.environment).is_some()
    }

    fn inside(&self, name: &str, folder: &Path) -> bool {
        program_on_path(name, &self.environment).is_some_and(|program| lies_inside(&program, folder))
    }

    fn printed(&self, argv: &[String], folder: &Path) -> Option<Vec<u8>> {
        let (name, args) = argv.split_first()?;
        let program = resolved(Path::new(name), &self.environment).ok()?;
        if lies_inside(&program, folder) {
            return None;
        }
        let invocation = Invocation {
            program,
            args: args.to_vec(),
            env: self.environment.os_variables().clone(),
            cwd: Some(folder.to_path_buf()),
            timeout: self.time_limit,
            ..Invocation::default()
        };
        run(&invocation).ok().map(|finished| finished.stdout)
    }
}
