//! Changes a folder's lock and owner through the system's access-control program, each change read
//! back before it counts.

use std::path::Path;

use super::access_list::same_account;
use super::{ADMINISTRATORS, clear_read_only, owner_sid, write_denied};
use crate::programs::Runner;

fn access_control_program() -> Option<std::path::PathBuf> {
    let candidate = format!("{}\\System32\\icacls.exe", crate::system_programs::windows_system_root());
    crate::system_programs::system_program(&[candidate.as_str()])
}

fn run_access_control(argv: &[String], runner: &dyn Runner, program: Option<&Path>) -> bool {
    if let Some(path) = argv.first() {
        clear_read_only(path);
    }
    let Some(tool) = program.map(Path::to_path_buf).or_else(access_control_program) else { return false };
    let command: Vec<String> = std::iter::once(tool.display().to_string()).chain(argv.iter().cloned()).collect();
    matches!(runner.run(&command, None), Ok(Some(0)))
}

/// Lock a folder against an account. Takes the folder, the account, the runner and the
/// access-control program when it is given. Returns whether reading it back shows the lock.
pub fn deny_writes(path: &Path, sid: &str, runner: &dyn Runner, program: Option<&Path>) -> bool {
    if sid.is_empty() {
        return false;
    }
    let argv = [path.display().to_string(), "/deny".into(), format!("*{sid}:(OI)(CI)(WD,AD,DC,DE)"), "/C".into()];
    run_access_control(&argv, runner, program) && write_denied(path, sid)
}

/// Remove a folder's lock against an account. Takes the folder, the account, the runner and the
/// access-control program when it is given. Returns whether reading it back shows it gone.
pub fn allow_writes(path: &Path, sid: &str, runner: &dyn Runner, program: Option<&Path>) -> bool {
    if sid.is_empty() {
        return false;
    }
    let argv = [path.display().to_string(), "/remove:d".into(), format!("*{sid}"), "/C".into()];
    run_access_control(&argv, runner, program) && !write_denied(path, sid)
}

/// Give a folder to the Administrators group. Returns whether reading it back shows that owner.
pub fn give_to_administrators(path: &Path, runner: &dyn Runner, program: Option<&Path>) -> bool {
    give_to(path, ADMINISTRATORS, runner, program)
}

/// Give an entry to an account. Takes the entry, the account, the runner and the access-control
/// program when it is given. Returns whether reading it back shows that owner.
pub fn give_to(path: &Path, sid: &str, runner: &dyn Runner, program: Option<&Path>) -> bool {
    if sid.is_empty() {
        return false;
    }
    let argv = [path.display().to_string(), "/setowner".into(), format!("*{sid}"), "/C".into()];
    run_access_control(&argv, runner, program) && owner_sid(path).is_some_and(|owner| same_account(&owner, sid))
}
