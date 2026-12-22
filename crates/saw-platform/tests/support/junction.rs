//! Makes a junction to a folder on Windows, for the tests that meet one.

use std::path::Path;
use std::time::Duration;

use saw_platform::programs::{Runner, SystemRunner};

pub fn junction(link: &Path, target: &Path) {
    let shell = format!("{}\\System32\\cmd.exe", saw_platform::system_programs::windows_system_root());
    let argv = [shell.as_str(), "/c", "mklink", "/J"].map(String::from).into_iter().chain([link.display().to_string(), target.display().to_string()]).collect::<Vec<_>>();
    let made = SystemRunner { timeout: Duration::from_secs(20) }.run(&argv, None).expect("mklink ran");
    assert_eq!(made, Some(0), "the junction was made");
}
