//! Where applications keep their per-user data on this system.

use std::fs;
use std::path::PathBuf;

use saw_platform::env::Environment;

const WINDOWS_BASES: [&str; 2] = ["APPDATA", "LOCALAPPDATA"];

/// Each packaging root under the home folder, and where an application's settings sit inside its
/// own folder there.
const PACKAGING_ROOTS: [(&str, &str); 2] = [(".var/app", "config"), ("snap", "current/.config")];

/// List every folder an application keeps per-user data under, most conventional first. Takes the
/// environment. Returns them, none on Windows when neither variable is set.
pub fn user_data_folders(env: &Environment) -> Vec<PathBuf> {
    let home = env.home();
    if cfg!(target_os = "macos") {
        return vec![home.join("Library").join("Application Support")];
    }
    if cfg!(windows) {
        return WINDOWS_BASES.iter().filter_map(|name| env.get(name)).map(PathBuf::from).collect();
    }
    let configured = env.xdg_config_home();
    let plain = home.join(".config");
    if configured == plain { vec![configured] } else { vec![configured, plain] }
}

/// List the folders that applications packaged with their settings under a packaging root keep
/// them in, one for each application found there. Takes the environment. Returns them, none on
/// macOS and Windows.
pub fn sandboxed_data_folders(env: &Environment) -> Vec<PathBuf> {
    if cfg!(target_os = "macos") || cfg!(windows) {
        return Vec::new();
    }
    let home = env.home();
    let mut found = Vec::new();
    for (root, inner) in PACKAGING_ROOTS {
        let base = home.join(root);
        let Ok(listed) = fs::read_dir(&base) else { continue };
        let Ok(mut entries) = listed.map(|entry| entry.map(|entry| base.join(entry.file_name()))).collect::<Result<Vec<_>, _>>() else {
            continue;
        };
        entries.sort();
        found.extend(entries.into_iter().filter(|entry| entry.is_dir()).map(|entry| entry.join(inner)));
    }
    found
}
