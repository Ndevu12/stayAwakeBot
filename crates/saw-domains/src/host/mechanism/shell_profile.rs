//! Finds a fetch-to-shell, decode-exec or scratch-folder line planted in a shell startup file.

use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_utils::program_text::{split_lines, stripped};

use super::signals::runs_fetched_or_scratch_code;
use super::text_ignoring_bad_bytes;
use crate::host::models::{HygieneIssue, WIPER_NOTE};
use crate::host::outcome::CheckStopped;
use crate::host::path_wording::{worded, Part};
use saw_utils::characters::first_characters;

const BASH_STARTUP_FILES: &[&str] = &[".bashrc", ".bash_profile", ".bash_login", ".profile"];
const ZSH_STARTUP_FILES: &[&str] = &[".zshrc", ".zprofile", ".zshenv", ".zlogin"];

/// Read a folder an environment variable names, as main reads it: set and not empty, in the
/// operating system's form. Takes the environment and the variable. Returns the folder, or None.
fn folder_named_by(env: &Environment, variable: &str) -> Option<PathBuf> {
    env.untrimmed_path(variable)
}

/// List where shell startup files live: bash's in the home folder, zsh's under `ZDOTDIR`, fish's and
/// nushell's under the configuration folder, with fish's `conf.d` folder whole. Takes the
/// environment and whether this is macOS, where nushell also reads its support folder. Returns the
/// locations.
pub fn shell_startup_locations(env: &Environment, on_macos: bool) -> Vec<PathBuf> {
    let home = env.home();
    let config = folder_named_by(env, "XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let zsh_folder = folder_named_by(env, "ZDOTDIR").unwrap_or_else(|| home.clone());
    let mut locations: Vec<PathBuf> = BASH_STARTUP_FILES.iter().map(|name| home.join(name)).collect();
    locations.extend(ZSH_STARTUP_FILES.iter().map(|name| zsh_folder.join(name)));
    locations.extend([
        config.join("fish").join("config.fish"),
        config.join("fish").join("conf.d"),
        config.join("nushell").join("config.nu"),
        config.join("nushell").join("env.nu"),
    ]);
    if on_macos {
        let support = home.join("Library").join("Application Support").join("nushell");
        locations.extend([support.join("config.nu"), support.join("env.nu")]);
    }
    locations
}

/// List the startup files present: each file, and every file in a sourced folder, sorted. Takes
/// the locations. Returns the files.
fn startup_files(locations: &[PathBuf]) -> Vec<PathBuf> {
    let is_file = |path: &Path| fs::metadata(path).is_ok_and(|found| found.is_file());
    let mut found = Vec::new();
    for location in locations {
        if fs::metadata(location).is_ok_and(|found| found.is_dir()) {
            let Ok(entries) = fs::read_dir(location) else { continue };
            let Ok(entries) = entries.map(|entry| entry.map(|entry| entry.path())).collect::<Result<Vec<_>, _>>() else { continue };
            let mut files: Vec<PathBuf> = entries.into_iter().filter(|path| is_file(path)).collect();
            files.sort();
            found.extend(files);
        } else if is_file(location) {
            found.push(location.clone());
        }
    }
    found
}

/// Find a planted fetch-to-shell, decode-exec or scratch-folder line in the shell startup files.
/// Takes their locations. Returns one finding for each file holding one, or what stopped the check.
pub fn check_shell_profile(locations: &[PathBuf]) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let mut issues = Vec::new();
    for path in startup_files(locations) {
        let Some(text) = text_ignoring_bad_bytes(&path) else { continue };
        let mut hits = Vec::new();
        for (number, raw) in split_lines(&text).into_iter().enumerate() {
            let line = stripped(raw);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if runs_fetched_or_scratch_code(line)? {
                hits.push(format!("line {}: {}", number + 1, first_characters(line, 120)));
            }
        }
        if hits.is_empty() {
            continue;
        }
        let name = Path::new(path.file_name().unwrap_or_default());
        let shown_hits = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
        issues.push(HygieneIssue::new(
            "shell-profile-fetch-exec",
            "warning",
            worded(&[Part::Text("Fetch-to-shell backdoor in "), Part::Path(name)]),
            worded(&[
                Part::Path(&path),
                Part::Text(" runs a network-fetch-piped-to-shell / decode-exec line on every shell — "),
                Part::Text(&shown_hits),
                Part::Text(". A legitimate startup file does not download-and-execute code (T1546.004)."),
            ]),
            format!("Open the file, remove the offending line(s), and treat the host as possibly compromised — {WIPER_NOTE} (neutralize before rotating)."),
        ));
    }
    Ok(issues)
}
