//! Inspects the SSH authorized-keys files and the folder holding them.

use std::path::Path;

use saw_utils::program_text::{split_lines, stripped, words};

use super::signals::{forced_command, runs_fetched_or_scratch_code, under_scratch};
use super::{others_may_write, text_ignoring_bad_bytes};
use crate::host::models::{HygieneIssue, WIPER_NOTE};
use crate::host::outcome::CheckStopped;
use crate::host::path_wording::{worded, Part};
use saw_utils::characters::first_characters;

const AUTHORIZED_KEYS_FILES: &[&str] = &["authorized_keys", "authorized_keys2"];

/// What one authorized-keys file forces on connect: the suspicious commands, and how many other
/// entries force a command.
struct ForcedCommands {
    suspicious: Vec<String>,
    restricted: usize,
}

/// Grade the forced commands of an authorized-keys file. Takes its text and the home folder.
/// Returns what it forces, or what stopped the grading.
fn forced_commands(text: &str, home: &Path) -> Result<ForcedCommands, CheckStopped> {
    let mut graded = ForcedCommands { suspicious: Vec::new(), restricted: 0 };
    for raw in split_lines(text) {
        let line = stripped(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(command) = forced_command(line)? else { continue };
        let program = words(&command).first().copied();
        if runs_fetched_or_scratch_code(&command)? || program.is_some_and(|program| under_scratch(program, home)) {
            graded.suspicious.push(first_characters(&command, 120).to_string());
        } else {
            graded.restricted += 1;
        }
    }
    Ok(graded)
}

/// Inspect the SSH authorized-keys files and their folder. Takes the home folder. Returns the
/// findings, or what stopped the check.
pub fn check_ssh_authorized_keys(home: &Path) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let mut issues = Vec::new();
    let ssh_folder = home.join(".ssh");
    if others_may_write(&ssh_folder) {
        issues.push(HygieneIssue::new(
            "ssh-dir-writable",
            "warning",
            "~/.ssh is world-writable",
            worded(&[
                Part::Path(&ssh_folder),
                Part::Text(" is writable by other users — anyone on the host (or a redirected write) can drop an authorized_keys that grants SSH access."),
            ]),
            "Restrict it: chmod 700 ~/.ssh.",
        ));
    }
    for name in AUTHORIZED_KEYS_FILES {
        let keyfile = ssh_folder.join(name);
        if !std::fs::metadata(&keyfile).is_ok_and(|found| found.is_file()) {
            continue;
        }
        if others_may_write(&keyfile) {
            issues.push(HygieneIssue::new(
                "ssh-authorized-keys-writable",
                "warning",
                format!("~/.ssh/{name} is world-writable"),
                worded(&[
                    Part::Path(&keyfile),
                    Part::Text(" can be appended by any user on the host — an attacker can add a key for persistent SSH access without touching your account."),
                ]),
                worded(&[Part::Text("Restrict it: chmod 600 "), Part::Path(&keyfile), Part::Text(".")]),
            ));
        }
        let Some(text) = text_ignoring_bad_bytes(&keyfile) else { continue };
        let graded = forced_commands(&text, home)?;
        if !graded.suspicious.is_empty() {
            let shown_commands = graded.suspicious.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
            issues.push(HygieneIssue::new(
                "ssh-authorized-keys-forced-command",
                "warning",
                format!("Backdoor forced-command in ~/.ssh/{name}"),
                format!(
                    "An authorized_keys entry forces a suspicious command on connect: {shown_commands}. A key that runs a fetch/decode/scratch-dir command on login is a classic SSH persistence backdoor (T1098.004)."
                ),
                format!("Remove the entry if you did not add it, and treat the host as possibly compromised — {WIPER_NOTE} (neutralize before rotating any credential)."),
            ));
        } else if graded.restricted > 0 {
            issues.push(HygieneIssue::new(
                "ssh-authorized-keys-restricted",
                "info",
                format!("Restricted (forced-command) key in ~/.ssh/{name}"),
                worded(&[
                    Part::Path(&keyfile),
                    Part::Text(&format!(
                        " has {} key(s) with a forced command / restrictive options. Legitimate for rsync/borg/git-shell keys — verify you added them.",
                        graded.restricted
                    )),
                ]),
                "If unfamiliar, remove the entry and rotate that key.",
            ));
        }
    }
    Ok(issues)
}
