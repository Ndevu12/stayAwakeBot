//! Finds a planted OS service or launch agent: the reported gh-token-monitor rotation wiper and its
//! lookalikes.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use saw_utils::characters::lowercase_text;
use saw_utils::patterns::{Pattern, PatternError};

use super::agents::grading::pattern_stopped;
use super::models::{could_not_read, HygieneIssue, WIPER_NOTE};
use super::outcome::CheckStopped;

/// The name the reported wiper's service carries.
const WIPER_SERVICE_NAME: &str = "gh-token-monitor";
static WIPER_LOOKALIKE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case("gh-token|token-monitor"));

const UNIT_SUFFIXES: &[&str] = &[".service", ".timer"];
const LAUNCH_AGENT_SUFFIXES: &[&str] = &[".plist"];

/// The folders services and launch agents are planted in. The first of each list is the user's own.
/// The rest belong to the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFolders {
    pub systemd_units: Vec<PathBuf>,
    pub launch_agents: Vec<PathBuf>,
}

impl ServiceFolders {
    /// Name the folders main reads on any system. Takes the home folder. Returns them.
    pub fn of_this_host(home: &Path) -> ServiceFolders {
        ServiceFolders {
            systemd_units: vec![
                home.join(".config/systemd/user"),
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/etc/systemd/user"),
                PathBuf::from("/usr/lib/systemd/system"),
            ],
            launch_agents: vec![
                home.join("Library/LaunchAgents"),
                PathBuf::from("/Library/LaunchAgents"),
                PathBuf::from("/Library/LaunchDaemons"),
            ],
        }
    }

    /// Name the user's own folders. A hole in reading one leaves the host unverified. Returns them.
    pub fn user_owned(&self) -> Vec<PathBuf> {
        self.systemd_units.iter().take(1).chain(self.launch_agents.iter().take(1)).cloned().collect()
    }
}

/// Tell whether a folder can be listed. Takes it. Returns None when nothing is there, else whether
/// its first entry could be read.
fn listable(folder: &Path) -> Option<bool> {
    let found = match fs::metadata(folder) {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::NotFound => return None,
        Err(_) => return Some(false),
    };
    if found.is_dir() {
        return Some(fs::read_dir(folder).is_ok_and(|mut entries| entries.next().is_none_or(|entry| entry.is_ok())));
    }
    Some(found.is_file() && fs::File::open(folder).is_ok())
}

/// One service file found, and whether it carries the wiper's own name.
type Planted = (PathBuf, bool);

/// List the service files in some folders whose name is the wiper's or looks like it. Takes the
/// folders, the file endings to look at, and the list the folders that cannot be read go on, or
/// None to pass over them. Returns the files found.
fn planted_in(folders: &[&PathBuf], suffixes: &[&str], mut unread: Option<&mut Vec<PathBuf>>) -> Result<Vec<Planted>, PatternError> {
    let lookalike = WIPER_LOOKALIKE.as_ref().map_err(Clone::clone)?;
    let mut planted = Vec::new();
    for folder in folders {
        let listed = match listable(folder) {
            None => continue,
            Some(true) => fs::read_dir(folder).and_then(|entries| entries.map(|entry| entry.map(|entry| entry.path())).collect::<Result<Vec<_>, _>>()),
            Some(false) => Err(ErrorKind::PermissionDenied.into()),
        };
        let Ok(mut entries) = listed else {
            if let Some(unread) = unread.as_deref_mut() {
                unread.push((*folder).clone());
            }
            continue;
        };
        entries.sort();
        for entry in entries {
            let name = lowercase_text(&entry.file_name().unwrap_or_default().to_string_lossy());
            if !suffixes.iter().any(|suffix| name.ends_with(suffix)) {
                continue;
            }
            if name.contains(WIPER_SERVICE_NAME) {
                planted.push((entry, true));
            } else if lookalike.search(&name)?.is_some() {
                planted.push((entry, false));
            }
        }
    }
    Ok(planted)
}

/// Find a planted OS service or launch agent. Read-only. Takes the folders to read. Returns the
/// finding, with one for the user's own folders that could not be read, or what stopped the check.
pub fn check_persistence(folders: &ServiceFolders) -> Result<Vec<HygieneIssue>, CheckStopped> {
    let user = folders.user_owned();
    let mut planted = Vec::new();
    let mut unread = Vec::new();
    for (group, suffixes) in [(&folders.systemd_units, UNIT_SUFFIXES), (&folders.launch_agents, LAUNCH_AGENT_SUFFIXES)] {
        let (owned, other): (Vec<&PathBuf>, Vec<&PathBuf>) = group.iter().partition(|folder| user.contains(folder));
        planted.extend(planted_in(&owned, suffixes, Some(&mut unread)).map_err(pattern_stopped)?);
        planted.extend(planted_in(&other, suffixes, None).map_err(pattern_stopped)?);
    }
    let shown: Vec<String> = unread.iter().map(|path| path.display().to_string()).collect();
    let extra: Vec<HygieneIssue> = if shown.is_empty() { Vec::new() } else { vec![could_not_read(&shown)] };
    if planted.is_empty() {
        return Ok(extra);
    }
    let paths = |named: bool| -> BTreeSet<String> {
        planted.iter().filter(|(_, is_named)| *is_named == named).map(|(path, _)| path.display().to_string()).collect()
    };
    let (named, lookalike) = (paths(true), paths(false));
    let joined = |set: BTreeSet<String>| set.into_iter().collect::<Vec<_>>().join(", ");
    let mut what = Vec::new();
    if !named.is_empty() {
        what.push(format!("the reported wiper service ({})", joined(named)));
    }
    if !lookalike.is_empty() {
        what.push(format!("lookalike unit(s) to investigate ({})", joined(lookalike)));
    }
    let mut issue = HygieneIssue::new(
        "os-service-persistence",
        "warning",
        "Planted OS-service persistence (credential-rotation wiper)",
        &format!(
            "Found a planted OS service / launch agent — {}. It watches for credential rotation and wipes the home directory.",
            what.join("; ")
        ),
        &format!("Do NOT rotate any credential yet. Remove the service/agent, rebuild from a known-clean image, then rotate LAST: {WIPER_NOTE}."),
    );
    issue.command = Some("systemctl --user disable --now <unit>\nlaunchctl bootout gui/$UID/<label> && rm ~/Library/LaunchAgents/<label>.plist".to_string());
    Ok([vec![issue], extra].concat())
}
