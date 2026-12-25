//! One place on this host that re-runs code by itself, and the names of the surfaces it sits on.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use saw_utils::encodings::surrogate_text::SurrogateText;
use sha2::{Digest, Sha256};
use saw_utils::encodings::hex::lower_hex;

/// A macOS launch agent.
pub const LAUNCH_AGENT: &str = "launch-agent";
/// A systemd user unit.
pub const SYSTEMD_USER: &str = "systemd-user";
/// A git hook saw installs or finds in a hooks folder.
pub const GIT_HOOK: &str = super::provenance::GIT_HOOK_LOCATION;
/// A Windows Run or RunOnce registry value.
pub const WINDOWS_RUN_KEY: &str = "windows-run-key";
/// A file in a Windows Startup folder.
pub const WINDOWS_STARTUP_FOLDER: &str = "windows-startup-folder";
/// A Windows scheduled task.
pub const WINDOWS_SCHEDULED_TASK: &str = "windows-scheduled-task";
/// A Windows service that starts by itself.
pub const WINDOWS_SERVICE: &str = "windows-service";
/// A Windows WMI event consumer.
pub const WINDOWS_WMI_CONSUMER: &str = "windows-wmi-consumer";

/// The surfaces whose removed entries are remembered, to report their return.
pub const STAYS_REMOVED: [&str; 2] = [LAUNCH_AGENT, SYSTEMD_USER];
/// The Windows surfaces.
pub const WINDOWS_LOCATIONS: [&str; 5] =
    [WINDOWS_RUN_KEY, WINDOWS_STARTUP_FOLDER, WINDOWS_SCHEDULED_TASK, WINDOWS_SERVICE, WINDOWS_WMI_CONSUMER];

/// Tell whether a name is one of the surfaces saw enumerates. Takes the name. Returns the answer.
pub fn is_location(name: &str) -> bool {
    STAYS_REMOVED.contains(&name) || name == GIT_HOOK || WINDOWS_LOCATIONS.contains(&name)
}

/// What each folder the enumeration listed whole held, by name.
pub type DirectoryListing = BTreeMap<PathBuf, BTreeSet<OsString>>;

/// One re-execution point: what it runs (`argv[0]` the program), its raw configuration text, the
/// shell command lines it declares, and the triggers that re-run it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutorunEntry {
    pub location: String,
    pub path: PathBuf,
    pub argv: Vec<String>,
    pub body: String,
    pub shell_lines: Vec<String>,
    pub argv_is_exact: bool,
    pub persistence: Vec<SurrogateText>,
    pub script: String,
    pub shared: String,
    pub notes: String,
}

impl AutorunEntry {
    /// Build an entry on a surface at a path, its command line exact and every other part empty.
    /// Takes the surface and the path. Returns the entry.
    pub fn new(location: &str, path: impl Into<PathBuf>) -> AutorunEntry {
        AutorunEntry { location: location.to_string(), path: path.into(), argv_is_exact: true, ..AutorunEntry::default() }
    }

    /// Give the program the entry runs. Returns `argv[0]`, or None for an empty command line.
    pub fn exec_path(&self) -> Option<&str> {
        self.argv.first().map(String::as_str)
    }

    /// Give the entry's identity across runs: its path, as main writes a path as text. Returns it.
    pub fn key(&self) -> SurrogateText {
        path_key(&self.path)
    }

    /// Give the entry's content fingerprint over its body, shared text and notes. Returns the hex
    /// SHA-256.
    pub fn digest(&self) -> String {
        let mut content = self.body.clone();
        for part in [&self.shared, &self.notes] {
            if !part.is_empty() {
                content.push('\n');
                content.push_str(part);
            }
        }
        lower_hex(&Sha256::digest(content.as_bytes()))
    }

    /// Give the parts of the entry its attribution reads. Returns them, borrowed from the entry.
    pub fn provenance_view(&self) -> super::provenance::AutorunEntry<'_> {
        super::provenance::AutorunEntry { location: &self.location, path: &self.path, exec_path: self.exec_path(), script: &self.script }
    }

    /// Give the text the content-shape detectors read: the command line joined by spaces, then the
    /// raw body. Returns it.
    pub fn shape_text(&self) -> String {
        format!("{}\n{}", self.argv.join(" "), self.body)
    }
}

/// Write a path like main's `str(path)`, each byte that is not UTF-8 kept in a lone surrogate. Takes
/// the path. Returns the text.
#[cfg(unix)]
pub fn path_key(path: &std::path::Path) -> SurrogateText {
    saw_platform::files::path_text(path)
}

/// Write a path as text. Takes the path. Returns the text.
#[cfg(not(unix))]
pub fn path_key(path: &std::path::Path) -> SurrogateText {
    SurrogateText::from(path.to_string_lossy().into_owned())
}
