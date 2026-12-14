//! Reads the registry's start-up places: the Run and RunOnce keys, and the services that start by
//! themselves as their own process.

use std::path::PathBuf;

use saw_platform::registry::{self, Data, Hive};
use saw_utils::encodings::surrogate_text::{replacing_surrogates, SurrogateText};
use saw_utils::windows_paths::PureWindowsPath;

use super::command_line::split_command;
use super::text::stripped;
use crate::host::autorun::entry::{AutorunEntry, WINDOWS_RUN_KEY, WINDOWS_SERVICE};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const POLICIES_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";
const RUN_KEYS: [(Hive, &str, bool, &str); 8] = [
    (Hive::CurrentUser, RUN, false, "at-logon"),
    (Hive::CurrentUser, RUN_ONCE, false, "once-at-logon"),
    (Hive::LocalMachine, RUN, false, "at-logon"),
    (Hive::LocalMachine, RUN_ONCE, false, "once-at-logon"),
    (Hive::LocalMachine, RUN, true, "at-logon"),
    (Hive::LocalMachine, RUN_ONCE, true, "once-at-logon"),
    (Hive::CurrentUser, POLICIES_RUN, false, "at-logon"),
    (Hive::LocalMachine, POLICIES_RUN, false, "at-logon"),
];
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const AUTOMATIC_START: u64 = 2;
const PROCESS_SERVICE_TYPES: [u64; 4] = [0x10, 0x20, 0x50, 0x60];

/// What the Windows start-up readers ask of the registry, without changing it.
pub trait RegistryReader {
    /// List a key's values. Takes the root, the key and whether to read the 32-bit view. Returns
    /// the (name, data) pairs, empty when the key is absent, none when it cannot be read.
    fn values(&self, hive: Hive, key: &str, wow64: bool) -> Option<Vec<(String, Data)>>;
    /// List a key's subkeys. Takes the root and the key. Returns their names, empty when the key is
    /// absent, none when it cannot be read.
    fn subkeys(&self, hive: Hive, key: &str) -> Option<Vec<String>>;
}

/// The registry of this machine.
pub struct SystemRegistry;

impl RegistryReader for SystemRegistry {
    fn values(&self, hive: Hive, key: &str, wow64: bool) -> Option<Vec<(String, Data)>> {
        registry::values(hive, key, wow64)
    }
    fn subkeys(&self, hive: Hive, key: &str) -> Option<Vec<String>> {
        registry::subkeys(hive, key)
    }
}

/// Name a registry root in a report's words. Takes the root. Returns `HKCU` or `HKLM`.
pub fn hive_name(hive: Hive) -> &'static str {
    match hive {
        Hive::CurrentUser => "HKCU",
        Hive::LocalMachine => "HKLM",
    }
}

/// Write a registry place as main's `str(Path(text))` writes it on this system: on Windows through
/// `PureWindowsPath`, elsewhere unchanged. Takes the text. Returns it.
pub fn place_text(text: &str) -> String {
    if !cfg!(windows) {
        return text.to_string();
    }
    windows_path_text(text)
}

/// Write a path as `str(PureWindowsPath(text))` writes it. Takes the text. Returns it.
pub fn windows_path_text(text: &str) -> String {
    let points: Vec<u32> = text.chars().map(u32::from).collect();
    replacing_surrogates(&PureWindowsPath::new(&points).text())
}

/// Read the Run and RunOnce keys. Takes the registry and the list each key that cannot be read is
/// added to. Returns one entry per value that holds a command.
pub fn run_key_entries(registry: &dyn RegistryReader, unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let mut found = Vec::new();
    for (hive, key, wow64, trigger) in RUN_KEYS {
        let view = if wow64 { "WOW6432Node\\" } else { "" };
        let label = format!("{}\\{view}{key}", hive_name(hive));
        let Some(mut values) = registry.values(hive, key, wow64) else {
            unread.push(SurrogateText::from(place_text(&label)));
            continue;
        };
        values.sort_by(|left, right| left.0.cmp(&right.0));
        for (name, data) in values {
            let Data::Text(command) = data else { continue };
            if stripped(&command).is_empty() {
                continue;
            }
            let mut entry = AutorunEntry::new(WINDOWS_RUN_KEY, PathBuf::from(place_text(&format!("{label}\\{name}"))));
            entry.argv = split_command(&command);
            entry.body = format!("{name} = {command}");
            entry.shell_lines = vec![command];
            entry.argv_is_exact = false;
            entry.persistence = vec![SurrogateText::from(trigger)];
            found.push(entry);
        }
    }
    found
}

/// Read the services that start automatically and run as their own process. Takes the registry and
/// the list each key that cannot be read is added to. Returns one entry per service.
pub fn service_entries(registry: &dyn RegistryReader, unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let Some(mut names) = registry.subkeys(Hive::LocalMachine, SERVICES) else {
        unread.push(SurrogateText::from(place_text(&format!("HKLM\\{SERVICES}"))));
        return Vec::new();
    };
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let place = place_text(&format!("HKLM\\{SERVICES}\\{name}"));
        let Some(values) = registry.values(Hive::LocalMachine, &format!("{SERVICES}\\{name}"), false) else {
            unread.push(SurrogateText::from(place));
            continue;
        };
        let held = |wanted: &str| values.iter().rev().find(|(value_name, _)| value_name == wanted).map(|(_, data)| data);
        let (Some(Data::Text(image)), Some(Data::Number(start)), Some(Data::Number(kind))) = (held("ImagePath"), held("Start"), held("Type")) else {
            continue;
        };
        if *start != AUTOMATIC_START || !PROCESS_SERVICE_TYPES.contains(kind) {
            continue;
        }
        let mut entry = AutorunEntry::new(WINDOWS_SERVICE, PathBuf::from(place));
        entry.argv = split_command(image);
        entry.body = format!("{name} = {image}");
        entry.shell_lines = vec![image.clone()];
        entry.argv_is_exact = false;
        entry.persistence = vec![SurrogateText::from("at-boot")];
        found.push(entry);
    }
    found
}
