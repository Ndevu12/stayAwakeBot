//! Reads what the Startup folders hold: each file runs at logon, and a shortcut runs what it points at.

use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::os_text::{os_string_of_text, os_text};
use saw_utils::encodings::surrogate_text::{replacing_surrogates, SurrogateText};
use saw_utils::windows_paths::PureWindowsPath;

use super::command_line::{ends_runnable, split_command};
use super::text::windows_text;
use super::MAX_READ;
use crate::host::autorun::entry::{path_key, AutorunEntry, WINDOWS_STARTUP_FOLDER};
use crate::host::autorun::name_order::path_order;

/// Give the Startup folders the environment names: the account's and every account's, each
/// variable read in the operating system's form. Takes the environment. Returns the folders that
/// are named.
pub fn startup_folders(env: &Environment) -> Vec<PathBuf> {
    let mut folders = Vec::new();
    for (variable, last) in [("APPDATA", "Startup"), ("PROGRAMDATA", "StartUp")] {
        if let Some(root) = env.path(variable) {
            folders.push(windows_folder(root.as_os_str(), &format!("Microsoft/Windows/Start Menu/Programs/{last}")));
        }
    }
    folders
}

/// Read the bytes of a regular file, following a link. Takes the path. Returns them, or none for
/// anything that is not a readable regular file.
pub fn regular_bytes(path: &Path) -> Option<Vec<u8>> {
    if !fs::metadata(path).is_ok_and(|found| found.is_file()) {
        return None;
    }
    fs::read(path).ok()
}

fn listed_files(folder: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut names = Vec::new();
    for found in fs::read_dir(folder)? {
        names.push(found?.file_name());
    }
    names.sort_by_key(|name| path_order(Path::new(name)));
    Ok(names
        .into_iter()
        .map(|name| folder.join(name))
        .filter(|path| fs::metadata(path).is_ok_and(|found| found.is_file()))
        .filter(|path| path.file_name().is_some_and(|name| name.to_string_lossy().to_lowercase() != "desktop.ini"))
        .collect())
}

/// Read the files in the Startup folders. Takes the folders and the list each place that cannot be
/// read is added to. Returns one entry per file.
pub fn startup_entries(folders: &[PathBuf], unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let mut found = Vec::new();
    for folder in folders {
        let paths = match listed_files(folder) {
            Ok(paths) => paths,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                unread.push(SurrogateText::from(path_key(folder).with_surrogates_replaced()));
                continue;
            }
        };
        for path in paths {
            let Some(mut raw) = regular_bytes(&path) else {
                unread.push(SurrogateText::from(path_key(&path).with_surrogates_replaced()));
                continue;
            };
            raw.truncate(MAX_READ);
            let (argv, body) = if is_shortcut(&path) {
                let strings = shortcut_strings(&raw);
                let target = strings.iter().find(|text| ends_runnable(text)).cloned().unwrap_or_default();
                let mut words = vec![target.clone()];
                words.extend(strings.iter().filter(|text| **text != target).take(3).cloned());
                (split_command(&words.join(" ")), strings.join("\n"))
            } else {
                (vec![path_key(&path).with_surrogates_replaced()], windows_text(&raw))
            };
            let mut entry = AutorunEntry::new(WINDOWS_STARTUP_FOLDER, path.clone());
            entry.shell_lines = if argv.is_empty() { Vec::new() } else { vec![argv.join(" ")] };
            entry.argv = argv;
            entry.body = body;
            entry.argv_is_exact = false;
            entry.persistence = vec![SurrogateText::from("at-logon")];
            found.push(entry);
        }
    }
    found
}

/// Tell whether a file is a shortcut by its suffix, as main's `Path.suffix` reads it: a name made only of
/// dots before `.lnk` has none. Takes the path. Returns the answer.
fn is_shortcut(path: &Path) -> bool {
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    match name.rfind('.') {
        Some(dot) if name[..dot].chars().any(|ch| ch != '.') => name[dot..].to_lowercase() == ".lnk",
        _ => false,
    }
}

fn printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// Give the readable paths and arguments a shortcut file holds, in the order it holds them: runs of
/// at least four UTF-16 characters, then runs of at least six ASCII characters that look like a
/// path or a variable. Takes the shortcut's bytes. Returns the texts.
pub fn shortcut_strings(raw: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < raw.len() {
        let mut pairs = 0;
        while at + 2 * pairs + 1 < raw.len() && printable(raw[at + 2 * pairs]) && raw[at + 2 * pairs + 1] == 0 {
            pairs += 1;
        }
        if pairs >= 4 {
            found.push((0..pairs).map(|index| raw[at + 2 * index] as char).collect());
            at += 2 * pairs;
        } else {
            at += 1;
        }
    }
    let mut at = 0;
    while at < raw.len() {
        let run = raw[at..].iter().take_while(|byte| printable(**byte)).count();
        if run >= 6 {
            let text: String = raw[at..at + run].iter().map(|byte| *byte as char).collect();
            if (text.contains(":\\") || text.contains('%')) && !found.contains(&text) {
                found.push(text);
            }
            at += run;
        } else {
            at += run.max(1);
        }
    }
    found
}

/// Join a folder the environment names with a relative path, as main's `Path(root) / relative`
/// writes it: through `PureWindowsPath` on Windows, part by part elsewhere. Takes the root and the
/// relative path. Returns the folder, with the root's characters kept unchanged.
pub fn windows_folder(root: &OsStr, relative: &str) -> PathBuf {
    if cfg!(windows) {
        let mut points = os_text(root).code_points();
        points.push(u32::from('\\'));
        points.extend(relative.chars().map(u32::from));
        let joined = PureWindowsPath::new(&points).text();
        return os_string_of_text(&SurrogateText::from_code_points(joined.clone())).map_or_else(|| PathBuf::from(replacing_surrogates(&joined)), PathBuf::from);
    }
    relative.split('/').fold(PathBuf::from(root), |path, part| path.join(part))
}
