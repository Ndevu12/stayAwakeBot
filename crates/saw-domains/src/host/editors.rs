//! Finds the editors of the VS Code family on this machine, and where each keeps the settings saw
//! reads.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::{Follow, read_regular};
use saw_platform::system_programs::is_runnable;
use saw_utils::json::reading::loads;
use saw_utils::program_text::stripped;

use super::app_data::{sandboxed_data_folders, user_data_folders};

const SETTINGS: &str = "settings.json";
const STATE_FOLDER: &str = "globalStorage";
const PER_WORKSPACE_FOLDER: &str = "workspaceStorage";
const STATE_FILES: [&str; 2] = ["state.vscdb", "storage.json"];

const DISPLAY_NAMES: [(&str, &str); 8] = [
    ("Code", "VS Code"),
    ("Code - Insiders", "VS Code Insiders"),
    ("Code - OSS", "Code - OSS"),
    ("VSCodium", "VSCodium"),
    ("Cursor", "Cursor"),
    ("Windsurf", "Windsurf"),
    ("Positron", "Positron"),
    ("Trae", "Trae"),
];

const NOT_MODELLED: [(&str, &str); 3] = [("JetBrains", "JetBrains IDEs"), ("Zed", "Zed"), ("zed", "Zed")];

/// One editor of the VS Code family, and the settings file it reads on start-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Editor {
    pub name: String,
    pub settings: PathBuf,
}

/// What the search reached, and what it could not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub editors: Vec<Editor>,
    pub unreadable: Vec<PathBuf>,
    pub not_modelled: Vec<String>,
}

/// Tell whether a path is inside a folder once every link on the way is followed. Takes both.
/// Returns the answer, false when either cannot be resolved.
fn within(inner: &Path, outer: &Path) -> bool {
    match (fs::canonicalize(inner), fs::canonicalize(outer)) {
        (Ok(inner), Ok(outer)) => inner.starts_with(outer),
        _ => false,
    }
}

/// Tell whether this process may list and enter a folder. Takes it. Returns the answer.
fn may_list(folder: &Path) -> bool {
    if cfg!(windows) {
        return folder.exists();
    }
    fs::read_dir(folder).is_ok() && is_runnable(folder)
}

/// Tell whether an editor's user folder is there and cannot be listed. Takes the folder. Returns
/// the answer.
fn cannot_tell(user_folder: &Path) -> bool {
    user_folder.is_dir() && !may_list(user_folder)
}

/// Find the settings file inside a candidate folder, corroborated by the state the editor writes
/// for itself. Takes the candidate. Returns the file, or none, and whether the answer is unknown.
fn settings_of(candidate: &Path) -> (Option<PathBuf>, bool) {
    let user_folder = candidate.join("User");
    let settings = user_folder.join(SETTINGS);
    let state = user_folder.join(STATE_FOLDER);
    let corroborated = settings.is_file()
        && state.is_dir()
        && user_folder.join(PER_WORKSPACE_FOLDER).is_dir()
        && STATE_FILES.iter().any(|name| state.join(name).exists());
    if !corroborated {
        return (None, cannot_tell(&user_folder));
    }
    if !within(&settings, candidate) {
        return (None, true);
    }
    (Some(settings), false)
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Name an editor in an operator's words. Takes its folder. Returns the name, or the folder's own
/// name.
fn display_name(candidate: &Path) -> String {
    let own = file_name(candidate);
    DISPLAY_NAMES.iter().find(|(folder, _)| *folder == own).map_or(own, |(_, shown)| shown.to_string())
}

/// Name a profile by the name it gives itself. Takes its folder. Returns the name, or the folder's
/// own name.
fn profile_label(folder: &Path) -> String {
    let given = read_regular(&folder.join("profile.json"), u64::MAX, Follow::Links, None)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| loads(&text).ok())
        .and_then(|held| held.get("name"))
        .and_then(|name| name.as_text_replacing_surrogates().map(|text| stripped(&text).to_string()));
    given.filter(|name| !name.is_empty()).unwrap_or_else(|| file_name(folder))
}

/// List a folder's entries in name order. Takes it. Returns them, or why it could not be read.
fn sorted_entries(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(folder)?.map(|entry| entry.map(|entry| folder.join(entry.file_name()))).collect::<Result<Vec<_>, _>>()?;
    entries.sort();
    Ok(entries)
}

/// List the profiles of an editor already recognised. Takes its folder and its name. Returns one
/// editor for each profile that holds settings.
fn profiles(candidate: &Path, parent: &str) -> Vec<Editor> {
    let Ok(children) = sorted_entries(&candidate.join("User").join("profiles")) else { return Vec::new() };
    children
        .into_iter()
        .filter(|child| child.is_dir())
        .filter_map(|child| {
            let settings = child.join(SETTINGS);
            (settings.is_file() && within(&settings, candidate)).then(|| Editor { name: format!("{parent} ({})", profile_label(&child)), settings })
        })
        .collect()
}

/// Find every editor of this family under the folders given, or this system's own. Takes the
/// folders, none for this system's, and the environment. Returns what was found, what could not
/// be read, and which other editors are present but not modelled here.
pub fn installed(bases: Option<&[PathBuf]>, env: &Environment) -> Found {
    let own: Vec<PathBuf>;
    let bases = match bases {
        Some(given) => given,
        None => {
            own = [user_data_folders(env), sandboxed_data_folders(env)].concat();
            &own
        }
    };
    let mut editors: BTreeMap<String, Editor> = BTreeMap::new();
    let mut unreadable = Vec::new();
    let mut not_modelled = BTreeSet::new();
    for base in bases {
        let candidates = match sorted_entries(base) {
            Ok(candidates) => candidates,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable.push(base.clone());
                continue;
            }
        };
        for candidate in candidates {
            match settings_of(&candidate) {
                (_, true) => unreadable.push(candidate),
                (Some(settings), false) => {
                    let name = display_name(&candidate);
                    editors.entry(settings.to_string_lossy().into_owned()).or_insert(Editor { name: name.clone(), settings });
                    for profile in profiles(&candidate, &name) {
                        editors.entry(profile.settings.to_string_lossy().into_owned()).or_insert(profile);
                    }
                }
                (None, false) => {
                    let own = file_name(&candidate);
                    if let Some((_, shown)) = NOT_MODELLED.iter().find(|(folder, _)| *folder == own) {
                        not_modelled.insert(shown.to_string());
                    }
                }
            }
        }
    }
    let mut editors: Vec<Editor> = editors.into_values().collect();
    editors.sort_by(|a, b| (&a.name, a.settings.to_string_lossy()).cmp(&(&b.name, b.settings.to_string_lossy())));
    Found { editors, unreadable, not_modelled: not_modelled.into_iter().collect() }
}
