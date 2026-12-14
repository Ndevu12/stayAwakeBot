//! Looks for each staged file on the host and sorts what it finds into specific indicators, weak
//! ones, the places it could not read and the places a saw harden control holds.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::files::presence::{Grade, exists, folders_in, grade, is_folder, is_regular_file, names_in};
use saw_platform::files::path_text;
use saw_platform::search_paths::variable;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};

use super::locations::{global_folders, shown, temp_folders};
use super::{ArtifactJudges, HostFacts};

/// What kind of weak indicator a place is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakKind {
    GlobalFolder,
    NpmCache,
    PipBootstrap,
}

/// One weak indicator: where it is, and what kind it is.
pub struct Weak {
    pub path: PathBuf,
    pub kind: WeakKind,
}

/// What a look over the host found.
#[derive(Default)]
pub struct Evidence {
    pub strong: Vec<String>,
    pub weak: Vec<Weak>,
    pub unread: Vec<PathBuf>,
    pub controlled: Vec<PathBuf>,
}

const SIDELOADED_PYTHON: &str = "Python3127";
const SIDELOADED_FILES: [&str; 4] = ["python.exe", "python.zip", "python.7z", "7zr.exe"];
const SECRET_SCANNER_NAMES: [&str; 2] = ["trufflehog", "trufflehog.exe"];

/// Look over the host for each staged file. Takes the host's facts and the controls' answers.
/// Returns what was found.
pub fn look_over_the_host(host: &HostFacts, judges: &dyn ArtifactJudges) -> Evidence {
    let temps = temp_folders(host);
    let mut found = Evidence::default();
    for location in global_folders(host) {
        if judges.held_by_us(&location) {
            found.controlled.push(location);
        } else if found.present(&location, is_folder) {
            found.weak.push(Weak { path: location, kind: WeakKind::GlobalFolder });
        }
    }
    for temp in &temps {
        for (name, kind) in [(".npm", WeakKind::NpmCache), ("get-pip.py", WeakKind::PipBootstrap)] {
            let path = temp.join(name);
            if found.present(&path, exists) {
                found.weak.push(Weak { path, kind });
            }
        }
    }
    if let Some(tag) = host_user_tag(host) {
        let mut places = vec![host.home.clone(), host.home.join(".npm")];
        places.extend(temps.iter().cloned());
        places.push(host.working_folder.clone());
        if let Some(archive) = places.iter().find_map(|place| found.first_child_named(place, &tag, host.windows)) {
            found.strong.push(format!("{} (<host>$<user> exfil staging archive)", shown(&archive)));
        }
    }
    if let Some(sideloaded) = found.sideloaded_python(host) {
        found.strong.push(format!("{} (sideloaded Python3127 interpreter)", shown(&sideloaded)));
    }
    let mut caches = vec![host.home.join(".cache"), host.home.join(".npm")];
    caches.extend(temps);
    if let Some(scanner) = found.staged_secret_scanner(&caches) {
        found.strong.push(format!("{} (staged secret-scanner binary)", shown(&scanner)));
    }
    found
}

/// Name an exfiltration archive the way the wave names it on this host: `<host>$<user>`. Takes the
/// host's facts. Returns the name, or none when either part is not known.
fn host_user_tag(host: &HostFacts) -> Option<SurrogateText> {
    let host_name = host.host_name.as_ref()?.view().split_where(|point| point == u32::from('.')).into_iter().next()?;
    let user_name = host.user_name.as_deref()?;
    if host_name.is_empty() || user_name.is_empty() {
        return None;
    }
    let mut tag = SurrogateTextBuilder::with_capacity(host_name.point_count() + user_name.len() + 1);
    tag.push_view(host_name);
    tag.push_char('$');
    tag.push_str(user_name);
    Some(tag.finish())
}

impl Evidence {
    fn unreadable(&mut self, path: &Path) -> bool {
        let unreadable = grade(path) == Grade::Unverified;
        if unreadable {
            self.unread.push(path.to_path_buf());
        }
        unreadable
    }

    fn present(&mut self, path: &Path, question: fn(&Path) -> std::io::Result<bool>) -> bool {
        if self.unreadable(path) {
            return false;
        }
        question(path).unwrap_or_else(|_| {
            self.unread.push(path.to_path_buf());
            false
        })
    }

    fn first_child_named(&mut self, folder: &Path, prefix: &SurrogateText, windows: bool) -> Option<PathBuf> {
        match grade(folder) {
            Grade::Unverified => self.unread.push(folder.to_path_buf()),
            Grade::Absent => {}
            Grade::Readable => match names_in(folder) {
                Ok(names) => {
                    let mut named: Vec<(Vec<u32>, SurrogateText, OsString)> = names
                        .into_iter()
                        .map(|name| {
                            let text = path_text(Path::new(&name));
                            let order = if windows { text.view().lowercase().code_points() } else { text.code_points() };
                            (order, text, name)
                        })
                        .collect();
                    named.sort_by(|first, second| first.0.cmp(&second.0));
                    return named.into_iter().find(|(_, text, _)| text.view().starts_with(prefix.view())).map(|(_, _, name)| folder.join(name));
                }
                Err(_) => self.unread.push(folder.to_path_buf()),
            },
        }
        None
    }

    fn sideloaded_python(&mut self, host: &HostFacts) -> Option<PathBuf> {
        let local = variable(host.environment.variables(), "LOCALAPPDATA").filter(|local| !local.is_empty())?;
        let mut parents = vec![PathBuf::from(local)];
        for _depth in 0..3 {
            for parent in &parents {
                let candidate = parent.join(SIDELOADED_PYTHON);
                if !saw_platform::files::presence::entry_exists(&candidate).unwrap_or(false) || self.unreadable(&candidate) {
                    continue;
                }
                match names_in(&candidate) {
                    Ok(names) if is_folder(&candidate).unwrap_or(false) => {
                        let lowered: Vec<String> = names.iter().map(|name| name.to_string_lossy().to_lowercase()).collect();
                        if lowered.iter().any(|name| SIDELOADED_FILES.contains(&name.as_str())) {
                            return Some(candidate);
                        }
                    }
                    Ok(_) => {}
                    Err(_) if !is_folder(&candidate).unwrap_or(false) => {}
                    Err(_) => self.unread.push(candidate),
                }
            }
            parents = parents.iter().flat_map(|parent| folders_in(parent)).collect();
        }
        None
    }

    fn staged_secret_scanner(&mut self, folders: &[PathBuf]) -> Option<PathBuf> {
        for folder in folders {
            for name in SECRET_SCANNER_NAMES {
                let path = folder.join(name);
                if self.present(&path, is_regular_file) {
                    return Some(path);
                }
            }
        }
        None
    }
}
