//! Where installed applications keep their own JavaScript: the folders they are installed under,
//! and the trees found there to read.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::files::glob_under_noting_named_unlistable;
use saw_platform::files::presence::canonical_id;

use crate::host::app_data::user_data_folders;

/// How many folders down a data folder is read.
pub const MAX_DATA_DIRECTORY_DEPTH: usize = 7;

const BUNDLE_LEAVES: [&str; 4] =
    ["resources/app", "resources/app.asar.unpacked", "Contents/Resources/app", "Contents/Resources/app.asar.unpacked"];
const ARCHIVE_LEAVES: [&str; 2] = ["resources/app.asar", "Contents/Resources/app.asar"];
const BUNDLE_WILDCARD_DEPTHS: [&str; 4] = ["", "*/", "*/*/", "*/*/*/"];
const FLATPAK_LEAVES: [&str; 2] = ["*/*/*/*/files/resources/app", "*/*/*/*/files/*/resources/app"];
const SNAP_LEAVES: [&str; 2] = ["*/current/resources/app", "*/current/usr/lib/*/resources/app"];
const APPIMAGE_LEAVES: [&str; 2] = ["*/squashfs-root/resources/app", "squashfs-root/resources/app"];
const WINDOWS_BUNDLE_VARIABLES: [&str; 4] = ["LOCALAPPDATA", "PROGRAMFILES", "PROGRAMW6432", "APPDATA"];
const EDITOR_EXTENSION_FOLDERS: [&str; 8] = [
    ".vscode/extensions",
    ".vscode-insiders/extensions",
    ".vscode-oss/extensions",
    ".vscode-server/extensions",
    ".cursor/extensions",
    ".cursor-server/extensions",
    ".windsurf/extensions",
    ".windsurf-server/extensions",
];

/// The folders applications are installed under, and where they keep data, on one host.
#[derive(Debug, Clone, Default)]
pub struct BundleBases {
    /// Folders an application bundle sits in, up to three folders down.
    pub bundles: Vec<PathBuf>,
    /// Folders whose packaging puts the bundle deeper, each with the patterns that reach it.
    pub packaged: Vec<(PathBuf, Vec<String>)>,
    /// Folders an application keeps a per-version copy of its own modules in, outside its bundle.
    pub data: Vec<PathBuf>,
    /// npm's own package folders, one in each folder global packages are installed in, each read whole.
    pub npm_clients: Vec<PathBuf>,
    /// Folders an editor loads its extensions from, each extension read whole.
    pub extensions: Vec<PathBuf>,
}

impl BundleBases {
    /// Name the folders this platform installs applications under. Takes the environment. Returns
    /// them.
    pub fn of_this_host(env: &Environment) -> BundleBases {
        let home = env.home();
        if cfg!(target_os = "macos") {
            return BundleBases {
                bundles: vec![PathBuf::from("/Applications"), home.join("Applications")],
                packaged: Vec::new(),
                data: user_data_folders(env),
                npm_clients: Vec::new(),
                extensions: editor_extension_folders(&home),
            };
        }
        if cfg!(windows) {
            return BundleBases {
                bundles: WINDOWS_BUNDLE_VARIABLES.iter().filter_map(|name| env.untrimmed_path(name)).collect(),
                packaged: Vec::new(),
                data: user_data_folders(env),
                npm_clients: Vec::new(),
                extensions: editor_extension_folders(&home),
            };
        }
        let leaves = |patterns: &[&str]| patterns.iter().map(|pattern| pattern.to_string()).collect::<Vec<_>>();
        let mut bundles: Vec<PathBuf> = ["/opt", "/usr/lib", "/usr/share", "/usr/local/lib"].map(PathBuf::from).into();
        bundles.extend([home.join(".local").join("share"), home.join("opt")]);
        BundleBases {
            bundles,
            packaged: vec![
                (PathBuf::from("/var/lib/flatpak/app"), leaves(&FLATPAK_LEAVES)),
                (home.join(".local").join("share").join("flatpak").join("app"), leaves(&FLATPAK_LEAVES)),
                (PathBuf::from("/snap"), leaves(&SNAP_LEAVES)),
                (home.join("Applications"), leaves(&APPIMAGE_LEAVES)),
                (home.join("Apps"), leaves(&APPIMAGE_LEAVES)),
            ],
            data: user_data_folders(env),
            npm_clients: Vec::new(),
            extensions: editor_extension_folders(&home),
        }
    }
}

/// Name the folders editors load extensions from under a home folder.
fn editor_extension_folders(home: &Path) -> Vec<PathBuf> {
    EDITOR_EXTENSION_FOLDERS.iter().map(|folder| home.join(folder)).collect()
}

/// One tree to read, and what is known about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsRoot {
    pub path: PathBuf,
    /// How many folders down it is read, none for the whole tree.
    pub max_depth: Option<usize>,
    /// Whether it is an application's own bundle, not a data folder.
    pub is_a_bundle: bool,
    /// Whether it is npm's own client, not an application.
    pub is_npm_client: bool,
}

/// Find each tree of an installed application's own JavaScript once, none inside another, a data
/// folder read to a depth and every other tree whole, and name each folder that cannot be listed.
pub fn app_bundle_js_roots(bases: &BundleBases, unlistable: &mut Vec<PathBuf>) -> Vec<JsRoot> {
    let bundle_patterns: Vec<String> =
        BUNDLE_WILDCARD_DEPTHS.iter().flat_map(|depth| BUNDLE_LEAVES.iter().map(move |leaf| format!("{depth}{leaf}"))).collect();
    let mut candidates: Vec<(&Path, &[String], Option<usize>, bool)> = Vec::new();
    candidates.extend(bases.bundles.iter().map(|base| (base.as_path(), bundle_patterns.as_slice(), None, true)));
    candidates.extend(bases.packaged.iter().map(|(base, patterns)| (base.as_path(), patterns.as_slice(), None, true)));
    let everything = ["*".to_string()];
    candidates.extend(bases.data.iter().map(|base| (base.as_path(), everything.as_slice(), Some(MAX_DATA_DIRECTORY_DEPTH), false)));
    candidates.extend(bases.extensions.iter().map(|base| (base.as_path(), everything.as_slice(), None, false)));
    let mut roots: Vec<JsRoot> = Vec::new();
    let mut seen = HashSet::new();
    for client in &bases.npm_clients {
        if exists_but_cannot_be_listed(client) {
            unlistable.push(client.clone());
        } else if client.is_dir() && seen.insert(canonical_id(client)) {
            roots.push(JsRoot { path: client.clone(), max_depth: None, is_a_bundle: true, is_npm_client: true });
        }
    }
    for (base, patterns, max_depth, is_a_bundle) in candidates {
        if exists_but_cannot_be_listed(base) {
            unlistable.push(base.to_path_buf());
            continue;
        }
        for pattern in patterns {
            let mut matches = glob_under_noting_named_unlistable(base, pattern, unlistable);
            sort_name_by_name(&mut matches);
            for found in matches {
                if !found.is_dir() {
                    continue;
                }
                let identity = canonical_id(&found);
                if !seen.contains(&identity) && !roots.iter().any(|root| found.starts_with(&root.path)) {
                    seen.insert(identity);
                    roots.push(JsRoot { path: found, max_depth, is_a_bundle, is_npm_client: false });
                }
            }
        }
    }
    roots
}

/// Find each packed application archive under the folders applications are installed under, each
/// once, and name each folder on the way that is there but cannot be listed.
pub fn packed_archives(bases: &BundleBases, unlistable: &mut Vec<PathBuf>) -> Vec<PathBuf> {
    let bundle_patterns: Vec<String> =
        BUNDLE_WILDCARD_DEPTHS.iter().flat_map(|depth| ARCHIVE_LEAVES.iter().map(move |leaf| format!("{depth}{leaf}"))).collect();
    let packaged = bases.packaged.iter().map(|(base, patterns)| {
        (base, patterns.iter().filter(|pattern| pattern.ends_with("resources/app")).map(|pattern| format!("{pattern}.asar")).collect::<Vec<_>>())
    });
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (base, patterns) in bases.bundles.iter().map(|base| (base, bundle_patterns.clone())).chain(packaged) {
        for pattern in &patterns {
            let mut matches = glob_under_noting_named_unlistable(base, pattern, unlistable);
            sort_name_by_name(&mut matches);
            found.extend(matches.into_iter().filter(|archive| archive.is_file() && seen.insert(canonical_id(archive))));
        }
    }
    found
}

/// Tell whether a folder is there but will not open: one that is not there is no hole. Takes the
/// folder. Returns the answer.
fn exists_but_cannot_be_listed(base: &Path) -> bool {
    match fs::read_dir(base) {
        Ok(mut entries) => matches!(entries.next(), Some(Err(_))),
        Err(error) => !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory),
    }
}

/// Sort paths name by name, case folded on Windows.
fn sort_name_by_name(paths: &mut [PathBuf]) {
    if cfg!(windows) {
        paths.sort_by_cached_key(|path| {
            path.components().map(|part| part.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>()
        });
    } else {
        paths.sort();
    }
}
