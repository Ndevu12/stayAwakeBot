//! Reads the folder a request describes: its files, their text and bytes, its symlinks and what git
//! runs for it.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde_json::Value as Json;

use saw_detect::dependencies::installed::ScanPlace;
use saw_detect::matchers::Target;
use saw_detect::matchers::git_exec_surface::{ExecSurface, GitExecView};
use saw_detect::matchers::git_history::{HistoryNote, HistoryView};
use saw_detect::matchers::symlink::{LinkOnDisk, Links};
use saw_platform::files::LocalDisk;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::git_exec;

/// The folder a request describes.
pub struct Snapshot {
    files: Vec<String>,
    texts: BTreeMap<String, Option<String>>,
    /// Each file's windows, by the code points of its name.
    windows: HashMap<Vec<u32>, Vec<(u64, String)>>,
    bytes: BTreeMap<(String, usize), Vec<u8>>,
    scan_build_outputs: bool,
    links: Links,
    git_exec: Option<(PathBuf, u64, ExecSurface)>,
    disk: LocalDisk,
    pub unread: RefCell<Vec<String>>,
    dependency_advisories: bool,
    external_audit: bool,
    names_one_file: bool,
    /// The folder whose installed packages are read, when the request names one.
    pub installed: Option<ScanPlace>,
    pub deep: bool,
    pub coverage_notes: RefCell<Vec<String>>,
}

impl Target for Snapshot {
    fn files(&self) -> Vec<String> {
        self.files.clone()
    }

    fn read_text(&self, path: &str) -> Option<String> {
        self.texts.get(path).cloned().flatten()
    }

    fn source_windows(&self, path: &str) -> Vec<(u64, String)> {
        self.windows.get(&path.chars().map(u32::from).collect::<Vec<_>>()).cloned().unwrap_or_default()
    }

    fn source_windows_named(&self, path: &SurrogateText) -> Vec<(u64, String)> {
        self.windows.get(&path.code_points()).cloned().unwrap_or_default()
    }

    fn read_bytes(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        self.bytes.get(&(path.to_string(), limit.unwrap_or(0))).cloned()
    }

    fn scan_build_outputs(&self) -> bool {
        self.scan_build_outputs
    }

    fn links(&self) -> Links {
        self.links.clone()
    }

    fn git_exec_surface(&self) -> Option<GitExecView<'_>> {
        let (root, max_file_bytes, surface) = self.git_exec.clone()?;
        Some(GitExecView { root, max_file_bytes, surface, disk: &self.disk })
    }

    fn record_unread(&self, why: String) {
        self.unread.borrow_mut().push(why);
    }

    fn git_history(&self) -> Option<HistoryView<'_>> {
        None
    }

    fn record_history_note(&self, _note: HistoryNote) {}

    fn installed_place(&self) -> Option<&ScanPlace> {
        self.installed.as_ref()
    }

    fn deep_scan(&self) -> bool {
        self.deep
    }

    fn dependency_advisories(&self) -> bool {
        self.dependency_advisories
    }

    fn external_audit(&self) -> bool {
        self.external_audit
    }

    fn names_one_file(&self) -> bool {
        self.names_one_file
    }

    fn root_folder(&self) -> Option<&Path> {
        None
    }

    fn record_coverage_note(&self, note: String) {
        let mut notes = self.coverage_notes.borrow_mut();
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
}

/// Read a list of texts. Takes the JSON value. Returns its texts.
pub fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}

fn links(request: &Json) -> Links {
    let links = &request["links"];
    if links["unresolved"].as_bool() == Some(true) {
        return Links::RootUnresolved;
    }
    if let Some(stored) = links["stored"].as_object() {
        return Links::Stored(stored.iter().map(|(path, raws)| (path.clone(), texts(raws))).collect());
    }
    let on_disk = links["links"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|link| LinkOnDisk {
            path: link[0].as_str().unwrap_or_default().to_string(),
            target: link[1].as_str().unwrap_or_default().to_string(),
            resolved: link[2].as_str().unwrap_or_default().to_string(),
            names_folder: link[3].as_bool() == Some(true),
            name_left_out: link[4].as_bool() == Some(true),
        })
        .collect();
    Links::OnDisk { root: links["root"].as_str().unwrap_or_default().to_string(), runs_from: texts(&links["runs_from"]), links: on_disk }
}

fn windows_of(windows: &Json) -> Vec<(u64, String)> {
    windows.as_array().into_iter().flatten().map(|window| (window[0].as_u64().unwrap_or(0), window[1].as_str().unwrap_or_default().to_string())).collect()
}

/// Read each file's windows: from `windows`, by name, and from `windows_by_code_points`, by the
/// code points of a name that is not UTF-8. Takes the request. Returns them by the code points of
/// each name.
fn windows(request: &Json) -> HashMap<Vec<u32>, Vec<(u64, String)>> {
    let named = request["windows"].as_object().into_iter().flatten().map(|(path, windows)| (path.chars().map(u32::from).collect(), windows_of(windows)));
    let by_code_points = request["windows_by_code_points"].as_array().into_iter().flatten().map(|pair| {
        let points = pair[0].as_array().into_iter().flatten().filter_map(|point| point.as_u64().and_then(|point| u32::try_from(point).ok())).collect();
        (points, windows_of(&pair[1]))
    });
    named.chain(by_code_points).collect()
}

fn bytes(request: &Json) -> BTreeMap<(String, usize), Vec<u8>> {
    let mut bytes = BTreeMap::new();
    for (path, reads) in request["bytes"].as_object().into_iter().flatten() {
        for (limit, hex) in reads.as_object().into_iter().flatten() {
            if let Some(hex) = hex.as_str() {
                let decoded = (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).ok()).collect();
                bytes.insert((path.clone(), limit.parse().unwrap_or(0)), decoded);
            }
        }
    }
    bytes
}

/// Read the folder a request describes. Takes the request. Returns the folder.
pub fn snapshot(request: &Json) -> Snapshot {
    let files = texts(&request["files"]);
    let texts = request["texts"].as_object().into_iter().flatten().map(|(path, text)| (path.clone(), text.as_str().map(String::from))).collect();
    let git = &request["git_exec"];
    let disk = LocalDisk::new(PathBuf::from(git["home"].as_str().unwrap_or("/")));
    let git_exec = git["surface"]
        .is_object()
        .then(|| (PathBuf::from(git["root"].as_str().unwrap_or_default()), git["max_file_bytes"].as_u64().unwrap_or(0), git_exec::surface(&git["surface"])));
    Snapshot {
        files,
        texts,
        windows: windows(request),
        bytes: bytes(request),
        scan_build_outputs: request["scan_build_outputs"].as_bool() == Some(true),
        links: links(request),
        git_exec,
        disk,
        unread: RefCell::new(Vec::new()),
        dependency_advisories: request["options"]["dependency_advisories"].as_bool() == Some(true),
        external_audit: request["options"]["external_audit"].as_bool() == Some(true),
        names_one_file: request["options"]["names_one_file"].as_bool() == Some(true),
        installed: None,
        deep: request["options"]["deep"].as_bool() == Some(true),
        coverage_notes: RefCell::new(self::texts(&request["coverage_notes"])),
    }
}
