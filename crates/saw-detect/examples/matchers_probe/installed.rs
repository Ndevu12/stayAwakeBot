//! Reads the installed trees under a folder a request names, and answers with what each tree read.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use saw_detect::dependencies::installed::layout::{InstalledDirName, in_dependency_cache, installed_trees, linked_outside, outside_package_links, package_dirs};
use saw_detect::dependencies::installed::{InstalledError, InstalledPackage, InstalledTree, NpmInstalledTree, PythonInstalledTree, RecordOpener, ScanPlace, every_installed_tree};
use saw_platform::files::{Follow, open_regular, path_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Write text as the probe answers it. Takes the text. Returns a JSON string, or its code points
/// when it holds a lone surrogate.
pub fn text(value: &SurrogateText) -> Json {
    match value {
        SurrogateText::Text(text) => Json::String(text.clone()),
        SurrogateText::CodePoints(points) => json!({"code_points": points}),
    }
}

fn path(value: &Path) -> Json {
    text(&path_text(value))
}

fn error_name(error: &InstalledError) -> &'static str {
    match error {
        InstalledError::Manifest { .. } => "RecursionError",
        InstalledError::Record { .. } => "csv.Error",
        InstalledError::NulInName { .. } | InstalledError::NotUnderRoot { .. } => "ValueError",
        InstalledError::EntryKind { .. } | InstalledError::WorkingFolder(_) => "OSError",
    }
}

fn package(found: &InstalledPackage, tree: &dyn InstalledTree) -> Json {
    let hooks = found.hooks.as_ref().map(|hooks| Json::Array(hooks.iter().map(|(key, command)| json!([key, text(command)])).collect()));
    json!({
        "ecosystem": found.ecosystem, "name": text(&found.name), "version": found.version.as_ref().map(text), "path": text(&found.path),
        "hooks": hooks, "entries": found.entries.iter().map(text).collect::<Vec<_>>(), "install_folder": text(&tree.install_folder(&found.path)),
    })
}

fn sources(tree: &dyn InstalledTree, place: &ScanPlace, found: &InstalledPackage, stop_after: Option<usize>) -> Json {
    let mut truncated = false;
    let files: Vec<Json> = tree.source_files(place, found, &mut truncated).take(stop_after.unwrap_or(usize::MAX)).map(|file| text(&file)).collect();
    json!({"files": files, "truncated": truncated})
}

fn tree_answer(tree: &dyn InstalledTree, place: &ScanPlace, request: &Json) -> Json {
    let deep = request["deep"].as_bool() == Some(true);
    let stop_after = request["stop_after"].as_u64().map(|count| count as usize);
    let installations = match tree.installations(place) {
        Ok(installations) => Json::Array(
            installations
                .iter()
                .map(|installation| {
                    let packages: Vec<Json> = installation.packages.iter().map(|found| package(found, tree)).collect();
                    let swept: Vec<Json> = if deep { installation.packages.iter().map(|found| sources(tree, place, found, stop_after)).collect() } else { Vec::new() };
                    json!({"owner": installation.owner.as_deref().map(path), "folder": installation.folder.as_ref().map(text), "packages": packages, "sources": swept})
                })
                .collect(),
        ),
        Err(error) => json!({"error": error_name(&error)}),
    };
    let tampered = match tree.tampered(place) {
        Ok(files) => Json::Array(files.iter().map(|file| json!([file.ecosystem, text(&file.package), text(&file.path), file.detail])).collect()),
        Err(error) => json!({"error": error_name(&error)}),
    };
    json!({"ecosystem": tree.ecosystem(), "ghost_reconcilable": tree.ghost_reconcilable(), "installations": installations, "tampered": tampered})
}

fn stand_in_normalize(name: &str) -> String {
    format!("normalized({name})")
}

/// A file's bytes, read until a set place where every read after fails.
struct FailingReader {
    bytes: Vec<u8>,
    at: usize,
    fails_at: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.fails_at {
            return Err(io::Error::other("read failed"));
        }
        let count = buffer.len().min(self.fails_at - self.at).min(self.bytes.len() - self.at);
        buffer[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

/// Open RECORD files as main's patched open does: a named file fails every read past its set
/// place, any other opens as usual. Takes each named file's place. Returns the opener.
fn failing_opener(fails_at: BTreeMap<String, usize>) -> RecordOpener {
    Box::new(move |path: &Path| {
        let (file, _) = open_regular(path, Follow::Links, None).ok()?;
        match path.to_str().and_then(|name| fails_at.get(name)) {
            Some(&fails_at) => std::fs::read(path).ok().map(|bytes| Box::new(FailingReader { bytes, at: 0, fails_at }) as Box<dyn Read>),
            None => Some(Box::new(file) as Box<dyn Read>),
        }
    })
}

/// Answer a request to read the installed trees. Takes the request: the root, the folder the scan
/// walks, the folder names left out and whether source files are listed. Returns each tree's answer.
pub fn installed_answer(request: &Json) -> Json {
    let root = PathBuf::from(request["root"].as_str().unwrap_or_default());
    let scan_root = PathBuf::from(request["scan_root"].as_str().unwrap_or_default());
    let exclude: BTreeSet<String> = request["exclude_dirs"].as_array().into_iter().flatten().filter_map(|name| name.as_str().map(String::from)).collect();
    let place = ScanPlace::new(root, scan_root, exclude);
    let limits = &request["hash_limits"];
    let fails_at: BTreeMap<String, usize> =
        request["failing_reads"].as_object().into_iter().flatten().filter_map(|(name, place)| Some((name.clone(), place.as_u64()? as usize))).collect();
    let trees: Vec<Box<dyn InstalledTree>> = if limits.is_null() && fails_at.is_empty() {
        every_installed_tree(Box::new(stand_in_normalize))
    } else {
        let mut python = PythonInstalledTree::new(Box::new(stand_in_normalize)).with_record_opener(failing_opener(fails_at));
        if let (Some(largest), Some(most)) = (limits[0].as_u64(), limits[1].as_u64()) {
            python = python.with_hash_limits(largest, most);
        }
        vec![Box::new(NpmInstalledTree), Box::new(python)]
    };
    Json::Array(trees.iter().map(|tree| tree_answer(tree.as_ref(), &place, request)).collect())
}

/// Answer a request about where npm installs: the trees under a folder, what each links to outside
/// it and the package folders in each. Takes the request. Returns the answer.
pub fn layout_answer(request: &Json) -> Json {
    let root = PathBuf::from(request["root"].as_str().unwrap_or_default());
    let mut unreadable = Vec::new();
    let trees = installed_trees(&root, Some(&mut unreadable), InstalledDirName::InAnyCase);
    let each: Vec<Json> = trees
        .iter()
        .map(|tree| {
            json!({
                "tree": path(tree), "linked_outside": linked_outside(tree, &root).as_deref().map(path),
                "outside_links": outside_package_links(tree, &root).iter().map(|link| path(link)).collect::<Vec<_>>(),
                "package_dirs": package_dirs(tree, 0).iter().map(|folder| path(folder)).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({"trees": each, "unreadable": unreadable.iter().map(|folder| path(folder)).collect::<Vec<_>>()})
}

/// Answer whether paths lie in a package cache. Takes the request: the paths, the cache variable
/// and the home folder. Returns one answer for each path.
pub fn dependency_cache_answer(request: &Json) -> Json {
    let pub_cache = request["pub_cache"].as_str().map(OsString::from);
    let variable = move |name: &str| if name == "PUB_CACHE" { pub_cache.clone() } else { None };
    let home = request["home"].as_str().map(PathBuf::from);
    let paths = request["paths"].as_array().cloned().unwrap_or_default();
    Json::Array(paths.iter().map(|resolved| Json::Bool(in_dependency_cache(Path::new(resolved.as_str().unwrap_or_default()), &variable, home.as_deref()))).collect())
}
