//! Read one prepared host as JSON and print what the host artifacts check finds there, or the
//! global module folders it looks in. Used to compare with `main`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use saw_domains::host::host_artifacts::{ArtifactJudges, FolderScan, HostFacts, check_host_artifacts, global_folders};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_escape::decoded;
use serde_json::{Value, json};

/// The answers the comparison prepares on disk: a control is a sibling `<name>.controlled` file, a
/// kit is a `kit-manifest` file, a folder's scan verdict is its `scan.json`.
struct PreparedJudges;

impl PreparedJudges {
    fn beside(location: &Path, mark: &str) -> io::Result<Vec<PathBuf>> {
        let prefix = format!("{}{mark}", location.file_name().unwrap_or_default().to_string_lossy());
        let parent = location.parent().unwrap_or(Path::new("/"));
        let entries = match fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut found: Vec<PathBuf> = entries.filter_map(Result::ok).filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix)).map(|entry| parent.join(entry.file_name())).collect();
        found.sort();
        Ok(found)
    }
}

impl ArtifactJudges for PreparedJudges {
    fn held_by_us(&self, location: &Path) -> bool {
        PathBuf::from(format!("{}.controlled", location.display())).exists()
    }

    fn holds_a_kit(&self, folder: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(folder) {
            Ok(found) if found.is_dir() => {}
            _ => return Ok(false),
        }
        if folder.join("kit-unreadable").exists() {
            return Err(io::Error::other("unreadable kit"));
        }
        Ok(folder.join("kit-manifest").is_file())
    }

    fn held_aside(&self, location: &Path) -> io::Result<Vec<PathBuf>> {
        Self::beside(location, ".saw-held-")
    }

    fn being_removed(&self, location: &Path) -> io::Result<Vec<PathBuf>> {
        Self::beside(location, ".saw-removing-")
    }

    fn scan_folder(&self, folder: &Path) -> Result<FolderScan, String> {
        let Ok(text) = fs::read_to_string(folder.join("scan.json")) else {
            return Ok(FolderScan { files: 1, scanned_clean: true, ..FolderScan::default() });
        };
        let verdict: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        if let Some(raised) = verdict["raises"].as_str() {
            return Err(raised.to_string());
        }
        let texts = |name: &str| verdict[name].as_array().map(|items| items.iter().filter_map(|item| item.as_str().map(String::from)).collect()).unwrap_or_default();
        Ok(FolderScan {
            files: verdict["files"].as_u64().unwrap_or(0) as usize,
            markers: texts("markers"),
            scanned_clean: verdict["scanned_clean"].as_bool().unwrap_or(false),
            too_large: verdict["too_large"].as_bool().unwrap_or(false),
            partial: verdict["partial"].as_bool().unwrap_or(false),
            unread: texts("unread"),
        })
    }
}

fn bytes_of_hex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).ok()).collect()
}

fn main() {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).expect("the case is read");
    let case: Value = serde_json::from_str(&text).expect("the case is JSON");
    let path = |name: &str| PathBuf::from(case[name].as_str().unwrap_or_default());
    let named = |name: &str| case[name].as_str().map(String::from);
    let variables: BTreeMap<String, String> = case["environment"].as_object().map(|entries| entries.iter().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default();
    let host = HostFacts {
        home: path("home"),
        environment: Environment::from_variables(variables),
        temp_folder: path("temp_folder"),
        working_folder: path("working_folder"),
        host_name: case["host_name_bytes"].as_str().map(|hex| decoded(&bytes_of_hex(hex))),
        user_name: named("user_name"),
        windows: case["windows"].as_bool().unwrap_or(false),
    };
    let answer = if case["action"] == "global_folders" {
        json!(global_folders(&host).iter().map(|folder| folder.display().to_string()).collect::<Vec<_>>())
    } else {
        let found = check_host_artifacts(&host, &PreparedJudges, case["verify"].as_bool().unwrap_or(false));
        json!(found.iter().map(|each| json!({"id": each.id, "severity": each.severity, "title": each.title, "detail": each.detail, "remediation": each.remediation})).collect::<Vec<_>>())
    };
    println!("{answer}");
}
