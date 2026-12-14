//! Reads the folder a request on standard input names and prints each read's answer as JSON. Used
//! to compare the engine's folder reading with main's. A name that is not UTF-8 is written, and read,
//! as `{"bytes": hex}`.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use serde_json::{Value as Json, json};

use saw_detect::matchers::FilePath;
use saw_engine::examiner::folder::Folder;
use saw_engine::policy::ScanOptions;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

fn main() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
    let request: Json = serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let options = ScanOptions {
        exclude_dirs: texts(&request["exclude_dirs"]).into_iter().collect::<BTreeSet<_>>(),
        keep_dirs: BTreeSet::new(),
        max_file_bytes: request["max_file_bytes"].as_i64().ok_or("max_file_bytes")?,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        dependency_advisories: false,
        external_audit: false,
    };
    let root = PathBuf::from(request["root"].as_str().ok_or("root")?);
    let within = request["within"].as_str().map(PathBuf::from);
    let whole = Folder::new(root, "folder".into(), within, &options);
    let folder = match request["include_only"].as_array() {
        Some(names) => whole.narrowed_to(names.iter().map(exact_name).collect()),
        None => whole,
    };
    let files = folder.files();
    let reads: Vec<Json> = request["reads"].as_array().into_iter().flatten().map(|read| answer(&folder, read)).collect();
    let gaps = folder.gaps();
    let answer = json!({
        "files": names_json(&files),
        "reads": reads,
        "read_errors": gaps.read_errors(),
        "coverage_notes": gaps.coverage_notes(),
        "pruned": gaps.left_out(),
    });
    println!("{answer}");
    Ok(())
}

fn answer(folder: &Folder, read: &Json) -> Json {
    let name = &FilePath::new(exact_name(&read[1]));
    match read[0].as_str() {
        Some("bytes") => {
            let limit = read[2].as_u64().and_then(|limit| usize::try_from(limit).ok());
            folder.read_bytes(name, limit).map_or(Json::Null, |bytes| Json::String(hex(&bytes)))
        }
        Some("text") => folder.read_text(name).map_or(Json::Null, Json::String),
        Some("windows") => json!(folder.source_windows(name)),
        Some("unnarrowed") => names_json(&folder.unnarrowed().files()),
        _ => Json::Null,
    }
}

/// Read a narrowed name: text, or `{"bytes": hex}` for a name that is not UTF-8.
fn exact_name(name: &Json) -> SurrogateText {
    match name["bytes"].as_str() {
        Some(hex) => decoded(&(0..hex.len()).step_by(2).filter_map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect::<Vec<u8>>()),
        None => SurrogateText::from(name.as_str().unwrap_or_default()),
    }
}

/// Write names: text, or `{"bytes": hex}` for a name that is not UTF-8.
fn names_json(names: &[FilePath]) -> Json {
    let written = names.iter().map(|name| match name.exact().as_str() {
        Some(text) => json!(text),
        None => json!({"bytes": hex(&encoded(name.exact()).unwrap_or_default())}),
    });
    Json::Array(written.collect())
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
