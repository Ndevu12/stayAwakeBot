//! Answers requests read one per line in JSON, `[operation, path, other path]` with each path as
//! its code points, by the Windows path rules: each answer is a JSON value on its own line.

use std::io::{self, BufRead, BufWriter, Write};

use serde_json::{Value as Json, json};

use saw_utils::windows_paths::{PureWindowsPath, common_path, folder_part, has_extension, is_absolute, join, lowered, normalised, split_root};

/// Read a path's code points from the request. Takes the request and where the path is. Returns
/// its code points.
fn path_at(request: &[Json], at: usize) -> Vec<u32> {
    request.get(at).and_then(Json::as_array).map(|points| points.iter().filter_map(Json::as_u64).map(|point| point as u32).collect()).unwrap_or_default()
}

/// Answer one request. Takes it. Returns the answer.
fn answer(request: &[Json]) -> Json {
    let (path, other) = (path_at(request, 1), path_at(request, 2));
    match request.first().and_then(Json::as_str).unwrap_or_default() {
        "split_root" => {
            let split = split_root(&path);
            json!([split.drive, split.root, split.tail])
        }
        "is_absolute" => json!(is_absolute(&path)),
        "join" => json!(join(&path, &other)),
        "normalised" => json!(normalised(&path)),
        "has_extension" => json!(has_extension(&path)),
        "folder_part" => json!(folder_part(&path)),
        "common_path" => json!(common_path(&path, &other)),
        "lowered" => json!(lowered(&path)),
        "pure" => {
            let pure = PureWindowsPath::new(&path);
            json!({"parts": pure.parts(), "text": pure.text(), "posix_text": pure.posix_text(), "parent": pure.parent().text()})
        }
        "relative_to" => json!(PureWindowsPath::new(&path).relative_to(&PureWindowsPath::new(&other)).map(|rest| rest.text())),
        unknown => panic!("no operation is named {unknown}"),
    }
}

fn main() {
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.expect("the request is not text");
        let request: Vec<Json> = serde_json::from_str(&line).expect("the request is not a JSON list");
        writeln!(out, "{}", answer(&request)).expect("the answer cannot be written");
    }
}
