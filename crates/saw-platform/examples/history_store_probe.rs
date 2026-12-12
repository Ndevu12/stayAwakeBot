//! Read history-store questions as JSON lines and print how `saw-platform` answers each: what keeps a
//! repository's history reachable, what its history stores at every path, its symlink targets and
//! its Git LFS pointers and objects. Used to compare with `main`.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::programs::git::history_tips::{history_tips, refs_containing};
use saw_platform::programs::git::lfs::{NamedObject, checked_out_object, local_object, named_object, only_a_pointer, store_of};
use saw_platform::programs::git::object_batch::batch_objects;
use saw_platform::programs::git::own_view::OwnView;
use saw_platform::programs::git::stored::{
    holds_its_objects, link_targets, reachable_blobs, stored_as_links, stored_entries, stored_link_targets, versions_by_path,
};
use saw_platform::programs::git::{Folders, Git, Pass};
use serde_json::{Value, json};

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap_or_default()).collect()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn object(named: Option<NamedObject>) -> Value {
    named.map_or(Value::Null, |(oid, size)| json!([oid, size]))
}

fn path_or_null(path: Option<PathBuf>) -> Value {
    path.map_or(Value::Null, |path| json!(path.display().to_string()))
}

fn answer(case: &Value, view: &OwnView) -> Value {
    let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
    let limit = case["limit"].as_u64().map_or(200_000, |limit| limit as usize);
    let offline = case["offline"].as_bool().unwrap_or(true);
    match text("op").as_str() {
        "history_tips" => json!(history_tips(view)),
        "refs_containing" => json!(refs_containing(view, &text("commit"))),
        "holds_its_objects" => json!(holds_its_objects(view)),
        "stored_entries" => {
            let (entries, complete) = stored_entries(view, limit, offline);
            let written: Vec<Value> =
                entries.iter().map(|(path, versions)| json!([path, versions.iter().map(|(sha, kind)| json!([sha, kind.bits()])).collect::<Vec<_>>()])).collect();
            json!([written, complete])
        }
        "stored_as_links" => json!(stored_as_links(view, limit, offline)),
        "stored_link_targets" => json!(stored_link_targets(view, limit, offline)),
        "reachable_blobs" => json!(reachable_blobs(view, limit, offline)),
        "versions_by_path" => json!(versions_by_path(view, limit, offline)),
        "link_targets" => {
            let oids: Vec<String> = case["oids"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect();
            let (text_of, complete) = link_targets(view, &oids);
            json!([text_of.into_iter().collect::<Vec<_>>(), complete])
        }
        "store_of" => path_or_null(store_of(view)),
        "local_object" => path_or_null(local_object(Path::new(&text("store")), &bytes_of(&text("data")))),
        "pointer" => {
            let data = bytes_of(&text("data"));
            json!([only_a_pointer(&data), object(checked_out_object(&data)), object(named_object(&data))])
        }
        "batch_objects" => {
            let framed: Vec<Value> = batch_objects(&bytes_of(&text("data"))).into_iter().map(|(id, kind, body, whole)| json!([id, kind, hex_of(&body), whole])).collect();
            json!(framed)
        }
        other => json!({"error": format!("unknown op {other}")}),
    }
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    let inherited = Environment::from_process().variables().clone();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let folder = |key: &str| PathBuf::from(case[key].as_str().unwrap_or_default());
        let git = Git::new(Folders { empty_hooks: folder("hooks"), neutral: folder("neutral") }, inherited.clone());
        let pass = Pass::default();
        let repo = folder("repo");
        let within = case["pass"].as_bool() == Some(true);
        let view = OwnView::new(&git, within.then_some(&pass), &repo);
        writeln!(out, "{}", answer(&case, &view)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
