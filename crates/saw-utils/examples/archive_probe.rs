//! Answers requests read one per line in JSON: opens the archive file a request names, reads every
//! entry in directory order, and writes each name with its bytes in hex, or the refusal's name.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};

use serde_json::{Value as Json, json};

use saw_utils::archive::{Archive, ArchiveError};

/// Read every entry of an archive. Takes the archive. Returns each name with its bytes in hex.
fn read_entries(archive: &mut Archive<BufReader<File>>) -> Result<Vec<Json>, ArchiveError> {
    let names: Vec<String> = archive.entries().iter().map(|entry| entry.name().to_string()).collect();
    let mut answered = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        let mut data = Vec::new();
        archive.open_entry(index)?.read_to_end(&mut data).map_err(|error| {
            ArchiveError::carried_by(&error).unwrap_or(ArchiveError::SourceUnreadable(error.kind()))
        })?;
        let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
        answered.push(json!([name, hex]));
    }
    Ok(answered)
}

/// Answer one request. Takes it. Returns the entries or the refusal.
fn answer(request: &Json) -> Json {
    let Ok(file) = File::open(request["path"].as_str().unwrap_or_default()) else {
        return json!({"error": "the probe could not open the file"});
    };
    let read = Archive::open(BufReader::new(file)).and_then(|mut archive| read_entries(&mut archive));
    match read {
        Ok(entries) => json!({"entries": entries}),
        Err(refusal) => json!({"error": format!("{refusal:?}")}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let request: Json = serde_json::from_str(&line.expect("a request line")).expect("a JSON request");
        writeln!(out, "{}", answer(&request)).expect("the answer is written");
    }
}
