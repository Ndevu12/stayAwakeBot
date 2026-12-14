//! Reads property lists given as JSON lines, XML in a string and a binary one in `{"binary": hex}`,
//! and writes each value as Python's `repr` writes it, or null when it is refused. Used to compare
//! with `plistlib`.

use std::io::{self, BufRead};

use saw_utils::plist::{is_binary_plist, read_binary_plist, read_xml_plist};
use serde_json::{Value as Json, json};

/// Read the bytes a hex text spells. Takes the text. Returns them.
fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes().chunks(2).filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect()
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let read = match request.get("binary").and_then(Json::as_str) {
            Some(hex) => Some(hex_bytes(hex)).filter(|raw| is_binary_plist(raw)).and_then(|raw| read_binary_plist(&raw).ok()),
            None => read_xml_plist(request.as_str().unwrap_or_default()).ok(),
        };
        println!("{}", json!(read.map(|value| value.repr_text())));
    }
}
