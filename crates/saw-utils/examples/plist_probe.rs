//! Reads XML property lists given as JSON lines, and writes each value as Python's `repr` writes
//! it, or null when it is refused. Used to compare with `plistlib`.

use std::io::{self, BufRead};

use saw_utils::plist::read_xml_plist;
use serde_json::{Value as Json, json};

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let text: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let read = read_xml_plist(text.as_str().unwrap_or_default());
        println!("{}", json!(read.ok().map(|value| value.repr_text())));
    }
}
