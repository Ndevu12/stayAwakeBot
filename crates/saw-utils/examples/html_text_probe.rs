//! Reads text given as JSON lines, and writes each with its HTML character references turned into
//! characters. Used to compare with Python's `html.unescape`.

use std::io::{self, BufRead};

use saw_utils::html_text::unescape;
use serde_json::{Value as Json, json};

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let text: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        println!("{}", json!(unescape(text.as_str().unwrap_or_default())));
    }
}
