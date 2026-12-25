//! Answers names read one per line in JSON: the code point the name names, and the code point
//! `\N{name}` decodes to, each null when there is none.

use std::io::{self, BufRead, BufWriter, Write};

use serde_json::{Value as Json, json};

use saw_utils::encodings::character_names::named;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::unicode_escape::decode;

/// Write the one code point of a text. Takes the text. Returns the code point, or null when the text
/// is not one code point.
fn single(text: &SurrogateText) -> Json {
    match text.code_points()[..] {
        [point] => json!(point),
        _ => Json::Null,
    }
}

fn main() {
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.expect("the request is not text");
        let name: String = serde_json::from_str(&line).expect("the request is not a JSON string");
        let found = named(&name).map_or(Json::Null, |ch| json!(u32::from(ch)));
        let decoded = decode(&format!("\\N{{{name}}}")).map_or(Json::Null, |text| single(&text));
        writeln!(out, "{}", json!([found, decoded])).expect("the answer cannot be written");
    }
}
