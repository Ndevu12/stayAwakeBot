//! Answers requests read one per line in JSON: reads the text a request carries in code points or in
//! a JSON document of one string, and writes its words for a command line and for a shell line, its
//! quoted form and its decoded backslash escapes, every text in code points.

use std::io::{self, BufRead, BufWriter, Write};

use serde_json::{Value as Json, json};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::unicode_escape::decode;
use saw_utils::json::reading::loads;
use saw_utils::shell_words::{Splitting, quote, split};

/// Write a text as its code points. Takes the text. Returns the list.
fn points(text: &SurrogateText) -> Json {
    json!(text.code_points())
}

/// Write how a text splits. Takes the text and how it is split. Returns the words, or the error.
fn words(text: &SurrogateText, how: Splitting) -> Json {
    match split(text.view(), how) {
        Ok(words) => Json::Array(words.iter().map(points).collect()),
        Err(error) => json!({"error": format!("{error:?}")}),
    }
}

/// Read the text a request carries. Takes the request. Returns the text, or None when the request
/// carries none.
fn text_of(request: &Json) -> Option<SurrogateText> {
    if let Some(document) = request["json"].as_str() {
        return loads(document).ok()?.to_surrogate_text();
    }
    let read: Option<Vec<u32>> = request["points"].as_array()?.iter().map(|point| point.as_u64().and_then(|point| u32::try_from(point).ok())).collect();
    Some(SurrogateText::from_code_points(read?))
}

/// Answer one request. Takes the request. Returns the answers.
fn answer(request: &Json) -> Json {
    let Some(text) = text_of(request) else { return json!({"error": "no text"}) };
    let decoded = match decode(text.view()) {
        Ok(decoded) => points(&decoded),
        Err(error) => json!({"error": format!("{error:?}")}),
    };
    json!({
        "text": points(&text),
        "split": words(&text, Splitting { operators: false, comments: false }),
        "shell": words(&text, Splitting { operators: true, comments: true }),
        "quote": points(&quote(text.view())),
        "decode": decoded,
    })
}

fn main() {
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.expect("the request is not text");
        let request: Json = serde_json::from_str(&line).expect("the request is not JSON");
        writeln!(out, "{}", answer(&request)).expect("the answer cannot be written");
    }
}
