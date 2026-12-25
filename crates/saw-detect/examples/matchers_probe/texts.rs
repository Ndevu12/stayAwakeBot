//! Answers requests for the text helpers the installed-package reading uses: CSV records, of a
//! whole text or of what a file gave before a read failed, URL-safe base64, plain text and paths shown under the home folder.

use serde_json::{Value as Json, json};

use saw_utils::csv::{CsvRows, rows, rows_before_failed_read};
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::encodings::url_safe_base64::encode_url_safe_unpadded;
use saw_utils::encodings::utf8::without_unfinished_character;
use saw_utils::safe_text::{home_shown, plain};

fn code_points(value: &Json) -> SurrogateText {
    match value.as_str() {
        Some(text) => SurrogateText::Text(text.to_string()),
        None => {
            let mut text = SurrogateTextBuilder::default();
            for point in value.as_array().into_iter().flatten() {
                text.push_code_point(point.as_u64().unwrap_or(0) as u32);
            }
            text.finish()
        }
    }
}

fn csv_answer(read: CsvRows<'_>) -> Json {
    let mut records = Vec::new();
    for record in read {
        match record {
            Ok(fields) => records.push(json!(fields)),
            Err(error) => return json!({"records": records, "error": error.to_string()}),
        }
    }
    json!({"records": records, "error": null})
}

/// Answer one text request. Takes the request: its kind and input. Returns the answer, or None for
/// a kind this module does not answer.
pub fn text_answer(request: &Json) -> Option<Json> {
    let limit = request["limit"].as_u64().unwrap_or(0) as usize;
    Some(match request["kind"].as_str()? {
        "csv" => Json::Array(request["texts"].as_array()?.iter().map(|text| csv_answer(rows(text.as_str().unwrap_or_default()))).collect()),
        "csv_before_failed_read" => {
            let answer = |bytes: &Json| {
                let bytes: Vec<u8> = bytes.as_array().into_iter().flatten().map(|byte| byte.as_u64().unwrap_or(0) as u8).collect();
                csv_answer(rows_before_failed_read(&String::from_utf8_lossy(without_unfinished_character(&bytes))))
            };
            Json::Array(request["byte_lists"].as_array()?.iter().map(answer).collect())
        }
        "base64" => {
            let encode = |hex: &Json| {
                let hex = hex.as_str().unwrap_or_default();
                let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).ok()).collect();
                Json::String(encode_url_safe_unpadded(&bytes))
            };
            Json::Array(request["hex"].as_array()?.iter().map(encode).collect())
        }
        "plain" => Json::Array(request["texts"].as_array()?.iter().map(|text| Json::String(plain(&code_points(text), limit))).collect()),
        "home_shown" => {
            let home = code_points(&request["home"]);
            Json::Array(request["paths"].as_array()?.iter().map(|path| Json::String(home_shown(&code_points(path), &home, limit))).collect())
        }
        _ => return None,
    })
}
