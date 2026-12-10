//! Answers requests about the order of versions: reads each version under one rule and orders
//! pairs of them, or tells whether a version falls in an advisory's ranges and which fix to take.

use std::cmp::Ordering;

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::OsvRange;
use saw_detect::dependencies::versions::{
    MavenOrder, Pep440Order, RubyGemsOrder, SemverOrder, VersionError, VersionOrder, fixed_version_for, is_version_in_range,
    version_in_any_range,
};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

/// Read text a request writes as a string, or as `{"points": [...]}` when it holds lone
/// surrogates. Takes the JSON value. Returns the text.
pub fn text_from(value: &Json) -> SurrogateText {
    match value["points"].as_array() {
        Some(points) => {
            let points: Vec<u32> = points.iter().filter_map(|point| point.as_u64().map(|point| point as u32)).collect();
            match points.iter().map(|point| char::from_u32(*point)).collect::<Option<String>>() {
                Some(text) => SurrogateText::Text(text),
                None => SurrogateText::CodePoints(points),
            }
        }
        None => SurrogateText::Text(value.as_str().unwrap_or_default().to_string()),
    }
}

/// Write text as a string, or as `{"points": [...]}` when it holds lone surrogates. Takes the
/// text. Returns the JSON value.
pub fn text_json(text: &SurrogateText) -> Json {
    match text {
        SurrogateText::Text(text) => json!(text),
        SurrogateText::CodePoints(points) => json!({"points": points}),
    }
}

/// Write a version error as main names its exception. Takes the error. Returns the JSON value.
fn error_json(error: &VersionError) -> Json {
    match error {
        VersionError::Raised(raised) => json!([raised.exception, raised.text]),
        VersionError::Pattern(error) => json!(["PatternError", error.to_string()]),
    }
}

/// Read the ranges a request names, each event written as a JSON array of any values, as main
/// holds a stored range's events. Takes the request. Returns the ranges.
fn ranges(request: &Json) -> Vec<OsvRange> {
    request["ranges"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|range| {
            let events = match loads(range["events_json"].as_str().unwrap_or("[]")) {
                Ok(Value::List(events)) => events.iter().map(|event| if let Value::List(parts) = event { parts.iter().collect() } else { Vec::new() }).collect(),
                _ => Vec::new(),
            };
            OsvRange { range_type: text_from(&range["type"]), events }
        })
        .collect()
}

fn ordered<O: VersionOrder>(order: &O, request: &Json) -> Json {
    let versions: Vec<SurrogateText> = request["versions"].as_array().into_iter().flatten().map(text_from).collect();
    let keys: Vec<Result<Option<O::Key>, VersionError>> = versions.iter().map(|version| order.key(version)).collect();
    let statuses: Vec<Json> = keys
        .iter()
        .map(|key| match key {
            Ok(None) => Json::Null,
            Ok(Some(_)) => json!("key"),
            Err(error) => json!({"error": error_json(error)}),
        })
        .collect();
    let compared: Vec<Json> = request["pairs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|pair| {
            let (left, right) = (pair[0].as_u64().unwrap_or(0) as usize, pair[1].as_u64().unwrap_or(0) as usize);
            match (keys.get(left), keys.get(right)) {
                (Some(Ok(Some(left))), Some(Ok(Some(right)))) => match order.compare(left, right) {
                    Ordering::Less => json!(-1),
                    Ordering::Equal => json!(0),
                    Ordering::Greater => json!(1),
                },
                _ => Json::Null,
            }
        })
        .collect();
    json!({"keys": statuses, "compared": compared})
}

/// Answer a request about versions. Takes it. Returns the answer.
pub fn versions_answer(request: &Json) -> Json {
    let version = text_from(&request["version"]);
    let ecosystem = &text_from(&request["ecosystem"]);
    let ranges = ranges(request);
    let answer = match request["op"].as_str().unwrap_or_default() {
        "order" => {
            return match request["rule"].as_str().unwrap_or_default() {
                "semver" => ordered(&SemverOrder, request),
                "pep440" => ordered(&Pep440Order, request),
                "rubygems" => ordered(&RubyGemsOrder, request),
                "maven" => ordered(&MavenOrder, request),
                other => json!({"error": format!("no rule {other}")}),
            };
        }
        "in_range" => ranges.first().map_or(Ok(json!(false)), |range| is_version_in_range(&version, range, ecosystem).map(Json::Bool)),
        "any_range" => version_in_any_range(&version, &ranges, ecosystem).map(Json::Bool),
        "fixed" => fixed_version_for(&version, &ranges, ecosystem).map(|fixed| fixed.as_ref().map_or(Json::Null, text_json)),
        other => return json!({"error": format!("no operation {other}")}),
    };
    match answer {
        Ok(answer) => json!({"answer": answer}),
        Err(error) => json!({"error": error_json(&error)}),
    }
}
