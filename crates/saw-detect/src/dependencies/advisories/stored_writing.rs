//! Writes one record line of the database as `saw db update` writes it on main: the record's
//! stored shape in `json.dumps(sort_keys=True, ensure_ascii=False)` layout, then a line feed, as
//! UTF-8.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::quoting::push_escaped;

use super::osv::{OsvAffected, OsvRange, OsvRecord};
use super::raised::Raised;
use super::records_file::unencodable;

fn is_surrogate(point: u32) -> bool {
    (0xd800..=0xdfff).contains(&point)
}

fn push_word(line: &mut Vec<u32>, word: &str) {
    line.extend(word.chars().map(u32::from));
}

/// Write text into a JSON string, keeping every character past ASCII and each lone surrogate unescaped.
fn push_text(line: &mut Vec<u32>, points: &[u32]) {
    line.push(u32::from('"'));
    for &point in points {
        match char::from_u32(point) {
            Some(ch) => {
                let mut escaped = String::new();
                push_escaped(&mut escaped, ch, false);
                push_word(line, &escaped);
            }
            None => line.push(point),
        }
    }
    line.push(u32::from('"'));
}

fn push_list<T>(line: &mut Vec<u32>, items: &[T], mut push_item: impl FnMut(&mut Vec<u32>, &T)) {
    line.push(u32::from('['));
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            push_word(line, ", ");
        }
        push_item(line, item);
    }
    line.push(u32::from(']'));
}

fn push_value_text(line: &mut Vec<u32>, value: &Value) {
    push_text(line, &value.to_surrogate_text().unwrap_or_else(|| SurrogateText::Text(String::new())).code_points());
}

fn push_range(line: &mut Vec<u32>, range: &OsvRange) {
    push_word(line, "{\"events\": ");
    push_list(line, &range.events, |line, event| push_list(line, event, push_value_text));
    push_word(line, ", \"type\": ");
    push_text(line, &range.range_type.code_points());
    line.push(u32::from('}'));
}

fn push_affected(line: &mut Vec<u32>, entry: &OsvAffected) {
    let mut versions: Vec<Vec<u32>> = entry.versions.texts().map(SurrogateText::code_points).collect();
    versions.sort();
    push_word(line, "{\"ecosystem\": ");
    push_text(line, &entry.ecosystem.code_points());
    push_word(line, ", \"name\": ");
    push_text(line, &entry.name.code_points());
    push_word(line, ", \"ranges\": ");
    push_list(line, &entry.ranges, push_range);
    push_word(line, ", \"versions\": ");
    push_list(line, &versions, |line, version| push_text(line, version));
    line.push(u32::from('}'));
}

/// Write one record's line. Takes the record. Returns the line with its line feed, or the
/// UnicodeEncodeError main raises writing a record that holds a lone surrogate.
pub fn stored_line(record: &OsvRecord) -> Result<String, Raised> {
    let mut line = Vec::new();
    push_word(&mut line, "{\"affected\": ");
    push_list(&mut line, &record.affected, push_affected);
    push_word(&mut line, ", \"aliases\": ");
    push_list(&mut line, &record.aliases, push_value_text);
    push_word(&mut line, ", \"id\": ");
    push_text(&mut line, &record.id.code_points());
    push_word(&mut line, if record.malicious { ", \"malicious\": true}\n" } else { ", \"malicious\": false}\n" });
    if let Some(start) = line.iter().position(|point| is_surrogate(*point)) {
        let end = start + line[start..].iter().take_while(|point| is_surrogate(**point)).count();
        return Err(unencodable(&line, start, end));
    }
    Ok(line.into_iter().filter_map(char::from_u32).collect())
}
