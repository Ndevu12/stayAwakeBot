use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::{line_of_entry, load_jsonc, object_spans};
use saw_utils::read_error::ReadErrorKind;

#[test]
fn comments_and_trailing_commas_are_read_and_lines_found() {
    let text = "{\n  // a comment\n  \"scripts\": {\n    \"install\": \"bun i\",\n  },\n}\n";
    assert!(matches!(load_jsonc(text), Ok(Some(_))));
    let span = object_spans(text, "scripts").first().copied();
    let (key, value) = (SurrogateText::Text("install".to_string()), SurrogateText::Text("bun i".to_string()));
    assert_eq!(line_of_entry(text, &key, &value, span), Some(4));
}

#[test]
fn only_a_decode_error_reads_as_no_document_and_every_other_error_is_returned() {
    assert_eq!(load_jsonc("{\"a\": }"), Ok(None));
    let too_long = format!("{{\"scripts\": {{}}, \"n\": {}}}", "1".repeat(4301));
    assert_eq!(load_jsonc(&too_long).map_err(|error| error.exception()), Err(ReadErrorKind::ValueError));
}
