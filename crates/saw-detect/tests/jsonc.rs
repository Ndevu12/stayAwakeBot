use saw_detect::jsonc::{line_of_entry, load_jsonc, object_spans};
use saw_detect::matchers::npm_manifest::all_scripts;
use saw_model::python_text::exception::PythonException;

#[test]
fn comments_and_trailing_commas_are_read_and_lines_found() {
    let text = "{\n  // a comment\n  \"scripts\": {\n    \"install\": \"bun i\",\n  },\n}\n";
    assert!(matches!(load_jsonc(text), Ok(Some(_))));
    let span = object_spans(text, "scripts").first().copied();
    assert_eq!(line_of_entry(text, "install", "bun i", span), Some(4));
}

#[test]
fn only_a_decode_error_reads_as_no_document_and_every_other_error_is_returned() {
    assert_eq!(load_jsonc("{\"a\": }"), Ok(None));
    let too_long = format!("{{\"scripts\": {{}}, \"n\": {}}}", "1".repeat(4301));
    assert_eq!(load_jsonc(&too_long).map_err(|error| error.exception()), Err(PythonException::ValueError));
    assert!(all_scripts(&too_long).is_err());
}
