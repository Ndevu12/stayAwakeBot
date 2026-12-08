use saw_detect::jsonc::{line_of_entry, load_jsonc, object_spans};

#[test]
fn comments_and_trailing_commas_are_read_and_lines_found() {
    let text = "{\n  // a comment\n  \"scripts\": {\n    \"install\": \"bun i\",\n  },\n}\n";
    assert!(load_jsonc(text).is_some());
    let span = object_spans(text, "scripts").first().copied();
    assert_eq!(line_of_entry(text, "install", "bun i", span), Some(4));
}
