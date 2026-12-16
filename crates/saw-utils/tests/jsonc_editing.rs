//! Changing one value in JSON-with-comments settings text carries every other byte through.

use saw_utils::jsonc::editing::{append_key, set_member, set_value, value_at};

#[test]
fn a_literal_is_read_outside_comments_only() {
    assert_eq!(value_at("{// \"a\": 1\n\"a\": 2}", "a").unwrap().as_deref(), Some("2"));
    assert_eq!(value_at("{\"a\": {\"b\": 1}}", "a").unwrap(), None);
}

#[test]
fn a_literal_is_replaced_where_it_sits() {
    let (text, edit) = set_value("{\n  // keep\n  \"a\": \"on\"\n}", "a", "\"off\"").unwrap().unwrap();
    assert_eq!(text, "{\n  // keep\n  \"a\": \"off\"\n}");
    assert_eq!(edit.was.as_deref(), Some("\"on\""));
}

#[test]
fn a_key_found_twice_or_already_holding_the_value_is_left() {
    assert_eq!(set_value("{\"a\": 1, \"b\": {\"a\": 1}}", "a", "2").unwrap(), None);
    assert_eq!(set_value("{\"a\": 2}", "a", "2").unwrap(), None);
}

#[test]
fn an_added_key_takes_the_indent_with_each_comment_character_one_space() {
    let (text, edit) = set_value("{\n/* é */ \"b\": 1\n}", "a", "true").unwrap().unwrap();
    assert_eq!(text, "{\n/* é */ \"b\": 1,\n        \"a\": true\n}");
    assert!(edit.adds());
    assert_eq!(append_key("{}", "a", "1").unwrap().0, "{\n  \"a\": 1\n}");
    assert_eq!(append_key("[]", "a", "1"), None);
}

#[test]
fn a_member_of_a_table_is_set_only_when_it_is_there_once() {
    let (text, edit) = set_member("{\"t\": {\"rm\": true, \"ls\": true}}", "t", "rm", "false").unwrap().unwrap();
    assert_eq!(text, "{\"t\": {\"rm\": false, \"ls\": true}}");
    assert_eq!(edit.key, "t.rm");
    assert_eq!(set_member("{\"t\": {\"x\": true}}", "t", "rm", "false").unwrap(), None);
}
