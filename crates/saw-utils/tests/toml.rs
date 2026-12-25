//! Tests for reading TOML as Python's tomllib reads it.

use saw_utils::data_value::Value;
use saw_utils::read_error::ReadErrorKind;
use saw_utils::toml::{MAX_KEY_PARTS, TomlError, loads};

fn read(text: &str) -> String {
    match loads(text) {
        Ok(value) => value.repr_text(),
        Err(error) => format!("{error:?}"),
    }
}

#[test]
fn values_of_every_kind_are_read_as_tomllib_reads_them() {
    assert_eq!(read("a = 1\nb = 'x'\nc = true\nd = 1.5\ne = 0x1f"), "{'a': 1, 'b': 'x', 'c': True, 'd': 1.5, 'e': 31}");
    assert_eq!(read("a = 1979-05-27\nb = 07:32:00.5"), "{'a': datetime.date(1979, 5, 27), 'b': datetime.time(7, 32, 0, 500000)}");
    assert_eq!(
        read("t = 1979-05-27T00:32:00-07:00"),
        "{'t': datetime.datetime(1979, 5, 27, 0, 32, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=61200)))}"
    );
    assert_eq!(read("[[p]]\nn = 'a'\n[[p]]\nn = 'b'\n[p.q]\nr = 1"), "{'p': [{'n': 'a'}, {'n': 'b', 'q': {'r': 1}}]}");
    let escaped = format!("a.b = {{c = [1, 2]}}\n\"k{}u00e9\" = '''\nx'''", '\\');
    assert_eq!(read(&escaped), "{'a': {'b': {'c': [1, 2]}}, 'k\u{e9}': 'x'}");
}

#[test]
fn texts_tomllib_refuses_are_refused_with_its_words() {
    assert_eq!(loads("a = 1\na = 2"), Err(TomlError::Decode("Cannot overwrite a value (at end of document)".to_string())));
    assert_eq!(loads("a = 1\na = 2\n"), Err(TomlError::Decode("Cannot overwrite a value (at line 2, column 6)".to_string())));
    assert_eq!(loads("a = 2023-02-29"), Err(TomlError::Decode("Invalid date or datetime (at line 1, column 5)".to_string())));
    assert_eq!(loads("a = 1900-02-29"), Err(TomlError::Decode("Invalid date or datetime (at line 1, column 5)".to_string())));
    assert!(loads("a = 2000-02-29").is_ok(), "a century divisible by 400 is a leap year");
    assert_eq!(loads("a = 'x"), Err(TomlError::Decode("Expected \"'\" (at end of document)".to_string())));
    assert!(loads("a = 1 b").is_err_and(|error| error.is_value_error()));
}

#[test]
fn nesting_and_long_keys_stop_where_tomllib_runs_out_of_recursion() {
    let nested = |depth: usize| format!("a = {}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(loads(&nested(400)).is_ok());
    let error = loads(&nested(600)).expect_err("too deep");
    assert!(matches!(error, TomlError::Raised { exception: ReadErrorKind::RecursionError, .. }));
    assert!(!error.is_value_error());
    let key = |parts: usize| format!("{} = 1", vec!["k"; parts].join("."));
    assert!(loads(&key(MAX_KEY_PARTS)).is_ok());
    assert!(matches!(loads(&key(MAX_KEY_PARTS + 1)), Err(TomlError::Raised { exception: ReadErrorKind::RecursionError, .. })));
}

#[test]
fn a_document_reads_as_a_mapping_in_the_order_its_keys_came() {
    let value = loads("z = 1\na = 2\n[m]\n").expect("valid");
    let Value::Map(entries) = value else { panic!("not a mapping") };
    let keys: Vec<String> = entries.iter().map(|(key, _)| key.display_text()).collect();
    assert_eq!(keys, ["z", "a", "m"]);
}
