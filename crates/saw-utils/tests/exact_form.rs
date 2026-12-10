//! Tests for the exact byte form of a value.

use saw_utils::data_value::{Shared, Time, Value};
use saw_utils::yaml::load;

fn form(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    value.write_exact_form(&mut out);
    out
}

fn form_of(yaml: &str) -> Vec<u8> {
    form(&load(yaml).expect("readable YAML"))
}

fn text(words: &str) -> Value {
    Value::Text(words.to_string())
}

#[test]
fn values_of_different_kinds_never_share_a_form() {
    let values = [
        Value::Null,
        Value::Bool(true),
        Value::Integer(1),
        Value::Float(1.0),
        text("1"),
        Value::Bytes(b"1".as_slice().into()),
        Value::List(Shared::filled(vec![Value::Integer(1)])),
        Value::Set(Shared::filled(vec![Value::Integer(1)])),
        Value::UnboundedInteger(std::rc::Rc::new(saw_utils::numbers::UnboundedInt::from_i64(1))),
        Value::Time(Time { hour: 1, minute: 0, second: 0, microsecond: 0 }),
    ];
    for (at, one) in values.iter().enumerate() {
        for other in &values[at + 1..] {
            assert_ne!(form(one), form(other), "{one:?} and {other:?}");
        }
    }
}

#[test]
fn the_same_text_split_differently_writes_differently() {
    assert_ne!(form_of("[ab]"), form_of("[a, b]"));
    assert_ne!(form_of("[[a], b]"), form_of("[a, [b]]"));
    assert_ne!(form_of("{a: bc}"), form_of("{ab: c}"));
    assert_ne!(form_of("{a: Tb}"), form_of("{aT: b}"));
    assert_ne!(form_of("[[], a]"), form_of("[[a]]"));
}

#[test]
fn a_map_or_set_keeps_the_order_its_members_are_held_in() {
    assert_ne!(form_of("{b: 1, a: [2, 3]}"), form_of("{a: [2, 3], b: 1}"));
    assert_ne!(form_of("{npm: [run], NPM: []}"), form_of("{NPM: [], npm: [run]}"));
    let set = |items: &[&str]| Value::Set(Shared::filled(items.iter().map(|item| text(item)).collect()));
    assert_ne!(form(&set(&["x", "y", "z"])), form(&set(&["z", "x", "y"])));
    assert_eq!(form(&set(&["x", "y"])), form(&set(&["x", "y"])));
}

#[test]
fn a_list_keeps_its_order_and_a_changed_member_shows() {
    assert_ne!(form_of("[1, 2]"), form_of("[2, 1]"));
    assert_ne!(form_of("{a: 1}"), form_of("{a: 2}"));
    assert_eq!(form_of("{a: [1, {b: c}]}"), form_of("{a: [1, {b: c}]}"));
}

#[test]
fn a_list_that_holds_itself_is_written_and_differs_from_one_that_does_not() {
    let holds_itself = form_of("&a [*a]");
    assert_ne!(holds_itself, form_of("[[]]"));
    assert_eq!(holds_itself, form_of("&b [*b]"));
    assert_ne!(form_of("&a {k: *a}"), form_of("&a {k: [*a]}"));
    assert_ne!(form_of("&a [&b [*a]]"), form_of("&a [&b [*b]]"));
}

#[test]
fn a_time_of_day_writes_its_own_form() {
    let at = |hour, microsecond| Value::Time(Time { hour, minute: 2, second: 3, microsecond });
    assert_eq!(form(&at(1, 0)), form(&at(1, 0)));
    assert_ne!(form(&at(1, 0)), form(&at(1, 5)));
    assert_ne!(form(&at(1, 0)), form(&at(11, 0)));
    assert_ne!(form(&at(1, 0)), form(&text("01:02:03")));
    assert_ne!(form(&at(1, 0)), form_of("1970-01-01 01:02:03"));
}
