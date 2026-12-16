//! Two values are equal by what they hold, numbers by value whatever their type.

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

fn same(left: &str, right: &str) -> bool {
    loads(left).unwrap().same_value(&loads(right).unwrap())
}

#[test]
fn numbers_and_flags_compare_by_value() {
    assert!(same("1", "1.0"));
    assert!(same("true", "1"));
    assert!(same("100000000000000000000", "1e20"));
    assert!(!same("9007199254740993", "9007199254740992.0"));
    assert!(!same("NaN", "NaN"));
}

#[test]
fn lists_and_mappings_compare_item_by_item() {
    assert!(same("{\"a\": [1, {\"b\": null}], \"c\": \"é\"}", "{\"c\": \"é\", \"a\": [1.0, {\"b\": null}]}"));
    assert!(!same("{\"a\": 1}", "{\"a\": 1, \"b\": 2}"));
    assert!(!same("[1, 2]", "[2, 1]"));
    assert!(!Value::Null.same_value(&Value::Bool(false)));
}
