//! Tests for the settings saw reads as numbers from its environment.

use std::collections::BTreeMap;

use saw_platform::env::{Environment, account_id};
use saw_platform::terminal::columns;

fn with(name: &str, value: &str) -> Environment {
    Environment::from_variables(BTreeMap::from([(name.to_string(), value.to_string())]))
}

#[test]
fn an_account_id_is_read_as_python_int_reads_it() {
    assert_eq!(account_id(" 1_000 "), Some(1000));
    assert_eq!(account_id("\u{0663}"), Some(3));
    assert_eq!(account_id("\u{1c}5"), None);
    assert_eq!(account_id("-1"), None);
    assert_eq!(account_id("99999999999"), None);
}

#[test]
fn the_terminal_width_is_read_as_python_int_reads_columns() {
    assert_eq!(columns(&with("COLUMNS", "1_00")), 100);
    assert_eq!(columns(&with("COLUMNS", "\u{0661}\u{0660}\u{0660}")), 100);
    assert_eq!(columns(&with("COLUMNS", "99999999999999999999999")), usize::try_from(i64::MAX).unwrap());
}

#[test]
fn the_hook_timeout_is_read_as_python_float_reads_it() {
    assert_eq!(with("SAW_HOOK_TIMEOUT", "1_5").hook_timeout(None), 15.0);
    assert_eq!(with("SAW_HOOK_TIMEOUT", "\u{0665}").hook_timeout(None), 5.0);
    assert_eq!(with("SAW_HOOK_TIMEOUT", "-1").hook_timeout(None), 0.0);
    assert_eq!(with("SAW_HOOK_TIMEOUT", "x").hook_timeout(None), 60.0);
}
