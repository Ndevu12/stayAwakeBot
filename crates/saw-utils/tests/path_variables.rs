//! A path's variables expand as Python's `os.path.expandvars` expands them on each system, and a
//! variable that is not set is left as written.

use saw_utils::path_variables::expanded_variables;

fn set(name: &str) -> Option<String> {
    match name {
        "A" => Some("one".into()),
        "EMPTY" => Some(String::new()),
        _ => None,
    }
}

fn posix(text: &str) -> String {
    expanded_variables(text, &set, false).expect("expanded")
}

fn windows(text: &str) -> String {
    expanded_variables(text, &set, true).expect("expanded")
}

#[test]
fn posix_expands_dollar_names_and_braced_names_only() {
    assert_eq!(posix("$A/${A}x/$EMPTY|"), "one/onex/|");
    assert_eq!(posix("%A% $UNSET ${A ${} $"), "%A% $UNSET ${A ${} $");
}

#[test]
fn windows_also_expands_percent_names_and_leaves_quoted_text() {
    assert_eq!(windows("%A%/$A/${A}"), "one/one/one");
    assert_eq!(windows("'$A' %% $$ %A %UNSET%"), "'$A' % $ %A %UNSET%");
}
