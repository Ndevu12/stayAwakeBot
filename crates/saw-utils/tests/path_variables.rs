//! A path's variables expand as Python's `os.path.expandvars` expands them on each system, and a
//! variable that is not set is left as written.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::path_variables::expanded_variables;

fn set(name: &str) -> Option<SurrogateText> {
    match name {
        "A" => Some("one".into()),
        "EMPTY" => Some("".into()),
        "LONE" => Some(SurrogateText::from_code_points(vec![0x61, 0xDCF6])),
        _ => None,
    }
}

fn posix(text: &str) -> String {
    expanded_variables(text, &set, false).expect("expanded").as_str().expect("text").to_string()
}

fn windows(text: &str) -> String {
    expanded_variables(text, &set, true).expect("expanded").as_str().expect("text").to_string()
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

#[test]
fn a_value_keeps_its_lone_surrogates() {
    let expanded = expanded_variables("/x/$LONE/y", &set, false).expect("expanded");
    assert_eq!(expanded.code_points(), [0x2F, 0x78, 0x2F, 0x61, 0xDCF6, 0x2F, 0x79]);
}
