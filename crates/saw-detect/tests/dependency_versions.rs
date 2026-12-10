//! Tests for the order of versions in each ecosystem and the reading of advisory ranges.

use std::cmp::Ordering;

use saw_detect::dependencies::advisories::{OsvRange, Raised};
use saw_detect::dependencies::versions::{
    MavenOrder, Pep440Order, RubyGemsOrder, SemverOrder, VersionError, VersionOrder, fixed_version_for, is_version_in_range,
    sorted_order, version_in_any_range,
};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn text(version: &str) -> SurrogateText {
    SurrogateText::Text(version.to_string())
}

fn range(range_type: &str, events: &[(&str, &str)]) -> OsvRange {
    let events = events.iter().map(|(kind, version)| vec![Value::Text(kind.to_string()), Value::Text(version.to_string())]).collect();
    OsvRange { range_type: text(range_type), events }
}

fn order<O: VersionOrder>(rule: &O, left: &str, right: &str) -> Ordering {
    let key = |version: &str| rule.key(&text(version)).expect("no error").expect("a key");
    rule.compare(&key(left), &key(right))
}

fn in_range(version: &str, range: &OsvRange, ecosystem: &str) -> bool {
    is_version_in_range(&text(version), range, &text(ecosystem)).expect("no error")
}

fn fixed(version: &str, ranges: &[OsvRange], ecosystem: &str) -> Option<String> {
    fixed_version_for(&text(version), ranges, &text(ecosystem)).expect("no error").map(|fixed| fixed.as_str().unwrap_or_default().to_string())
}

#[test]
fn semver_orders_releases_prereleases_and_padding_as_main() {
    for (lower, higher) in [("1.0.0", "1.0.1"), ("1.0.9", "1.1.0"), ("1.0.0-alpha", "1.0.0"), ("1.0.0-1", "1.0.0-alpha"), ("1.2.3.4", "1.2.3.5")] {
        assert_eq!(order(&SemverOrder, lower, higher), Ordering::Less, "{lower} < {higher}");
    }
    assert_eq!(order(&SemverOrder, "v1.2.3", "1.2.3+build.5"), Ordering::Equal);
    assert_eq!(order(&SemverOrder, "1.2", "1.2.0"), Ordering::Equal);
    assert!(SemverOrder.key(&text("1.x")).expect("no error").is_none());
}

#[test]
fn pep440_orders_dev_pre_post_and_epochs_as_main() {
    for (lower, higher) in [("1.0.dev1", "1.0a1"), ("1.0a1", "1.0b1"), ("1.0rc1", "1.0"), ("1.0", "1.0.post1"), ("1.0a1.dev1", "1.0a1"), ("1!1.0", "2!0.1")] {
        assert_eq!(order(&Pep440Order, lower, higher), Ordering::Less, "{lower} < {higher}");
    }
    assert_eq!(order(&Pep440Order, "1.0c1", "1.0rc1"), Ordering::Equal);
}

#[test]
fn rubygems_and_maven_order_qualifiers_as_main() {
    assert_eq!(order(&RubyGemsOrder, "1.0.0.alpha", "1.0.0.beta"), Ordering::Less);
    assert_eq!(order(&RubyGemsOrder, "1.0", "1.0.0"), Ordering::Equal);
    let maven = ["1.0-alpha", "1.0-beta", "1.0-milestone", "1.0-rc", "1.0-snapshot", "1.0", "1.0-sp"];
    for pair in maven.windows(2) {
        assert_eq!(order(&MavenOrder, pair[0], pair[1]), Ordering::Less, "{} < {}", pair[0], pair[1]);
    }
    assert_eq!(order(&MavenOrder, "1.0", "1.0-ga"), Ordering::Equal);
}

#[test]
fn a_version_main_cannot_read_raises_mains_exception() {
    let raised = |error: VersionError| match error {
        VersionError::Raised(Raised { exception, text }) => (exception, text),
        VersionError::Pattern(error) => panic!("{error}"),
    };
    let dotless = format!("1.0prev{}ew", '\u{131}');
    let error = Pep440Order.key(&text(&dotless)).expect_err("main raises");
    assert_eq!(raised(error), ("KeyError".to_string(), format!("'prev{}ew'", '\u{131}')));
    let error = SemverOrder.key(&text("1.0.0-\u{b2}")).expect_err("main raises");
    assert_eq!(raised(error), ("ValueError".to_string(), "invalid literal for int() with base 10: '\u{b2}'".to_string()));
}

#[test]
fn ranges_open_and_close_as_main_walks_them() {
    let window = range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "2.0.0")]);
    assert!(!in_range("0.9.0", &window, "npm"));
    assert!(in_range("1.9.9", &window, "npm"));
    assert!(!in_range("2.0.0", &window, "npm"));
    let inclusive = range("ECOSYSTEM", &[("introduced", "1.0.0"), ("last_affected", "1.5.0")]);
    assert!(in_range("1.5.0", &inclusive, "crates.io"));
    assert!(!in_range("1.5.1", &inclusive, "cargo"));
    assert!(!in_range("1.0.0", &range("GIT", &[("introduced", "abc")]), "npm"));
    assert!(!in_range("1.0.0", &range("SEMVER", &[("introduced", "1.x")]), "npm"));
    let windows = [range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.5.0")]), range("SEMVER", &[("introduced", "2.0.0"), ("fixed", "2.5.0")])];
    assert!(version_in_any_range(&text("2.1.0"), &windows, &text("npm")).expect("no error"));
    assert!(!version_in_any_range(&text("1.7.0"), &windows, &text("npm")).expect("no error"));
}

#[test]
fn stored_events_of_any_shape_are_read_as_main_unpacks_them() {
    let stored = |events: Vec<Vec<Value>>| OsvRange { range_type: text("SEMVER"), events };
    let pair = |kind: &str, version: Value| vec![Value::Text(kind.to_string()), version];
    let npm = text("npm");
    let opened = stored(vec![pair("introduced", Value::Text("0".to_string())), vec![Value::Text("fixed".to_string())]]);
    let error = is_version_in_range(&text("1.0.0"), &opened, &npm).expect_err("main raises");
    assert_eq!(error.to_string(), "not enough values to unpack (expected 2, got 1)");
    let numbered = stored(vec![pair("introduced", Value::Integer(1)), vec![Value::Null, Value::Null, Value::Null]]);
    assert!(!is_version_in_range(&text("1.0.0"), &numbered, &npm).expect("a bound that is not text stops the walk"));
    let unread = stored(vec![vec![Value::Null, Value::Null, Value::Null]]);
    assert!(!is_version_in_range(&text("x"), &unread, &npm).expect("a version the rule cannot read is never unpacked against"));
    let odd_kind = stored(vec![pair("introduced", Value::Text("0".to_string())), vec![Value::Integer(1), Value::Text("2.0.0".to_string())]]);
    assert!(is_version_in_range(&text("3.0.0"), &odd_kind, &npm).expect("a kind that is not text closes nothing"));
}

#[test]
fn the_fix_is_the_smallest_above_the_version_as_main_picks_it() {
    let branches = [range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.5.0"), ("introduced", "2.0.0"), ("fixed", "2.5.0")])];
    assert_eq!(fixed("2.2.0", &branches, "npm").as_deref(), Some("2.5.0"));
    assert_eq!(fixed("1.2.0", &branches, "npm").as_deref(), Some("1.5.0"));
    let overlapping = [range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.9.0")]), range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.4.0")])];
    assert_eq!(fixed("1.2.0", &overlapping, "npm").as_deref(), Some("1.4.0"));
    let mixed = [range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.5.0")]), range("ECOSYSTEM", &[("introduced", "0"), ("fixed", "1.4.0")])];
    assert_eq!(fixed("1.2.0", &mixed, "pypi").as_deref(), Some("1.4.0"), "mixed rules fall back to the smallest text");
    assert_eq!(fixed("1.5.0", &[range("SEMVER", &[("introduced", "1.0.0"), ("fixed", "1.3.0")])], "npm"), None);
}

#[test]
fn sorting_keeps_equal_items_in_order_as_pythons_sort_does() {
    let items: Vec<(u8, char)> = vec![(2, 'a'), (1, 'b'), (2, 'c'), (1, 'd'), (0, 'e')];
    let order = sorted_order(&items, &|left: &(u8, char), right: &(u8, char)| left.0 < right.0);
    let letters: String = order.iter().map(|at| items[*at].1).collect();
    assert_eq!(letters, "ebdac");
    let many: Vec<u32> = (0..300).map(|at| (at * 7919) % 101).collect();
    let sorted: Vec<u32> = sorted_order(&many, &|left: &u32, right: &u32| left < right).iter().map(|at| many[*at]).collect();
    assert!(sorted.windows(2).all(|pair| pair[0] <= pair[1]));
}
