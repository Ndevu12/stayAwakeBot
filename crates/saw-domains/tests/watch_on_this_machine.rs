//! Tests for settling and judging the watcher's record.

use saw_domains::host::watch_on_this_machine::{settled, stale, still_open};
use saw_domains::host::watching::OpenMatter;
use saw_platform::watch::acknowledgement::Counted;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

#[test]
fn an_acknowledgement_settles_what_it_counted() {
    let record = loads(r#"{"unacknowledged": 5, "not_stopped": 100, "returns_seen": 3, "epoch": "abc", "pending": {"came-back": true, "other": true}}"#).unwrap();
    let counted = Counted { epoch: "abc".into(), returns: 3, not_stopped: Some(Value::Float(100.0)) };
    let kept = settled(&record, Some(&counted));
    assert_eq!(dumps(&kept).unwrap(), r#"{"returns_seen": 3, "epoch": "abc", "pending": {"other": true}, "window_reopened": true}"#);
    let later = Counted { returns: 2, ..counted };
    assert_eq!(still_open(&settled(&record, Some(&later)), 0.0, false, None), vec![OpenMatter::CameBack]);
}

#[test]
fn a_pass_older_than_ten_minutes_is_stale() {
    let record = loads(r#"{"last_good": 1000}"#).unwrap();
    assert!(!stale(&record, 1600.0, None));
    assert!(stale(&record, 1600.5, None));
    assert!(stale(&record, 999.0, None));
    let empty = loads("{}").unwrap();
    assert!(stale(&empty, 1000.0, None));
    assert!(!stale(&empty, 1000.0, Some(900.0)));
}
