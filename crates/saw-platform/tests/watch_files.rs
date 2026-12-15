//! Tests for reading `saw watch`'s own files.

use saw_platform::sandbox::Isolated;
use saw_platform::services::Platform;
use saw_platform::watch::acknowledgement::load_acknowledgement;
use saw_platform::watch::record::{load, same_time};
use saw_platform::watch::schedule::{item_text, placed_since, verdict, was_placed, ScheduleState};
use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;

#[test]
fn a_record_keeps_only_fields_of_the_expected_shape() {
    let sandbox = Isolated::new("watch-record").unwrap();
    let path = sandbox.path("watch-events.json").unwrap();
    std::fs::write(&path, r#"{"failures": true, "returns_seen": 2, "epoch": "ABC", "since": {"left": 1, "Bad": 1}, "extra": 1}"#).unwrap();
    assert_eq!(dumps(&load(&path)).unwrap(), r#"{"returns_seen": 2, "since": {"left": 1}}"#);
    assert_eq!(dumps(&load(&sandbox.root().join("missing.json"))).unwrap(), "{}");
}

#[test]
fn an_acknowledgement_needs_a_record_name_and_a_count() {
    let sandbox = Isolated::new("watch-acknowledgement").unwrap();
    let path = sandbox.path("watch-acknowledged.json").unwrap();
    std::fs::write(&path, r#"{"epoch": "abc", "through": 3, "not_stopped": 100.0}"#).unwrap();
    let counted = load_acknowledgement(&path).unwrap();
    assert_eq!((counted.epoch.as_str(), counted.returns), ("abc", 3));
    assert!(same_time(counted.not_stopped.as_ref().unwrap(), &Value::Integer(100)));
    std::fs::write(&path, r#"{"epoch": "abc", "through": true}"#).unwrap();
    assert!(load_acknowledgement(&path).is_none());
}

#[test]
fn the_item_is_pristine_only_as_saw_wrote_it() {
    let sandbox = Isolated::new("watch-schedule").unwrap();
    let install = sandbox.path("watch-install.json").unwrap();
    let item = sandbox.path("saw-watch.item").unwrap();
    let own = vec!["/opt/saw".to_string()];
    assert_eq!((was_placed(&install), placed_since(&install), verdict(&item, &install, &own)), (false, None, ScheduleState::Absent));
    std::fs::write(&item, item_text(Platform::current(), &own)).unwrap();
    assert_eq!(verdict(&item, &install, &own), ScheduleState::Pristine);
    std::fs::write(&item, item_text(Platform::current(), &own) + "\n").unwrap();
    assert_eq!(verdict(&item, &install, &own), ScheduleState::Altered);
    std::fs::write(&install, "{}").unwrap();
    assert!(was_placed(&install) && placed_since(&install).is_some());
}
