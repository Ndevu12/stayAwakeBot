//! The reminder every command but `saw watch` prints while the watcher has something urgent open.

use std::path::Path;

use saw_domains::host::watch_on_this_machine::open_in_record;
use saw_platform::clock;
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::watch::acknowledgement::acknowledgement_path;
use saw_platform::watch::record::{record_path, shared_folder};
use saw_platform::watch::schedule::{placed_since, was_placed};

use super::in_place::{matter_of, WatchFiles};

/// Give the reminder for this machine's watcher, or None when nothing urgent is open.
pub fn watcher_reminder(env: &Environment) -> Option<String> {
    let shared = shared_folder(env);
    let (record, acknowledgement) = (record_path(&shared), acknowledgement_path(&shared));
    let now = clock::now().ok()?.utc_microseconds as f64 / 1e6;
    reminder_from(&WatchFiles { record: &record, acknowledgement: &acknowledgement, now }, &Stores::new(env).watch_install())
}

/// Join every urgent matter the watcher's files leave open into one reminder line.
pub fn reminder_from(files: &WatchFiles<'_>, install_record: &Path) -> Option<String> {
    let open = open_in_record(files.record, files.acknowledgement, files.now, was_placed(install_record), placed_since(install_record));
    let urgent: Vec<String> = open.into_iter().map(matter_of).filter(|matter| matter.urgent).map(|matter| matter.line).collect();
    (!urgent.is_empty()).then(|| format!("saw: {}", urgent.join(" ")))
}
