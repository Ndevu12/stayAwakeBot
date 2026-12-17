//! The reminder every command but `saw watch` prints while the watcher has something urgent open.

use std::path::Path;

use saw_domains::host::watch_on_this_machine::{settled, still_open};
use saw_platform::clock;
use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::watch::acknowledgement::{acknowledgement_path, load_acknowledgement};
use saw_platform::watch::record::{load, record_path, shared_folder};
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
    let kept = settled(&load(files.record), load_acknowledgement(files.acknowledgement).as_ref());
    let open = still_open(&kept, files.now, was_placed(install_record), placed_since(install_record));
    let urgent: Vec<String> = open.into_iter().map(matter_of).filter(|matter| matter.urgent).map(|matter| matter.line).collect();
    (!urgent.is_empty()).then(|| format!("saw: {}", urgent.join(" ")))
}
