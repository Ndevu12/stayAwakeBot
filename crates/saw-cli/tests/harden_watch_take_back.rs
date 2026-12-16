//! Taking `saw watch` back counts only a missing item as nothing to remove, and leaves in place an
//! item that cannot be read.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;

use saw_cli::commands::harden::not_yet_rebuilt::take_watch_back;
use saw_model::harden::WatchTakenBack;
use saw_platform::sandbox::Isolated;

#[test]
fn a_missing_item_is_nothing_to_remove() {
    let sandbox = Isolated::new("watch-take-back-missing").unwrap();
    assert_eq!(take_watch_back(&sandbox.sandbox().stores()), Some(WatchTakenBack::NothingToRemove));
}

#[test]
fn an_item_that_cannot_be_read_is_left_in_place() {
    if saw_platform::account::effective_user_id() == 0 {
        return;
    }
    let sandbox = Isolated::new("watch-take-back-unreadable").unwrap();
    let stores = sandbox.sandbox().stores();
    let item = stores.watch_schedule();
    fs::create_dir_all(item.parent().unwrap()).unwrap();
    fs::write(&item, "[Service]\n").unwrap();
    let systemd = item.parent().unwrap().parent().unwrap().to_path_buf();
    fs::set_permissions(&systemd, fs::Permissions::from_mode(0o000)).unwrap();
    let back = take_watch_back(&stores);
    fs::set_permissions(&systemd, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(back, Some(WatchTakenBack::Left));
}
