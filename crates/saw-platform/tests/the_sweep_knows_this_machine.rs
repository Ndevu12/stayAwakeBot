//! Tests what a sweep of gone runs' folders reads from this machine: its identity, and whether its own disk shows a lock to every process.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use saw_platform::sandbox::scratch::disk_runs::machine_id;

#[test]
fn this_machine_names_itself_the_same_each_time() {
    let named = machine_id().expect("this machine has an identity");
    assert!(!named.is_empty());
    assert_eq!(machine_id().as_deref(), Some(named.as_str()));
}

#[cfg(target_os = "macos")]
#[test]
fn a_mac_names_itself_by_its_hardware_identity() {
    let named = machine_id().unwrap();
    assert!(named.len() == 32 && named.bytes().all(|letter| letter.is_ascii_hexdigit() && !letter.is_ascii_uppercase()), "{named}");
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn a_folder_on_this_machines_own_disk_shows_its_locks_to_every_process() {
    use saw_platform::sandbox::Isolated;
    use saw_platform::sandbox::scratch::disk_runs::locks_are_seen;
    let isolated = Isolated::new("sweep-locks-seen").expect("sandbox");
    let held = saw_platform::sandbox::write::hold(isolated.root()).unwrap();
    assert_eq!(locks_are_seen(&held), Some(true), "{:?} on a local disk: {:?}", held.file_system_name(), held.is_on_a_local_disk());
}
