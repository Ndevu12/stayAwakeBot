//! A proc mount that may hide processes from saw leaves its view incomplete unless saw sees every
//! process. An unreadable mount table counts as one that may.

use saw_platform::processes::visibility::{hidden_by_mount, sees_every_process};

fn mounts(options: &str) -> String {
    format!("22 1 0:21 / /sys rw,nosuid shared:7 - sysfs sysfs rw\n23 1 0:22 / /proc rw,nosuid,nodev,noexec shared:12 - proc proc {options}\n")
}

#[test]
fn a_mount_that_hides_processes_is_named() {
    for options in ["rw,hidepid=2", "rw,hidepid=invisible", "rw,hidepid=1", "rw,hidepid=noaccess", "rw,hidepid=4", "rw,hidepid=ptraceable", "rw,subset=pid", "rw,hidepid=0,subset=pid"] {
        assert!(hidden_by_mount(Some(&mounts(options)), false), "{options}");
    }
}

#[test]
fn a_mount_that_shows_every_process_is_not() {
    for options in ["rw", "rw,hidepid=0", "rw,hidepid=off", "rw,gid=10"] {
        assert!(!hidden_by_mount(Some(&mounts(options)), false), "{options}");
    }
}

#[test]
fn the_last_proc_mount_is_the_one_read() {
    let stacked = format!("{}24 23 0:30 / /proc rw - proc proc rw,hidepid=2\n", mounts("rw"));
    assert!(hidden_by_mount(Some(&stacked), false));
}

#[test]
fn an_unreadable_mount_table_counts_as_hiding_and_an_account_seeing_everything_does_not() {
    assert!(hidden_by_mount(None, false));
    assert!(hidden_by_mount(Some("22 1 0:21 / /sys rw - sysfs sysfs rw\n"), false));
    assert!(!hidden_by_mount(None, true));
    assert!(!hidden_by_mount(Some(&mounts("rw,hidepid=2")), true));
}

#[test]
fn root_or_the_capability_sees_every_process() {
    assert!(sees_every_process(0, ""));
    assert!(sees_every_process(1000, "Name:\tsaw\nCapEff:\t0000000000080000\n"));
    assert!(!sees_every_process(1000, "Name:\tsaw\nCapEff:\t0000000000000000\n"));
    assert!(!sees_every_process(1000, "Name:\tsaw\n"));
}
