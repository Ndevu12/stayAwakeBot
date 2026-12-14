//! Tests that a sweep's worker count follows the ask, the items and the CPU budget, and that a
//! cgroup quota is read as whole CPUs.

use std::fs;

use saw_platform::sandbox::Isolated;
use saw_platform::workers::{allowed_cpus, cgroup_cpu_quota, cpu_budget, jobs_within};

#[test]
fn the_worker_count_follows_the_ask_the_items_and_the_budget() {
    assert_eq!(jobs_within(Some(8), 1, || 4), 1);
    assert_eq!(jobs_within(None, 10, || 4), 4);
    assert_eq!(jobs_within(None, 3, || 4), 3);
    assert_eq!(jobs_within(Some(0), 10, || 4), 1);
    assert_eq!(jobs_within(Some(-2), 10, || 4), 1);
    assert_eq!(jobs_within(Some(6), 10, || 4), 6);
    assert_eq!(jobs_within(Some(64), 10, || 4), 10);
    assert!(allowed_cpus() >= 1 && cpu_budget() >= 1 && cpu_budget() <= allowed_cpus());
}

#[test]
fn a_cgroup_quota_is_read_as_whole_cpus() {
    let place = Isolated::new("cgroup").unwrap();
    let root = place.root();
    assert_eq!(cgroup_cpu_quota(root), None);
    fs::write(root.join("cpu.max"), "250000 100000\n").unwrap();
    assert_eq!(cgroup_cpu_quota(root), Some(2));
    fs::write(root.join("cpu.max"), "50000 100000").unwrap();
    assert_eq!(cgroup_cpu_quota(root), Some(1));
    fs::write(root.join("cpu.max"), "max 100000").unwrap();
    fs::create_dir(root.join("cpu")).unwrap();
    fs::write(root.join("cpu").join("cpu.cfs_quota_us"), "300000").unwrap();
    fs::write(root.join("cpu").join("cpu.cfs_period_us"), "100000").unwrap();
    assert_eq!(cgroup_cpu_quota(root), Some(3));
    fs::write(root.join("cpu").join("cpu.cfs_quota_us"), "-1").unwrap();
    assert_eq!(cgroup_cpu_quota(root), None);
}
