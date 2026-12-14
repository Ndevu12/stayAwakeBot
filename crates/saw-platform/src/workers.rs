//! How many workers a sweep uses, the one rule every command shares: at most one per item, and by
//! default every CPU this process may use but one.

use std::fs;
use std::path::Path;

/// Count the workers a sweep uses, as main's `resolve_jobs` does. Takes the count asked for, None
/// when none was, and how many items there are. Returns the count.
pub fn resolve_jobs(requested: Option<i64>, count: usize) -> usize {
    jobs_within(requested, count, cpu_budget)
}

/// Count the workers a sweep uses against a given CPU budget. Takes the count asked for, None when
/// none was, how many items there are and how to read the budget. Returns the count.
pub fn jobs_within(requested: Option<i64>, count: usize, budget: impl FnOnce() -> usize) -> usize {
    if count <= 1 {
        return 1;
    }
    match requested {
        None => budget().min(count),
        Some(asked) if asked <= 1 => 1,
        Some(asked) => usize::try_from(asked).map_or(count, |asked| asked.min(count)),
    }
}

/// Count the workers a sweep may use by default. Returns every CPU this process may use but one,
/// and at least 1.
pub fn cpu_budget() -> usize {
    allowed_cpus().saturating_sub(1).max(1)
}

/// Count the CPUs this process may use: the CPUs online, narrowed by the CPUs it may run on and by
/// a whole-CPU cgroup quota. Returns the count, at least 1.
pub fn allowed_cpus() -> usize {
    let mut allowed = cpu_count().unwrap_or(1);
    if let Some(usable) = affinity_count().filter(|usable| *usable > 0) {
        allowed = allowed.min(usable);
    }
    cgroup_cpu_quota(Path::new("/sys/fs/cgroup")).map_or(allowed, |quota| allowed.min(quota)).max(1)
}

/// Read the whole CPUs a cgroup quota allows, as main reads `cpu.max` and then `cpu.cfs_quota_us`
/// over `cpu.cfs_period_us`. Takes the cgroup folder. Returns them, at least 1, or None.
pub fn cgroup_cpu_quota(cgroup: &Path) -> Option<usize> {
    let limit = cgroup.join("cpu.max");
    if limit.is_file() {
        let text = fs::read_to_string(&limit).ok()?;
        let (quota, period) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
        if quota != "max" && !period.is_empty() {
            return Some(whole_cpus(number(quota)?, number(period)?)?);
        }
    }
    let (quota, period) = (cgroup.join("cpu").join("cpu.cfs_quota_us"), cgroup.join("cpu").join("cpu.cfs_period_us"));
    if quota.is_file() && period.is_file() {
        let quota = number(fs::read_to_string(&quota).ok()?.trim())?;
        let period = number(fs::read_to_string(&period).ok()?.trim())?;
        if quota > 0 && period > 0 {
            return whole_cpus(quota, period);
        }
    }
    None
}

fn number(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

fn whole_cpus(quota: i64, period: i64) -> Option<usize> {
    Some(usize::try_from(quota.checked_div(period)?).unwrap_or(0).max(1))
}

/// Count the CPUs online. Returns the count, or None when the system gives none.
#[cfg(unix)]
#[allow(unsafe_code)]
fn cpu_count() -> Option<usize> {
    // SAFETY: sysconf takes a constant and has no other effect.
    let online = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(online).ok().filter(|count| *count > 0)
}

/// Count the CPUs online in every processor group. Returns the count, or None when the system
/// gives none.
#[cfg(windows)]
#[allow(unsafe_code)]
fn cpu_count() -> Option<usize> {
    use windows_sys::Win32::System::Threading::{ALL_PROCESSOR_GROUPS, GetActiveProcessorCount};
    // SAFETY: GetActiveProcessorCount takes a constant and has no other effect.
    let active = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    usize::try_from(active).ok().filter(|count| *count > 0)
}

/// Count the CPUs this process may run on. Returns the count, or None when it cannot be read.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn affinity_count() -> Option<usize> {
    // SAFETY: cpu_set_t is plain bits and valid when zeroed.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: sched_getaffinity writes at most the size passed into the set.
    let read = unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    // SAFETY: CPU_COUNT reads the set sched_getaffinity filled.
    (read == 0).then(|| usize::try_from(unsafe { libc::CPU_COUNT(&set) }).unwrap_or(0))
}

/// Count the CPUs this process may run on, where the system does not say. Returns None.
#[cfg(not(target_os = "linux"))]
fn affinity_count() -> Option<usize> {
    None
}
