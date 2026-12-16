//! Tells whether the process table saw reads may leave processes out: a proc mount that hides
//! processes from an account that cannot see every one.

/// The capability that lets an account see every process.
const SEE_EVERY_PROCESS: u32 = 19;

/// Tell whether this process's view of the process table may leave processes out. An unreadable
/// mount table counts as one that may.
pub fn processes_may_be_hidden() -> bool {
    #[cfg(target_os = "linux")]
    {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok();
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        return hidden_by_mount(mounts.as_deref(), sees_every_process(crate::account::effective_user_id(), &status));
    }
    #[allow(unreachable_code)]
    false
}

/// Tell whether an account sees every process: root, or one holding the capability to.
pub fn sees_every_process(effective_uid: u32, status: &str) -> bool {
    let held = status.lines().find_map(|line| line.strip_prefix("CapEff:")).and_then(|value| u64::from_str_radix(value.trim(), 16).ok());
    effective_uid == 0 || held.is_some_and(|held| held & (1 << SEE_EVERY_PROCESS) != 0)
}

/// Tell whether the proc mount in a mount table may hide processes from an account. None for a
/// mount table that could not be read, which may.
pub fn hidden_by_mount(mountinfo: Option<&str>, sees_every_process: bool) -> bool {
    if sees_every_process {
        return false;
    }
    let Some(mountinfo) = mountinfo else { return true };
    let proc_mount = mountinfo.lines().filter(|line| line.split(' ').nth(4) == Some("/proc")).last();
    let Some(options) = proc_mount.and_then(|line| line.split_once(" - ")).and_then(|(_, after)| after.split(' ').nth(2)) else { return true };
    options.split(',').any(|option| match option.split_once('=') {
        Some(("hidepid", value)) => !matches!(value, "0" | "off"),
        Some(("subset", value)) => value == "pid",
        _ => false,
    })
}
