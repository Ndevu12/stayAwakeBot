//! The words a scan shows while it works: while it finds its targets, what it found, and the verb the
//! live board names its work by.

/// The words the spinner and the progress step show while the targets are found.
pub const DISCOVERING_TARGETS: &str = "Discovering targets\u{2026}";

/// The word the live board's header names a scan's work by.
pub const SCANNING: &str = "Scanning";

/// Write what the spinner says while a sole target is scanned, from its name, its files and the workers that read them.
pub fn sole_target_line(shown: &str, files: u64, workers: u64) -> String {
    let across = if workers > 1 { format!(" across {workers} workers") } else { String::new() };
    format!("{SCANNING} {shown} \u{2014} {files} file{}{across}\u{2026}", if files == 1 { "" } else { "s" })
}

/// Write how many targets were found to scan.
pub fn targets_found_line(found: usize) -> String {
    format!("Found {found} repositor{} to scan.", if found == 1 { "y" } else { "ies" })
}

/// Write how many folders could not be read and what to do about them.
pub fn unread_folders_line(unread: usize) -> String {
    format!(
        "{unread} folder{} could not be read, so the scan is not complete. Check their permissions and scan again.",
        if unread == 1 { "" } else { "s" }
    )
}
