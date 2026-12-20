//! Moves a file or folder out of a hooks folder, whole, into a fresh folder of saw's beside a
//! record of where it came from.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use saw_platform::env::Environment;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_utils::json::writing::{to_string, Style};
use serde::Serialize;
use sha2::{Digest, Sha256};
use saw_platform::files::presence::{anything_at, is_link};
use saw_utils::encodings::hex::lower_hex;


/// The largest file whose digest the record carries.
const LARGEST_DIGESTED_FILE: u64 = 64 << 20;

/// The most names tried for the folder a set-aside entry is kept in.
const FOLDER_NAMES_TRIED: usize = 1000;

/// Where a set-aside entry came from, as main records it.
#[derive(Serialize)]
struct Origin {
    path: String,
    sha256: Option<String>,
    size: u64,
    mode: String,
    mtime: f64,
    when: String,
    symlink_target: Option<String>,
}

/// Move a file or folder into a fresh folder under saw's set-aside folder, beside a record of
/// where it came from. Gives that folder, or none when it could not be moved.
pub fn set_aside(path: &Path, environment: &Environment) -> Option<PathBuf> {
    let found = fs::symlink_metadata(path).ok()?;
    let link = found.file_type().is_symlink();
    let name = path.file_name()?.to_string_lossy().into_owned();
    let stamp = utc_stamp(SystemTime::now());
    let root = Stores::new(environment).set_aside_hooks();
    if is_link(&root) {
        return None;
    }
    let folder = write::new_folder(&root, &format!("{stamp}-{}", plain_name(&name)), 0o777, FOLDER_NAMES_TRIED).ok()?;
    let (mode, mtime) = mode_and_mtime(&found);
    let origin = Origin {
        path: path.display().to_string(),
        sha256: if !link && found.is_file() { digest_file(path, &found) } else { None },
        size: found.len(),
        mode: format!("0o{mode:o}"),
        mtime,
        when: stamp,
        symlink_target: if link { fs::read_link(path).ok().map(|target| target.display().to_string()) } else { None },
    };
    let text = to_string(&origin, Style { indent: Some(2), compact_separators: false, ensure_ascii: true }).ok()?;
    write::replace(&folder.join("origin.json"), text.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted).ok()?;
    let kept = write::new_folder(&folder, "kept", 0o777, 1).ok()?;
    write::move_into(path, &kept, &name).ok()?;
    (anything_at(&kept.join(&name)) && !anything_at(path)).then_some(folder)
}

/// Reduce a name to letters, digits, dot, dash and underscore, at most 64 long.
fn plain_name(name: &str) -> String {
    let kept: String = name.chars().map(|letter| if letter.is_alphanumeric() || "._-".contains(letter) { letter } else { '_' }).collect();
    let kept = if kept.is_empty() { "file".to_string() } else { kept };
    kept.chars().take(64).collect()
}

/// Write `sha256:size` over a regular file of at most 64 MiB, none for a larger one.
fn digest_file(path: &Path, found: &Metadata) -> Option<String> {
    if found.len() > LARGEST_DIGESTED_FILE {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let digest: String = lower_hex(&Sha256::digest(&bytes));
    Some(format!("{digest}:{}", bytes.len()))
}

/// Read an entry's mode and its modification time in seconds.
#[cfg(unix)]
fn mode_and_mtime(found: &Metadata) -> (u32, f64) {
    use std::os::unix::fs::MetadataExt;
    (found.mode(), found.mtime() as f64 + found.mtime_nsec() as f64 * 1e-9)
}

/// Read an entry's mode and its modification time in seconds.
#[cfg(windows)]
fn mode_and_mtime(found: &Metadata) -> (u32, f64) {
    let kind = if found.is_dir() { 0o040_000 } else { 0o100_000 };
    let permissions = if found.permissions().readonly() { 0o444 } else { 0o666 };
    let seconds = found.modified().ok().and_then(|moment| moment.duration_since(UNIX_EPOCH).ok()).map_or(0.0, |since| since.as_secs_f64());
    (kind | permissions, seconds)
}

/// Write a moment in UTC as `YYYYMMDDTHHMMSS`.
fn utc_stamp(moment: SystemTime) -> String {
    let seconds = moment.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs()) as i64;
    let (days, of_day) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let (year, month, day) = civil_date(days);
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}", of_day / 3600, of_day % 3600 / 60, of_day % 60)
}

/// Turn a count of days from 1970-01-01 into a year, month and day.
fn civil_date(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}
