//! Keeps one folder per run for everything it creates outside a repository, and releases it.

use std::fs::{self, DirBuilder, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::env::Environment;
use crate::files::storage_reads::{StorageReads, SystemStorage};

mod destination;
#[cfg(any(unix, windows))]
pub mod disk_runs;
mod off_memory;
mod on_a_filesystem;
mod task_folder;

pub use destination::Destination;
pub use task_folder::TaskFolder;

pub const ROOT_PREFIX: &str = "saw-run-";
pub const RECORD: &str = "run.json";

type Teardown = Box<dyn Fn(&Path) -> String + Send + Sync>;

struct Area {
    path: PathBuf,
    purpose: String,
    teardown: Option<Teardown>,
    kept: bool,
    /// The lock the run holds on a disk run folder until the area is removed.
    #[allow(dead_code)]
    lock: Option<std::fs::File>,
}

/// The folder a run puts everything under, and the lock it holds on it where one can be held.
struct Root {
    path: PathBuf,
    lock: Option<std::fs::File>,
}

/// One run's folder and the areas it made in it.
pub struct Scratch {
    temp: PathBuf,
    kept_reports: PathBuf,
    disk_folder: Option<PathBuf>,
    storage: Arc<dyn StorageReads>,
    disk_folder_swept: std::sync::atomic::AtomicBool,
    root: Mutex<Option<Root>>,
    areas: Mutex<Vec<Area>>,
}

/// Name a folder for a purpose. Takes the purpose. Returns the name.
pub fn slug(purpose: &str) -> String {
    let named: String = purpose.to_lowercase().chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let trimmed = named.trim_matches('-');
    if trimmed.is_empty() { "scratch".to_string() } else { trimmed.to_string() }
}

/// Return the system's temporary folder, as Python's `tempfile` finds it. Takes the environment.
pub fn temp_folder(env: &Environment) -> PathBuf {
    ["TMPDIR", "TEMP", "TMP"]
        .iter()
        .find_map(|name| env.untrimmed_path(name))
        .unwrap_or_else(std::env::temp_dir)
}

const NAME_LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
const NAME_LENGTH: usize = 8;

fn random_number() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.finish()
}

fn random_name() -> String {
    let mut bits = random_number();
    (0..NAME_LENGTH).map(|_| {
        let c = NAME_LETTERS[(bits % NAME_LETTERS.len() as u64) as usize] as char;
        bits /= NAME_LETTERS.len() as u64;
        c
    }).collect()
}

#[cfg(unix)]
fn private_folder() -> DirBuilder {
    let mut builder = DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

#[cfg(not(unix))]
fn private_folder() -> DirBuilder {
    DirBuilder::new()
}

fn make_private_folder_in_place(folder: &Path) -> io::Result<()> {
    if let Some(parent) = folder.parent() {
        fs::create_dir_all(parent)?;
    }
    match private_folder().create(folder) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && folder.is_dir() => Ok(()),
        made => made,
    }
}

/// Make a folder of its own under a base, named with a prefix and random letters. Takes the base
/// and the prefix. Returns the folder, or why none was made.
pub fn make_unique_folder(base: &Path, prefix: &str) -> io::Result<PathBuf> {
    for _ in 0..100 {
        let candidate = base.join(format!("{prefix}{}", random_name()));
        match private_folder().create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

impl Scratch {
    /// Make an empty run. Takes the system's temporary folder and the folder saw keeps what it gives
    /// the operator in. Returns the run.
    pub fn new(temp: PathBuf, kept_reports: PathBuf) -> Scratch {
        Scratch { temp, kept_reports, disk_folder: None, storage: Arc::new(SystemStorage), disk_folder_swept: AtomicBool::new(false), root: Mutex::new(None), areas: Mutex::new(Vec::new()) }
    }

    /// Make large folders in a folder of saw's own on disk when the temporary folder keeps files in memory.
    pub fn with_disk_folder(self, disk_folder: PathBuf) -> Scratch {
        Scratch { disk_folder: Some(disk_folder), ..self }
    }

    /// Read the storage through a stand-in for the system.
    pub fn reading_storage_with(self, storage: Arc<dyn StorageReads>) -> Scratch {
        Scratch { storage, ..self }
    }

    /// Give what reads the room the run's folders have.
    pub fn storage(&self) -> &dyn StorageReads {
        self.storage.as_ref()
    }

    /// Return the folder this run puts everything under, making it on first use.
    pub fn root(&self) -> io::Result<PathBuf> {
        let mut root = self.root.lock().expect("the root is never poisoned");
        if let Some(made) = root.as_ref() {
            return Ok(made.path.clone());
        }
        let made = self.make_root()?;
        let path = made.path.clone();
        *root = Some(made);
        Ok(path)
    }

    /// Make the run's folder, locked where it can be, else recording who made it.
    fn make_root(&self) -> io::Result<Root> {
        #[cfg(any(unix, windows))]
        if let Some(made) = disk_runs::make_in_temporary_folder(&self.temp) {
            return Ok(Root { path: made.path, lock: Some(made.lock) });
        }
        let path = make_unique_folder(&self.temp, ROOT_PREFIX)?;
        self.write_record(&path);
        Ok(Root { path, lock: None })
    }

    fn write_record(&self, root: &Path) {
        use saw_utils::json::document::Document;
        let uid = user_id().map(|id| Document::Number(u64::from(id).into())).unwrap_or(Document::Null);
        let record = Document::Object(saw_utils::json::ordered::Ordered(vec![
            ("version".to_string(), Document::Number(1u64.into())),
            ("pid".to_string(), Document::Number(u64::from(crate::programs::process_id()).into())),
            ("uid".to_string(), uid),
            ("tmp_root".to_string(), Document::String(self.temp.display().to_string())),
        ]));
        if let Ok(text) = saw_utils::json::writing::to_string(&record, saw_utils::json::writing::Style::INDENTED) {
            let _ = fs::write(root.join(RECORD), text + "\n");
        }
    }

    fn base(&self, parts: &[&str]) -> io::Result<PathBuf> {
        let mut base = self.root()?;
        for part in parts {
            base.push(part);
        }
        fs::create_dir_all(&base)?;
        Ok(base)
    }

    fn hold(&self, area: Area) {
        self.areas.lock().expect("the areas are never poisoned").push(area);
    }

    /// Make a folder under this run's root. Takes what it is for and how to tear it down. Returns
    /// the path.
    pub fn new_dir(&self, purpose: &str, teardown: Option<Teardown>) -> io::Result<PathBuf> {
        let made = make_unique_folder(&self.base(&[&slug(purpose)])?, "tmp")?;
        self.hold(Area { path: made.clone(), purpose: purpose.to_string(), teardown, kept: false, lock: None });
        Ok(made)
    }

    /// Make a folder the operator is given, in saw's own durable folder, which the run does not
    /// remove. Takes what it is for. Returns the path.
    pub fn kept_dir(&self, purpose: &str) -> io::Result<PathBuf> {
        let base = self.kept_reports.join(slug(purpose));
        make_private_folder_in_place(&base)?;
        let made = make_unique_folder(&base, &local_stamp())?;
        self.hold(Area { path: made.clone(), purpose: purpose.to_string(), teardown: None, kept: true, lock: None });
        Ok(made)
    }

    /// Make a file under this run's root. Takes what it is for, a suffix and the mode. Returns the
    /// path.
    pub fn new_file(&self, purpose: &str, suffix: &str, mode: u32) -> io::Result<PathBuf> {
        let base = self.base(&[&slug(purpose)])?;
        #[cfg(not(unix))]
        let _ = mode;
        for _ in 0..100 {
            let candidate = base.join(format!("tmp{}{suffix}", random_name()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
            match options.open(&candidate) {
                Ok(_) => {
                    #[cfg(unix)]
                    fs::set_permissions(&candidate, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
                    self.hold(Area { path: candidate.clone(), purpose: purpose.to_string(), teardown: None, kept: false, lock: None });
                    return Ok(candidate);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
    }

    /// Release one area before the run ends, giving an empty string when it is gone, else why it is
    /// not, and hold an area that is not gone for the run's own release.
    pub fn release_path(&self, path: &Path) -> String {
        let found = {
            let mut areas = self.areas.lock().expect("the areas are never poisoned");
            areas.iter().position(|a| a.path == path).map(|i| areas.remove(i))
        };
        let Some(area) = found else { return String::new() };
        let why = remove_area(&area);
        if !why.is_empty() {
            self.areas.lock().expect("the areas are never poisoned").push(area);
        }
        why
    }

    /// Return the paths and purposes this run made and still holds, newest first.
    pub fn held(&self) -> Vec<(PathBuf, String)> {
        self.areas.lock().expect("the areas are never poisoned").iter().rev().map(|a| (a.path.clone(), a.purpose.clone())).collect()
    }

    /// Remove what this run made, newest first, keeping what the operator was given. Returns a
    /// reason for each one that could not be removed.
    pub fn release(&self) -> Vec<String> {
        let areas: Vec<Area> = std::mem::take(&mut *self.areas.lock().expect("the areas are never poisoned"));
        let mut reasons = Vec::new();
        for area in areas.iter().rev().filter(|a| !a.kept) {
            let why = remove_area(area);
            if !why.is_empty() {
                reasons.push(format!("{} at {}: {why}", area.purpose, area.path.display()));
            }
        }
        if let Some(root) = self.root.lock().expect("the root is never poisoned").take() {
            reasons.extend(drop_root(root));
        }
        reasons
    }
}

fn remove_area(area: &Area) -> String {
    if let Some(teardown) = &area.teardown {
        let why = teardown(&area.path);
        if !why.is_empty() {
            return why;
        }
    }
    let Ok(found) = fs::symlink_metadata(&area.path) else { return String::new() };
    if found.is_dir() {
        return remove_with_markers_last(&area.path, None);
    }
    fs::remove_file(&area.path).err().map(|error| error.to_string()).unwrap_or_default()
}

/// Remove a folder, a run's record and lock file in it after everything else, letting go of the lock where an open lock file cannot be removed, giving an empty string or why it is not gone.
fn remove_with_markers_last(folder: &Path, lock: Option<fs::File>) -> String {
    if let Ok(found) = fs::symlink_metadata(folder) {
        open_for_removal(folder, &found);
    }
    #[cfg(any(unix, windows))]
    for entry in fs::read_dir(folder).into_iter().flatten().flatten().filter(|entry| !disk_runs::is_a_marker(&entry.file_name())) {
        let why = remove_tree(&entry.path());
        if !why.is_empty() {
            return why;
        }
    }
    #[cfg(windows)]
    drop(lock);
    let why = remove_tree(folder);
    #[cfg(not(windows))]
    drop(lock);
    why
}

fn drop_root(root: Root) -> Vec<String> {
    let why = remove_with_markers_last(&root.path, root.lock);
    if why.is_empty() { Vec::new() } else { vec![format!("the run directory at {}: {why}", root.path.display())] }
}

/// Remove a tree, opening each folder in it that this account closed. Gives an empty string when it
/// is gone, else why it is not.
pub fn remove_tree(path: &Path) -> String {
    let mut problems = Vec::new();
    remove_opening(path, &mut problems);
    #[cfg(any(unix, windows))]
    if fs::symlink_metadata(path).is_ok() {
        remove_through_folders(path);
    }
    if fs::symlink_metadata(path).is_ok() {
        return problems.into_iter().next().unwrap_or_else(|| "still present".to_string());
    }
    String::new()
}

/// Remove what is left of a tree through open folders, which reach paths too long to name whole, on
/// its own device and following no link.
#[cfg(any(unix, windows))]
fn remove_through_folders(path: &Path) {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return };
    let Ok(folder) = super::write::open_folder(parent, false, 0o700) else { return };
    let Ok(device) = folder.device() else { return };
    folder.remove_on_one_device(name, device, &crate::mount_points::mount_points(), path);
}

/// Give this account back the use of a folder about to be removed, leaving links, files and the folders above it alone.
#[cfg(unix)]
fn open_for_removal(folder: &Path, found: &fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    if found.permissions().mode() & 0o700 != 0o700 {
        let _ = fs::set_permissions(folder, fs::Permissions::from_mode(0o700));
    }
}

#[cfg(not(unix))]
fn open_for_removal(_folder: &Path, _found: &fs::Metadata) {}

fn remove_opening(path: &Path, problems: &mut Vec<String>) {
    let Ok(found) = fs::symlink_metadata(path) else { return };
    let removed = if found.is_dir() {
        open_for_removal(path, &found);
        match fs::read_dir(path) {
            Ok(entries) => entries.flatten().for_each(|entry| remove_opening(&entry.path(), problems)),
            Err(error) => problems.push(format!("{}: {error}", path.display())),
        }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    };
    if let Err(error) = removed {
        problems.push(format!("{}: {error}", path.display()));
    }
}

#[cfg(unix)]
fn user_id() -> Option<u32> {
    Some(crate::account::user_id())
}

#[cfg(not(unix))]
fn user_id() -> Option<u32> {
    None
}

/// Return the local time as `YYYY-MM-DD-HHMMSS-`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn local_stamp() -> String {
    // SAFETY: time with a null pointer only returns the current time.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: an all-zero tm is a valid value of that plain struct.
    let mut parts: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are to locals that outlive the call.
    unsafe { libc::localtime_r(&now, &mut parts) };
    format!("{:04}-{:02}-{:02}-{:02}{:02}{:02}-", parts.tm_year + 1900, parts.tm_mon + 1, parts.tm_mday, parts.tm_hour, parts.tm_min, parts.tm_sec)
}

/// Return the local time as `YYYY-MM-DD-HHMMSS-`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn local_stamp() -> String {
    // SAFETY: an all-zero SYSTEMTIME is a valid value of that plain struct.
    let mut now: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a local the call fills.
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut now) };
    format!("{:04}-{:02}-{:02}-{:02}{:02}{:02}-", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond)
}

/// Releases a run's scratch when it goes out of scope.
pub struct ReleaseOnDrop<'a>(pub &'a Scratch);

impl Drop for ReleaseOnDrop<'_> {
    fn drop(&mut self) {
        let _ = self.0.release();
    }
}
