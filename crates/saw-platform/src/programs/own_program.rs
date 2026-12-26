//! Notices that an upgrade replaced the program file of a running saw, and goes on with the new one.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::on_path::program_on_path;
use super::{Invocation, RunError, run_in_saws_environment};
use crate::env::Environment;
use crate::own_search_path::for_lookups;

/// The file this process runs, on Linux also when it has no name any more.
const THIS_PROGRAM: &str = "/proc/self/exe";
/// What Linux adds to the path of a file that has no name any more.
const DELETED: &str = " (deleted)";
/// How the answer to `--version` starts, of every program of saw.
const NAMES_SAW: &[u8] = b"saw";
/// How long a new program may take to name its version.
const LONGEST_TRIAL: Duration = Duration::from_secs(20);

/// What tells one finished file from another, and from itself while it is still written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSeen {
    place: PathBuf,
    device: u64,
    number: u64,
    length: u64,
    changed: (i64, i64),
}

impl FileSeen {
    fn is_the_file_of(&self, other: &FileSeen) -> bool {
        (self.device, self.number) == (other.device, other.number)
    }
}

/// The program file of this process, noted when it started.
#[derive(Debug)]
pub struct OwnProgram {
    /// The names that led to this file, then its own place.
    places: Vec<PathBuf>,
    arguments: Vec<OsString>,
    /// The file that runs, None where a later one is not started.
    runs: Option<FileSeen>,
    did_not_start: Option<FileSeen>,
    seen_before: Option<FileSeen>,
}

impl OwnProgram {
    /// Note the file and the arguments this process was started with.
    pub fn noted() -> OwnProgram {
        let (place, replaced_already) = place_of_this_program().unzip();
        let runs = program_at(&[if replaced_already == Some(true) { PathBuf::from(THIS_PROGRAM) } else { place.clone().unwrap_or_default() }]);
        OwnProgram::running(runs, place.into_iter().chain(name_started_by()).collect(), std::env::args_os().skip(1).collect())
    }

    /// Note the file at the first of some places, and which of the others are names of it.
    pub fn at(places: Vec<PathBuf>, arguments: Vec<OsString>) -> OwnProgram {
        OwnProgram::running(program_at(&places[..1]), places, arguments)
    }

    fn running(file: Option<FileSeen>, mut own_place: Vec<PathBuf>, arguments: Vec<OsString>) -> OwnProgram {
        let is_this_program = |place: &PathBuf| program_at(std::slice::from_ref(place)).zip(file.as_ref()).is_some_and(|(there, file)| there.is_the_file_of(file));
        let names = own_place.split_off(own_place.len().min(1));
        let places = names.into_iter().filter(is_this_program).chain(own_place).collect();
        OwnProgram { places, arguments, runs: file.filter(|_| !runs_as_an_administrator()), did_not_start: None, seen_before: None }
    }

    /// Tell whether another saw has taken its place: two looks in a row show the same file, and it names its version. A file that
    /// does not is left alone from then on, unless an installer still holds it open.
    pub fn was_replaced(&mut self) -> bool {
        let Some(runs) = &self.runs else { return false };
        let now = program_at(&self.places).filter(|now| !now.is_the_file_of(runs) && self.did_not_start.as_ref() != Some(now));
        let is_finished = now.is_some() && now == self.seen_before;
        self.seen_before = now;
        let Some(new) = self.seen_before.as_ref().filter(|_| is_finished) else { return false };
        let answered = tried(&new.place);
        if answered.as_ref().is_err_and(|error| error.kind() != io::ErrorKind::ExecutableFileBusy) {
            self.did_not_start = self.seen_before.take();
        }
        answered.is_ok()
    }

    /// Run the new program in place of this process, with its arguments, input and output, where the file is still the one that
    /// named its version.
    pub fn go_on_with_the_new_one(&mut self) {
        let Some(new) = self.seen_before.take() else { return };
        if program_at(&self.places).as_ref() == Some(&new) && run_in_place(&new.place, &self.arguments).kind() != io::ErrorKind::ExecutableFileBusy {
            self.did_not_start = Some(new);
        }
    }
}

/// Ask a program for its version, to see that it is saw and whole enough to run.
fn tried(program: &Path) -> io::Result<()> {
    let asked = Invocation { program: program.to_path_buf(), args: vec!["--version".to_string()], timeout: LONGEST_TRIAL, ..Invocation::default() };
    match run_in_saws_environment(&asked) {
        Ok(done) if done.succeeded() && done.stdout.starts_with(NAMES_SAW) => Ok(()),
        Err(RunError::NotStarted(error)) => Err(error),
        Ok(_) | Err(_) => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Find the file at the name this process was started by, looked up like a terminal does.
fn name_started_by() -> Option<PathBuf> {
    let name = PathBuf::from(std::env::args_os().next()?);
    if name.is_absolute() { Some(name) } else { program_on_path(name.to_str()?, &for_lookups(&Environment::from_process())) }
}

/// Find where the file of this process lies, and whether another file, or none, lies there by now.
fn place_of_this_program() -> Option<(PathBuf, bool)> {
    let place = std::env::current_exe().ok()?;
    let is_there = std::fs::symlink_metadata(&place).is_ok();
    let gone_from = place.to_str().and_then(|place| place.strip_suffix(DELETED)).filter(|_| cfg!(target_os = "linux") && !is_there).map(PathBuf::from);
    Some(gone_from.map_or((place, false), |place| (place, true)))
}

/// Run a file in place of this process, and give why the system could not run it. No shell is tried on it, which `execvp` does.
#[cfg(unix)]
#[allow(unsafe_code)]
fn run_in_place(place: &Path, arguments: &[OsString]) -> io::Error {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let words = std::iter::once(place.as_os_str()).chain(arguments.iter().map(OsString::as_os_str));
    let Ok(words) = words.map(|word| CString::new(word.as_bytes())).collect::<Result<Vec<_>, _>>() else { return io::ErrorKind::InvalidInput.into() };
    let ends_with_null: Vec<*const libc::c_char> = words.iter().map(|word| word.as_ptr()).chain([std::ptr::null()]).collect();
    // SAFETY: every pointer is to a NUL-terminated word that outlives the call, and the list ends with a null pointer.
    unsafe { libc::execv(words[0].as_ptr(), ends_with_null.as_ptr()) };
    io::Error::last_os_error()
}

#[cfg(not(unix))]
fn run_in_place(_place: &Path, _arguments: &[OsString]) -> io::Error {
    io::ErrorKind::Unsupported.into()
}

/// Look at the first of some places that holds a program the operator or an administrator put there.
#[cfg(unix)]
fn program_at(places: &[PathBuf]) -> Option<FileSeen> {
    use std::os::unix::fs::MetadataExt;
    let (place, found) = places.iter().find_map(|place| Some((place, std::fs::metadata(place).ok()?)))?;
    let is_a_program = found.is_file() && found.mode() & 0o100 != 0;
    (is_a_program && [0, crate::account::effective_user_id()].contains(&found.uid())).then(|| FileSeen {
        place: place.clone(),
        device: found.dev(),
        number: found.ino(),
        length: found.len(),
        changed: (found.mtime(), found.mtime_nsec()),
    })
}

#[cfg(not(unix))]
fn program_at(_places: &[PathBuf]) -> Option<FileSeen> {
    None
}

/// Tell whether this process runs with an administrator's rights, which a file someone else can replace must not get.
fn runs_as_an_administrator() -> bool {
    #[cfg(unix)]
    return crate::account::effective_user_id() == 0;
    #[cfg(not(unix))]
    return true;
}
