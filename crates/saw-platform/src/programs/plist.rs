//! Converts a property list file, binary or XML, to XML text with the system's `plutil`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{run, Invocation, RunError};

/// Where macOS keeps `plutil`.
pub const PLUTIL: &str = "/usr/bin/plutil";
/// The longest one conversion may take.
const CONVERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a property list was not converted.
#[derive(Debug)]
pub enum PlistNotConverted {
    /// `plutil` could not be run, or did not finish in time.
    NotRun(RunError),
    /// `plutil` ran and refused the file, with its exit code and what it printed on standard error.
    Refused { code: Option<i32>, message: String },
    /// `plutil` printed text that is not UTF-8.
    NotText,
}

impl std::fmt::Display for PlistNotConverted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlistNotConverted::NotRun(error) => write!(f, "plutil {error}"),
            PlistNotConverted::Refused { code, message } => write!(f, "plutil exited with {code:?}: {message}"),
            PlistNotConverted::NotText => write!(f, "plutil printed text that is not UTF-8"),
        }
    }
}

impl std::error::Error for PlistNotConverted {}

/// Convert a property list file to XML text. Takes the `plutil` program and the file. Returns the
/// XML, or why it was not converted.
pub fn plist_as_xml_with(plutil: &Path, file: &Path) -> Result<String, PlistNotConverted> {
    let invocation = Invocation {
        program: plutil.to_path_buf(),
        args: ["-convert", "xml1", "-o", "-"].map(String::from).to_vec(),
        paths: vec![file.as_os_str().to_os_string()],
        timeout: CONVERSION_TIMEOUT,
        ..Invocation::default()
    };
    let done = run(&invocation).map_err(PlistNotConverted::NotRun)?;
    if !done.succeeded() {
        return Err(PlistNotConverted::Refused { code: done.code, message: String::from_utf8_lossy(&done.stderr).trim().to_string() });
    }
    String::from_utf8(done.stdout).map_err(|_| PlistNotConverted::NotText)
}

/// Convert a property list file to XML text with the system's `plutil`. Takes the file. Returns the
/// XML, or why it was not converted.
pub fn plist_as_xml(file: &Path) -> Result<String, PlistNotConverted> {
    plist_as_xml_with(&PathBuf::from(PLUTIL), file)
}
