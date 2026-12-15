//! Writes the scan report's files as main's `FileSink` and `SarifSink` write them: `latest.json` and
//! `latest.md` into a folder, and the SARIF log, every piece of evidence fingerprinted.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_model::scan_report::ScanReport;
use saw_model::signature_words::SignatureWords;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::write::{AtALink, Mode, WriteError, write_with};

use crate::scan_output::json::render_kept_json;
use crate::scan_output::markdown::render_markdown;
use crate::scan_output::sarif::render_sarif;

/// The name of the bundle's JSON document.
pub const LATEST_JSON: &str = "latest.json";
/// The name of the bundle's Markdown report.
pub const LATEST_MARKDOWN: &str = "latest.md";
/// The mode of a kept JSON document.
const KEPT_JSON_MODE: u32 = 0o600;

/// Write the report bundle into a folder: `latest.json`, replacing a link at its name, then
/// `latest.md`, through a trusted link. Takes the folder, the report and the words. Returns the Markdown file.
pub fn write_bundle(folder: &Path, report: &ScanReport, words: &SignatureWords) -> io::Result<PathBuf> {
    let kept = render_kept_json(report).map_err(io::Error::other)?;
    write_text(&folder.join(LATEST_JSON), &kept, Mode::Set(KEPT_JSON_MODE), AtALink::Replace).map_err(as_io)?;
    let markdown = folder.join(LATEST_MARKDOWN);
    write_text(&markdown, &render_markdown(report, words), Mode::AsAPlainWrite, AtALink::FollowTrusted).map_err(as_io)?;
    Ok(markdown)
}

/// Write the SARIF log, or into a kept folder when its path is reached through a link saw does not
/// follow, and say where. Takes the path, report, words, release, the run's scratch and the error stream.
pub fn write_sarif_log(path: &Path, report: &ScanReport, words: &SignatureWords, release: &str, scratch: &Scratch, err: &mut dyn Write) -> io::Result<()> {
    let log = render_sarif(report, words, release).map_err(io::Error::other)?;
    match write_text(path, &log, Mode::Set(KEPT_JSON_MODE), AtALink::Replace) {
        Ok(()) => writeln!(err, "SARIF written to {}", path.display()),
        Err(WriteError::Redirected(_)) => {
            let kept = scratch.kept_dir("the SARIF log")?.join(path.file_name().unwrap_or_default());
            write_text(&kept, &log, Mode::Set(KEPT_JSON_MODE), AtALink::Replace).map_err(as_io)?;
            writeln!(err, "warning: SARIF path {} is reached through a link saw does not follow; writing it to {} instead", path.display(), kept.display())
        }
        Err(other) => Err(as_io(other)),
    }
}

fn write_text(path: &Path, text: &str, mode: Mode, at_a_link: AtALink) -> Result<(), WriteError> {
    write_with(path, mode, at_a_link, |file| file.write_all(text.as_bytes()))
}

/// Carry a write's failure in an I/O error, a refused link kept inside it. Takes the failure. Returns
/// the error.
fn as_io(error: WriteError) -> io::Error {
    match error {
        WriteError::Io(error) => error,
        other => io::Error::other(other),
    }
}
