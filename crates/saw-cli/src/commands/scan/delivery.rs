//! Reads what a `saw scan` command line, its settings, its environment and its terminal ask of the
//! report's delivery, as main's scan reads them.

use std::path::PathBuf;

use saw_engine::policy::Policy;
use saw_platform::env::{Environment, STAYAWAKE_REPORTS_DIR};
use saw_platform::sandbox::paths::tidy;
use saw_platform::terminal::supports_color;
use saw_present::live_output::{LiveOutputAsked, live_output_on};
use saw_present::scan_output::delivery::Delivery;

use super::run::ScanRun;
use crate::arguments::Parsed;

/// The files a run is asked to write: the report bundle's folder and the SARIF log.
pub struct FilesAsked {
    reports_dir: Option<PathBuf>,
    sarif: Option<PathBuf>,
}

/// Read the files a run is asked to write: the folder from `-d`, else `STAYAWAKE_REPORTS_DIR`, else
/// the config, and the SARIF log. Takes the line, environment and policy. Returns them, or a notice.
pub fn files_asked<'p>(parsed: &Parsed, environment: &Environment, policy: &'p Policy) -> Result<FilesAsked, &'p str> {
    let named = |dest: &str| parsed.text(dest).filter(|text| !text.is_empty()).map(|text| tidy(PathBuf::from(text)));
    let reports_dir = match named("reports_dir").or_else(|| environment.path(STAYAWAKE_REPORTS_DIR).map(tidy)) {
        Some(folder) => Some(folder),
        None => policy.reports_dir()?.map(|setting| tidy(PathBuf::from(setting))),
    };
    Ok(FilesAsked { reports_dir, sarif: named("sarif") })
}

/// Read how the report is delivered. Takes the line, what the run needs and the files asked for.
/// Returns the delivery.
pub fn delivery<'a>(parsed: &Parsed, needs: &'a ScanRun, files: &'a FilesAsked) -> Delivery<'a> {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    Delivery {
        json: parsed.flag("json"),
        live: live_output_on(needs.environment, asked, needs.output_is_terminal),
        output_colour: supports_color(needs.environment, needs.output_is_terminal),
        error_colour: supports_color(needs.environment, needs.error_is_terminal),
        sarif: files.sarif.as_deref(),
        reports_dir: files.reports_dir.as_deref(),
        release: needs.release,
    }
}
