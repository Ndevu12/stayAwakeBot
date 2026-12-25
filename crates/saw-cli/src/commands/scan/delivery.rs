//! Reads what a `saw scan` command line, its settings, its environment and its terminal ask of the
//! report's delivery, as main's scan reads them.

use std::path::PathBuf;

use saw_engine::policy::Policy;
use saw_platform::env::{Environment, STAYAWAKE_REPORTS_DIR};
use saw_platform::sandbox::paths::tidy;
use saw_platform::terminal::supports_color;
use saw_present::live_output::environment_asked;
use saw_present::scan_output::alerts::{AlertSettings, Alerting};
use saw_present::scan_output::delivery::{Delivery, Paging};
use saw_ui::live_output::{LiveOutputAsked, live_output_on};
use saw_utils::local_time::Now;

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
    let named = |dest: &str| parsed.path(dest).filter(|named| !named.as_os_str().is_empty()).map(|named| tidy(named.to_path_buf()));
    let reports_dir = match named("reports_dir").or_else(|| environment.path(STAYAWAKE_REPORTS_DIR).map(tidy)) {
        Some(folder) => Some(folder),
        None => policy.reports_dir()?.map(|setting| tidy(PathBuf::from(setting))),
    };
    Ok(FilesAsked { reports_dir, sarif: named("sarif") })
}

/// Read how the report is delivered: the terminal report goes through the pager when `--pager` is
/// given, standard output shows live output and no JSON is asked for, with the alerts `--alert` asks for.
pub fn delivery<'a>(parsed: &Parsed, needs: &'a ScanRun, files: &'a FilesAsked, alerts: Option<Alerting<'a>>) -> Delivery<'a> {
    let asked = LiveOutputAsked { on: parsed.flag("force_stream"), off: parsed.flag("no_stream") };
    let json = parsed.flag("json");
    let live = live_output_on(asked, environment_asked(needs.environment), needs.output_is_terminal);
    Delivery {
        json,
        live,
        output_colour: supports_color(needs.environment, needs.output_is_terminal),
        error_colour: supports_color(needs.environment, needs.error_is_terminal),
        sarif: files.sarif.as_deref(),
        reports_dir: files.reports_dir.as_deref(),
        release: needs.release,
        paging: (parsed.flag("pager") && live && !json).then_some(Paging { environment: needs.environment, pager: needs.pager }),
        alerts,
    }
}

/// Read where alerts go: the GitHub token and repository and the Slack webhook in the environment,
/// with the moment they are sent.
pub fn alert_settings(environment: &Environment, now: Now) -> AlertSettings {
    AlertSettings { token: environment.github_token(), repository: environment.github_slug(), slack_webhook: environment.slack_webhook(), now }
}
