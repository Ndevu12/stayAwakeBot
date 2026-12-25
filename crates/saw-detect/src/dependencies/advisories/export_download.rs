//! Downloads an ecosystem's OSV export, the only request `saw db update` makes. It names only the
//! ecosystem, never a package the operator uses.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use saw_platform::network::{Request, fetch};

use super::http_status_phrases::http_error;
use super::raised::Raised;

/// Where OSV publishes its per-ecosystem exports.
pub const OSV_EXPORT_BASE: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const USER_AGENT: &str = "StayAwakeBot/1.0 (saw db update)";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Name the address of an ecosystem's export. Takes the ecosystem's name at OSV. Returns the address.
pub fn export_address(bucket: &str) -> String {
    format!("{OSV_EXPORT_BASE}/{bucket}/all.zip")
}

/// Where an update gets each ecosystem's export from: OSV, or an archive a test serves.
pub trait ExportSource {
    /// Save an ecosystem's export archive to a file. Takes the ecosystem's name at OSV and the file.
    /// Returns nothing, or the exception that stops the update.
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised>;
}

/// The exports OSV publishes, downloaded over HTTPS through the system's proxy settings.
pub struct OsvExports {
    /// The environment the proxy is read from, in the operating system's form and its order.
    pub environment: Vec<(OsString, OsString)>,
}

impl ExportSource for OsvExports {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        let request = Request {
            method: "GET".into(),
            url: export_address(bucket),
            headers: vec![("User-Agent".into(), USER_AGENT.into())],
            timeout: DOWNLOAD_TIMEOUT,
            save_to: Some(archive_path.to_path_buf()),
            ..Request::default()
        };
        let response = fetch(&request, &self.environment).map_err(|error| Raised::new("URLError", format!("<urlopen error {error}>")))?;
        if !(200..300).contains(&response.status) {
            return Err(http_error(response.status));
        }
        Ok(())
    }
}
