//! Chooses the configuration file a Windows `openssl` reads, never one from where it was started.

use std::ffi::OsString;
use std::path::Path;

use super::location::resolved;

pub const OPENSSL_CONF: &str = "OPENSSL_CONF";
const MSYS_RUNTIME: &str = "msys-2.0.dll";
const EMPTY_CONFIGURATION: &str = "NUL";

/// Choose the configuration for an `openssl` on Windows from where it resolves: its install's own
/// file, else the null device for a native one. Takes its path. Returns the file, or why not.
pub fn configuration_for(openssl: &Path) -> Result<OsString, String> {
    let openssl = &resolved(openssl).ok_or_else(|| missing(openssl))?;
    let folder = openssl.parent().ok_or_else(|| missing(openssl))?;
    let install = folder.parent().ok_or_else(|| missing(openssl))?;
    if folder.join(MSYS_RUNTIME).is_file() {
        let own = install.join("ssl").join("openssl.cnf");
        return if own.is_file() { Ok(own.into_os_string()) } else { Err(missing(openssl)) };
    }
    let own = install.join("etc").join("ssl").join("openssl.cnf");
    Ok(if own.is_file() { own.into_os_string() } else { OsString::from(EMPTY_CONFIGURATION) })
}

fn missing(openssl: &Path) -> String {
    format!("the openssl at {} has no configuration file of its own beside it", openssl.display())
}
