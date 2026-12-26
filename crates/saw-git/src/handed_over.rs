//! Names the scripts a stand-in hands a command over to, for a stand-in one of them starts in turn.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;

use saw_platform::search_paths::{HOST_PATH_SEPARATOR, os_variable};

use crate::program::{entries, is_a_script};

/// The variable that holds the scripts handed over to, one after the other.
pub const HANDED_OVER_TO: &str = "SAW_GOVERN_HANDED_OVER_TO";

fn named(inherited: &BTreeMap<OsString, OsString>) -> &OsStr {
    os_variable(inherited, HANDED_OVER_TO).unwrap_or_default()
}

/// Tell whether this process runs below a script that a stand-in handed over to.
pub fn runs_below(program: &Path, inherited: &BTreeMap<OsString, OsString>) -> bool {
    entries(named(inherited), HOST_PATH_SEPARATOR).iter().any(|script| Path::new(script) == program) && is_a_script(program)
}

/// Give what the variable holds for a program about to start, none when it stays unchanged. A
/// script joins the list, and any other program ends it.
pub fn handing_over_to(program: &Path, inherited: &BTreeMap<OsString, OsString>) -> Option<OsString> {
    let above = named(inherited);
    if !is_a_script(program) {
        return (!above.is_empty()).then(OsString::new);
    }
    let mut scripts = above.to_os_string();
    if !scripts.is_empty() {
        scripts.push(HOST_PATH_SEPARATOR.to_string());
    }
    scripts.push(program);
    Some(scripts)
}
