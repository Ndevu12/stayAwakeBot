//! Tells who an autorun entry's program is statically attributable to, without seeing which
//! process put it there.

use std::collections::BTreeMap;
use std::path::Path;

use saw_platform::env::Environment;
use saw_platform::files::Disk;
use saw_platform::os_text::os_text;
use saw_platform::programs::Asker;
use saw_utils::pathsafe::{comparable_windows_path, is_windows_path};
use saw_utils::patterns::PatternError;
use saw_utils::posix_paths::{code_points, normalised};
use saw_utils::program_text::{decoded_text, split_lines, stripped};

/// The location of an entry that is a git hook.
pub const GIT_HOOK_LOCATION: &str = "git-hook";

const TRUSTED_PREFIXES: [&str; 9] =
    ["/usr/", "/bin/", "/sbin/", "/opt/homebrew/", "/usr/local/", "/System/", "/Library/Apple/", "/nix/store/", "/opt/local/"];
const UNTRUSTED_ROOTS: [&str; 4] = ["/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"];
const UNTRUSTED_PARTS: [&str; 6] = ["node_modules", ".npm", ".cache", ".claude", ".npm-global", ".cursor"];
const WINDOWS_TRUSTED: [&str; 9] = [
    "c:/windows/", "c:/program files/", "c:/program files (x86)/", "%systemroot%/", "%windir%/", "%programfiles%/",
    "%programfiles(x86)%/", "/systemroot/", "system32/",
];
const WINDOWS_UNTRUSTED_ROOTS: [&str; 6] = ["%temp%/", "%tmp%/", "%localappdata%/temp/", "%public%/", "c:/windows/temp/", "c:/users/public/"];
const WINDOWS_UNTRUSTED_PARTS: [&str; 3] = ["appdata/local/temp", "downloads", "$recycle.bin"];
const BREW_CELLARS: [&str; 3] = ["/opt/homebrew/cellar/", "/usr/local/cellar/", "/home/linuxbrew/.linuxbrew/cellar/"];

/// Where a program lives, graded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathClass {
    Trusted,
    Untrusted,
    Unknown,
}

impl PathClass {
    /// Name the grade in a report's words. Returns the name.
    pub fn as_str(self) -> &'static str {
        match self {
            PathClass::Trusted => "trusted",
            PathClass::Untrusted => "untrusted",
            PathClass::Unknown => "unknown",
        }
    }
}

/// What an entry's referenced program is statically attributable to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub exec_class: PathClass,
    pub owner: Option<String>,
    pub signed: Option<bool>,
}

impl Attribution {
    /// Tell whether a package or app owns the program, or it runs from a trusted folder and is not
    /// proven unsigned. Returns the answer.
    pub fn attributed(&self) -> bool {
        self.owner.as_deref().is_some_and(|owner| !owner.is_empty()) || (self.exec_class == PathClass::Trusted && self.signed != Some(false))
    }
}

/// The parts of an autorun entry its attribution reads.
pub struct AutorunEntry<'a> {
    pub location: &'a str,
    pub path: &'a Path,
    pub exec_path: Option<&'a str>,
    pub script: &'a str,
}

/// Tells what saw itself placed on this machine.
pub trait SawsOwn {
    /// Tell whether a hook script's text is exactly the hook saw installs. Takes the text.
    /// Returns the answer.
    fn is_installed_hook(&self, script: &str) -> bool;
    /// Tell whether a path is the scheduled item saw placed, unchanged. Takes the path. Returns
    /// the answer.
    fn is_saws_schedule(&self, path: &Path) -> bool;
}

/// What attribution asks of this machine.
pub struct Machine<'a> {
    pub env: &'a Environment,
    pub disk: &'a dyn Disk,
    pub programs: &'a dyn Asker,
    pub saws_own: &'a dyn SawsOwn,
}

fn text_of(points: &[u32]) -> String {
    points.iter().filter_map(|point| char::from_u32(*point)).collect()
}

/// Expand a leading `~` and normalise a path as main does. Takes the path and the disk. Returns it.
fn normalised_path(exec_path: &str, disk: &dyn Disk) -> String {
    text_of(&normalised(&code_points(&disk.expand_user(exec_path))))
}

fn holds_part(low: &str, parts: &[&str]) -> bool {
    parts.iter().any(|part| low.contains(&format!("/{part}/")) || low.ends_with(&format!("/{part}")))
}

/// Hold every variable in the text a `%VARIABLE%` expands to, read in the operating system's form:
/// a value that is not UTF-8 is still expanded, each byte that is not text written in the
/// replacement character. Like the lone surrogate Python keeps there, that character matches none
/// of the folder names a path is graded by. Takes the environment. Returns the variables.
fn expandable_variables(env: &Environment) -> BTreeMap<String, String> {
    env.os_variables().iter().map(|(name, value)| (os_text(name).with_surrogates_replaced(), os_text(value).with_surrogates_replaced())).collect()
}

/// Grade where a program lives. Takes its path, the environment and the disk. Returns the grade.
pub fn classify_path(exec_path: &str, env: &Environment, disk: &dyn Disk) -> Result<PathClass, PatternError> {
    if is_windows_path(exec_path)? {
        let low = comparable_windows_path(exec_path, &expandable_variables(env))?;
        if WINDOWS_UNTRUSTED_ROOTS.iter().any(|root| low.starts_with(root)) || holds_part(&low, &WINDOWS_UNTRUSTED_PARTS) {
            return Ok(PathClass::Untrusted);
        }
        return Ok(if WINDOWS_TRUSTED.iter().any(|root| low.starts_with(root)) { PathClass::Trusted } else { PathClass::Unknown });
    }
    if cfg!(windows) {
        return Ok(PathClass::Unknown);
    }
    let path = normalised_path(exec_path, disk);
    if TRUSTED_PREFIXES.iter().any(|prefix| path.starts_with(prefix)) || path.contains(".app/") {
        return Ok(PathClass::Trusted);
    }
    let low = path.to_lowercase();
    if UNTRUSTED_ROOTS.iter().any(|root| low.starts_with(root)) || holds_part(&low, &UNTRUSTED_PARTS) {
        return Ok(PathClass::Untrusted);
    }
    Ok(PathClass::Unknown)
}

fn printed(programs: &dyn Asker, argv: &[&str]) -> Option<(bool, String)> {
    let argv: Vec<String> = argv.iter().map(|word| word.to_string()).collect();
    programs.ask(&argv).map(|finished| (finished.succeeded(), decoded_text(&finished.stdout)))
}

/// Name the system package that owns a program: dpkg's answer, then rpm's. Takes the path and
/// the programs. Returns the package, or none.
fn package_owner(exec_path: &str, programs: &dyn Asker) -> Option<String> {
    if let Some((true, out)) = printed(programs, &["dpkg", "-S", exec_path])
        && !stripped(&out).is_empty()
    {
        let owner = stripped(out.split(':').next().unwrap_or(""));
        return (!owner.is_empty()).then(|| owner.to_string());
    }
    if let Some((true, out)) = printed(programs, &["rpm", "-qf", exec_path])
        && !out.to_lowercase().contains("not owned")
        && !stripped(&out).is_empty()
    {
        return split_lines(stripped(&out)).first().map(|line| line.to_string());
    }
    None
}

/// Name the Homebrew formula whose keg a program resolves into. Takes the path and the disk.
/// Returns the formula, or none.
fn homebrew_owner(exec_path: &str, disk: &dyn Disk) -> Option<String> {
    if cfg!(windows) {
        return None;
    }
    let resolved = disk.real_path(&normalised_path(exec_path, disk)).to_lowercase();
    let rest = BREW_CELLARS.iter().find_map(|cellar| resolved.strip_prefix(cellar))?;
    let formula = rest.split('/').next().unwrap_or("");
    Some(if formula.is_empty() { "homebrew".to_string() } else { formula.to_string() })
}

/// Tell whether a program is signed by an identity Apple vouched for, on macOS. Takes the path and
/// the machine. Returns the answer, none elsewhere or when it could not be checked.
fn codesigned(exec_path: &str, machine: &Machine<'_>) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let path = normalised_path(exec_path, machine.disk);
    if !machine.disk.is_regular_file(&path) {
        return None;
    }
    let argv = ["codesign".to_string(), "--verify".to_string(), "-R=anchor apple generic".to_string(), path];
    machine.programs.ask(&argv).map(|finished| finished.succeeded())
}

/// Attribute one entry's referenced program. Takes the entry and the machine. Returns the
/// attribution, unknown and unowned for an entry that runs no program.
pub fn attribute(entry: &AutorunEntry<'_>, machine: &Machine<'_>) -> Result<Attribution, PatternError> {
    let Some(exec_path) = entry.exec_path.filter(|path| !path.is_empty()) else {
        return Ok(Attribution { exec_class: PathClass::Unknown, owner: None, signed: None });
    };
    let exec_class = classify_path(exec_path, machine.env, machine.disk)?;
    let saws = || Ok(Attribution { exec_class, owner: Some("saw".to_string()), signed: None });
    if entry.location == GIT_HOOK_LOCATION && machine.saws_own.is_installed_hook(entry.script) {
        return saws();
    }
    if exec_class != PathClass::Untrusted && machine.saws_own.is_saws_schedule(entry.path) {
        return saws();
    }
    let owner = homebrew_owner(exec_path, machine.disk).or_else(|| package_owner(exec_path, machine.programs));
    Ok(Attribution { exec_class, owner, signed: codesigned(exec_path, machine) })
}
