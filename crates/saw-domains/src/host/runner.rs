//! Reports a self-hosted GitHub Actions runner installed or registered on this host. Read-only.

use std::path::{Path, PathBuf, MAIN_SEPARATOR_STR};
use std::time::Duration;

use saw_platform::files::presence::{grade, name_text, Grade};
use saw_platform::programs::printed::printed_text;
use saw_utils::characters::is_alpha;
use saw_utils::program_text::{split_lines, words};

use super::models::{could_not_read, HygieneIssue, WIPER_NOTE};

const LISTING_TIME_LIMIT: Duration = Duration::from_secs(10);
const SYSTEMCTL_SCOPES: [&str; 2] = ["--system", "--user"];
const SYSTEMCTL_VERBS: [&str; 2] = ["list-units", "list-unit-files"];

/// Reads one service listing. Takes the command line. Returns its output, or None when the program
/// is absent or refuses.
pub type ListingReader<'a> = &'a dyn Fn(&[String]) -> Option<String>;

/// One service listing the check reads: its name, its command line, and the column labels sit in.
#[derive(Debug, Clone)]
pub struct ServiceListing {
    pub name: String,
    pub argv: Vec<String>,
    pub fields: fn(&str) -> Vec<&str>,
}

/// List the folders a runner may be installed in. Takes the home folder. Returns the two under the
/// home folder first, then the two system-wide ones.
pub fn runner_dir_candidates(home: &Path) -> Vec<PathBuf> {
    let home: PathBuf = home.components().collect();
    let system_folder = |parts: &[&str]| PathBuf::from(format!("{MAIN_SEPARATOR_STR}{}", parts.join(MAIN_SEPARATOR_STR)));
    vec![home.join("actions-runner"), home.join("runner"), system_folder(&["opt", "actions-runner"]), system_folder(&["actions-runner"])]
}

/// List the runner folders that sit under the home folder. Takes the home folder. Returns them.
pub fn user_runner_dirs(home: &Path) -> Vec<PathBuf> {
    let home: PathBuf = home.components().collect();
    runner_dir_candidates(&home).into_iter().filter(|dir| dir.starts_with(&home)).collect()
}

/// Find the first folder holding a readable runner config. Takes the candidate folders. Returns
/// that folder, or None, and every config that is there but could not be read.
pub fn installed_runner_dir(candidates: &[PathBuf]) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut unread = Vec::new();
    let mut found = None;
    for dir in candidates {
        let marker = dir.join(".runner");
        match grade(&marker) {
            Grade::Unverified => unread.push(marker),
            Grade::Readable if found.is_none() => found = Some(dir.clone()),
            _ => {}
        }
    }
    (found, unread)
}

/// Tell whether a service label names a registered runner. Takes the label. Returns the answer.
pub fn is_runner_label(name: &str) -> bool {
    name.starts_with("actions.runner.")
}

/// Tell whether a listing field looks like a service label: dotted, with an alphabetic part, and
/// not a path or a setting. Takes the field. Returns the answer.
pub fn label_shaped(field: &str) -> bool {
    if !field.contains('.') || field.starts_with('.') || field.ends_with('.') {
        return false;
    }
    if field.contains(['/', '\\', '=']) {
        return false;
    }
    field.replace('-', "_").split('.').any(|part| !part.is_empty() && part.chars().all(is_alpha))
}

/// Pick the label column of each `launchctl list` row after the header. Takes the output. Returns
/// the fields.
pub fn launchctl_fields(output: &str) -> Vec<&str> {
    split_lines(output).into_iter().skip(1).filter_map(|line| words(line).last().copied()).collect()
}

/// Pick the label column of each `systemctl` row. Takes the output. Returns the fields.
pub fn systemctl_fields(output: &str) -> Vec<&str> {
    split_lines(output).into_iter().filter_map(|line| words(line).first().copied()).collect()
}

/// List every service listing the check and its readability question read. Returns launchd's, then
/// systemd's in system and user scope, each for running and installed units.
pub fn service_listings() -> Vec<ServiceListing> {
    let mut listings =
        vec![ServiceListing { name: "launchctl".into(), argv: vec!["launchctl".into(), "list".into()], fields: launchctl_fields }];
    for scope in SYSTEMCTL_SCOPES {
        for verb in SYSTEMCTL_VERBS {
            let argv = ["systemctl", scope, verb, "--type=service", "--all", "--no-legend", "--plain"];
            listings.push(ServiceListing {
                name: format!("systemctl {} {verb}", scope.trim_start_matches('-')),
                argv: argv.iter().map(|arg| arg.to_string()).collect(),
                fields: systemctl_fields,
            });
        }
    }
    listings
}

/// Run a listing program on this machine. Takes its command line. Returns its output as text, or
/// None when it is absent, fails or runs past its time limit.
pub fn read_listing(argv: &[String]) -> Option<String> {
    printed_text(argv, LISTING_TIME_LIMIT)
}

/// Write a path in the text main's report prints for it, with a space for each byte that is not
/// UTF-8. Takes the path. Returns the text.
pub fn path_as_reported(path: &Path) -> String {
    name_text(path.as_os_str()).code_points().into_iter().map(|point| char::from_u32(point).unwrap_or(' ')).collect()
}

/// List the registered runner service labels. Takes the listing reader. Returns the labels, each
/// once, in the order first seen.
pub fn runner_services(read: ListingReader) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for listing in service_listings() {
        let Some(output) = read(&listing.argv) else { continue };
        for field in (listing.fields)(&output).into_iter().filter(|field| is_runner_label(field)) {
            if !found.iter().any(|seen| seen == field) {
                found.push(field.to_string());
            }
        }
    }
    found
}

/// Ask whether the label column is still where the check reads it. Takes the listing reader.
/// Returns what keeps a registered runner service from being seen, or None when nothing does.
pub fn services_predicate(read: ListingReader) -> Option<String> {
    let mut answered = 0;
    let mut with_rows = 0;
    for listing in service_listings() {
        let Some(output) = read(&listing.argv) else { continue };
        answered += 1;
        let rows = (listing.fields)(&output);
        if rows.is_empty() {
            continue;
        }
        with_rows += 1;
        if rows.iter().filter(|field| label_shaped(field)).count() * 2 <= rows.len() {
            return Some(format!(
                "This host's `{}` output is not in a form this check can read, so a runner registered as a service would not have been seen.",
                listing.name
            ));
        }
    }
    (answered > 0 && with_rows == 0).then(|| {
        "The service managers on this host answered with nothing to read, so a runner registered as a service would not have been seen."
            .to_string()
    })
}

/// Report a self-hosted runner installed or registered on this host. Takes the candidate folders and
/// the listing reader. Returns the finding with any unreadable config after it, only the unreadable
/// config, or nothing.
pub fn check_runner_persistence(candidates: &[PathBuf], read: ListingReader) -> Vec<HygieneIssue> {
    let (runner_dir, unread) = installed_runner_dir(candidates);
    let mut services = runner_services(read);
    let shown: Vec<String> = unread.iter().map(|path| path_as_reported(path)).collect();
    let extra: Vec<HygieneIssue> = if shown.is_empty() { Vec::new() } else { vec![could_not_read(&shown)] };
    if runner_dir.is_none() && services.is_empty() {
        return extra;
    }
    let mut place = Vec::new();
    if let Some(dir) = &runner_dir {
        place.push(format!("install at {} (.runner config present)", path_as_reported(dir)));
    }
    if !services.is_empty() {
        services.sort();
        place.push(format!("registered service(s): {}", services.join(", ")));
    }
    let mut issues = vec![HygieneIssue::new(
        "self-hosted-runner-persistence",
        "warning",
        "Self-hosted GitHub Actions runner registered on this host",
        &format!(
            "A self-hosted runner is installed/registered — {}. If you did not set this up, it runs attacker workflows and survives credential rotation.",
            place.join("; ")
        ),
        &format!(
            "Do NOT rotate credentials first. Remove the registration (./config.sh remove) and service, rebuild from a known-clean image, then rotate LAST: {WIPER_NOTE}."
        ),
    )];
    issues.extend(extra);
    issues
}
