//! Follows a link stored in a repository's objects the way a checkout walks it, through the other
//! links the repository stores.

use std::collections::{BTreeMap, BTreeSet, HashSet};

const MOST_LINK_HOPS: u32 = 40;
const MOST_LINK_STATES: u32 = 256;

/// Split a link target into the path components a checkout walks. Takes the target. Returns them,
/// empty and `.` components left out.
fn parts(target: &str) -> Vec<String> {
    target.split('/').filter(|part| !part.is_empty() && *part != ".").map(String::from).collect()
}

/// Give the folder part of a slash-separated path. Takes the path. Returns everything before its
/// last slash, trailing slashes dropped unless it is only slashes.
fn folder_of(path: &str) -> &str {
    let head = &path[..path.rfind('/').map_or(0, |at| at + 1)];
    if head.is_empty() || head.chars().all(|ch| ch == '/') { head } else { head.trim_end_matches('/') }
}

/// Join slash-separated paths, a path that starts with a slash replacing what came before it. Takes
/// the paths. Returns the joined path.
fn joined(paths: &[&str]) -> String {
    let mut path = String::new();
    for part in paths {
        if part.starts_with('/') {
            path = (*part).to_string();
        } else if path.is_empty() || path.ends_with('/') {
            path.push_str(part);
        } else {
            path.push('/');
            path.push_str(part);
        }
    }
    path
}

/// Normalise a slash-separated path: drop empty and `.` components and fold each `..` into the one
/// before it. Takes the path. Returns it, `.` for an empty result.
pub fn normalised(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let leading = if path.starts_with("//") && !path.starts_with("///") { 2 } else { usize::from(path.starts_with('/')) };
    let mut kept: Vec<&str> = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part != ".." || (leading == 0 && kept.is_empty()) || kept.last() == Some(&"..") {
            kept.push(part);
        } else {
            kept.pop();
        }
    }
    let normal = format!("{}{}", "/".repeat(leading), kept.join("/"));
    if normal.is_empty() { ".".to_string() } else { normal }
}

/// One place a walk of a stored link has reached.
struct State {
    walked: Vec<String>,
    pending: Vec<String>,
    left: bool,
    hops: u32,
}

/// List where a stored link can land. Takes the path it is stored at, the target it names and every
/// stored link by path. Returns each landing anchored at the root with whether the walk left the
/// repository, in sorted order.
pub fn landings(path: &str, raw: &str, stored: &BTreeMap<String, Vec<String>>) -> BTreeSet<(String, bool)> {
    let absolute = raw.starts_with('/');
    let start = if absolute { Vec::new() } else { parts(folder_of(path)) };
    let mut states = vec![State { walked: start, pending: parts(raw), left: absolute, hops: MOST_LINK_HOPS }];
    let mut seen: HashSet<(String, u32)> = HashSet::new();
    let mut found = BTreeSet::new();
    let mut budget = MOST_LINK_STATES;
    while let Some(state) = states.pop() {
        if budget == 0 {
            found.insert((normalised(&joined(&["/", folder_of(path), raw])), true));
            break;
        }
        budget -= 1;
        let State { mut walked, mut pending, mut left, hops } = state;
        let mut redirected = false;
        while !pending.is_empty() {
            let part = pending.remove(0);
            if part == ".." {
                if walked.pop().is_none() {
                    left = true;
                }
                continue;
            }
            walked.push(part);
            let here = walked.join("/");
            let Some(targets) = stored.get(&here).filter(|_| !left && hops > 0) else { continue };
            if !seen.insert((here, hops)) {
                continue;
            }
            for target in targets {
                let absolute = target.starts_with('/');
                let walked = if absolute { Vec::new() } else { walked[..walked.len() - 1].to_vec() };
                let pending = parts(target).into_iter().chain(pending.iter().cloned()).collect();
                states.push(State { walked, pending, left: left || absolute, hops: hops - 1 });
            }
            redirected = true;
            break;
        }
        if !redirected {
            found.insert((format!("/{}", walked.join("/")), left));
        }
    }
    found
}
