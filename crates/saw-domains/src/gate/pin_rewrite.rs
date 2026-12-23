//! Moves the SAW Guard steps of a workflow to a release: each step's commit, and the inputs the
//! release decides taken out, every other line kept.

use std::ops::Range;
use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::patterns::{Compiled, Found, Pattern};

use super::constants::SAW_GUARD_ACTION;
use super::freshness::older;
use super::release_pin::ReleasePin;

/// The inputs of the action a release decides itself.
pub const DECIDED_BY_THE_RELEASE: [&str; 2] = ["version", "pr-comment"];

/// The variable that holds the commit a workflow reads its hash lock at.
pub const LOCK_COMMIT_KEY: &str = "SAW_GUARD_COMMIT";

static USES_LINE: Compiled = LazyLock::new(|| Pattern::new(r#"(?im)^(?P<pre>[ \t]*(?:-[ \t]+)?uses:[ \t]*)['"]?Ndevu12/SAW_GUARD@\S+.*$"#));
static LOCK_COMMIT: Compiled = LazyLock::new(|| Pattern::new(r"(?m)^(?P<pre>[ \t]+SAW_GUARD_COMMIT:[ \t]+)(?P<commit>[0-9A-Fa-f]{40})$"));
static INSTALLED_VERSION: Compiled = LazyLock::new(|| Pattern::new(r#"(?P<pre>pip install stayawakebot==)(?P<held>[0-9]+\.[0-9]+\.[0-9]+)(?![0-9A-Za-z.*+!_-])"#));

/// A workflow's text moved to a release, with the pins it now holds and the inputs taken out, each as its line reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MovedSteps {
    pub text: String,
    pub pins: Vec<String>,
    pub taken_out: Vec<String>,
}

/// Replace each match, its first group kept ahead of what is written, leaving the text when the search stops.
fn rewritten(pattern: &Compiled, text: &str, written: &str) -> String {
    let mut with = |found: &Found<'_>| format!("{}{written}", found.group(1).unwrap_or_default());
    pattern.as_ref().ok().and_then(|pattern| pattern.replace_all(text, &mut with).ok()).unwrap_or_else(|| text.to_string())
}

/// Tell whether every hash lock a workflow installs saw from is the one of a commit.
pub fn installs_from(text: &str, commit: &str) -> bool {
    let found = LOCK_COMMIT.as_ref().ok().and_then(|pattern| pattern.find_all(text).ok()).unwrap_or_default();
    found.iter().all(|found| found.group(2).is_some_and(|held| held.eq_ignore_ascii_case(commit)))
}

/// Name the saw a release installs in each `pip install` of a text that names an older one.
pub fn installed_at(text: &str, pin: &ReleasePin) -> String {
    let mut newer = |found: &Found<'_>| {
        let (before, held) = (found.group(1).unwrap_or_default(), found.group(2).unwrap_or_default());
        format!("{before}{}", if older(held, &pin.scanner) { &pin.scanner } else { held })
    };
    INSTALLED_VERSION.as_ref().ok().and_then(|pattern| pattern.replace_all(text, &mut newer).ok()).unwrap_or_else(|| text.to_string())
}

/// Move every SAW Guard step of a workflow to a release.
pub fn moved_to(text: &str, pin: &ReleasePin) -> MovedSteps {
    let comment = pin.tag.as_ref().map(|tag| format!("  # {tag}")).unwrap_or_default();
    let uses = format!("{SAW_GUARD_ACTION}@{}{comment}", pin.commit);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut kept = vec![true; lines.len()];
    let (mut pins, mut taken_out) = (Vec::new(), Vec::new());
    for at in 0..lines.len() {
        if !is_match_at_start(&USES_LINE, lines[at]) {
            continue;
        }
        remember(&mut pins, &rewritten(&USES_LINE, lines[at], &uses));
        for input in decided_inputs(&lines, at) {
            remember(&mut taken_out, lines[input.lines.start]);
            input.lines.for_each(|line| kept[line] = false);
            input.heading.into_iter().for_each(|line| kept[line] = false);
        }
    }
    let left: String = lines.iter().zip(&kept).filter(|(_, kept)| **kept).map(|(line, _)| *line).collect();
    let pinned = rewritten(&LOCK_COMMIT, &rewritten(&USES_LINE, &left, &uses), &pin.commit);
    MovedSteps { text: installed_at(&pinned, pin), pins, taken_out }
}

/// Add a line, trimmed, unless it is listed already.
fn remember(lines: &mut Vec<String>, line: &str) {
    let line = line.trim_matches(is_space).to_string();
    if !lines.contains(&line) {
        lines.push(line);
    }
}

fn is_match_at_start(pattern: &Compiled, line: &str) -> bool {
    pattern.as_ref().ok().is_some_and(|pattern| pattern.is_match_at_start(line).unwrap_or(false))
}

/// The lines of an input a step loses, and its `with:` line when no other input is left under it.
struct TakenInput {
    lines: Range<usize>,
    heading: Option<usize>,
}

/// Find the inputs a release decides in the step whose `uses:` sits on a line, none for a step written another way.
fn decided_inputs(lines: &[&str], uses: usize) -> Vec<TakenInput> {
    let Some((column, step)) = step_around(lines, uses) else { return Vec::new() };
    let Some(heading) = step.clone().find(|at| key_column(lines[*at]) == Some(column) && key_of(lines[*at]) == Some("with")) else { return Vec::new() };
    let below = heading + 1..(heading + 1..step.end).find(|at| indent(lines[*at]).is_some_and(|indent| indent <= column)).unwrap_or(step.end);
    let Some(inputs_at) = below.clone().find_map(|at| indent(lines[at])) else { return Vec::new() };
    let starts: Vec<usize> = below.clone().filter(|at| indent(lines[*at]) == Some(inputs_at)).collect();
    let decided = |at: &usize| key_of(lines[*at]).is_some_and(|name| DECIDED_BY_THE_RELEASE.iter().any(|decided| name.eq_ignore_ascii_case(decided)));
    let none_left = starts.iter().all(decided);
    starts.iter().filter(|at| decided(at)).map(|at| {
        let end = (at + 1..below.end).find(|next| indent(lines[*next]).is_none_or(|indent| indent <= inputs_at)).unwrap_or(below.end);
        TakenInput { lines: *at..end, heading: none_left.then_some(heading) }
    }).collect()
}

/// Find the lines of the step around one of its keys, and the column its keys start at.
fn step_around(lines: &[&str], at: usize) -> Option<(usize, Range<usize>)> {
    let column = key_column(lines[at])?;
    let within = |line: &str| indent(line).is_none_or(|indent| indent >= column);
    let first = (0..=at).rev().find(|line| !within(lines[*line]))?;
    if key_column(lines[first]) != Some(column) {
        return None;
    }
    let end = (at + 1..lines.len()).find(|line| !within(lines[*line])).unwrap_or(lines.len());
    Some((column, first..end))
}

/// Count the blanks a line starts with, none for a blank or comment line.
fn indent(line: &str) -> Option<usize> {
    let text = line.trim_start_matches([' ', '\t']);
    (!text.trim().is_empty() && !text.starts_with('#')).then_some(line.len() - text.len())
}

/// Give the column a line's key starts at, past the dash of a list item.
fn key_column(line: &str) -> Option<usize> {
    let indent = indent(line)?;
    let after_dash = line[indent..].strip_prefix('-').filter(|rest| rest.starts_with([' ', '\t']));
    Some(after_dash.map_or(indent, |rest| line.len() - rest.trim_start_matches([' ', '\t']).len()))
}

/// Read the key a line starts with, its quotes left out.
fn key_of(line: &str) -> Option<&str> {
    let (key, _) = line[key_column(line)?..].split_once(':')?;
    Some(key.trim_matches(is_space).trim_matches(['\'', '"']))
}
