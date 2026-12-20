//! Reads what names are given in source: every `name = value` and `owner.name = value`, every
//! `name: value` that loads a command-running module, and whether a name, through its aliases,
//! ever loads one.

use std::collections::{HashMap, HashSet};

use saw_utils::characters::is_space;
use saw_utils::patterns::PatternError;

use super::patterns::{BARE_ALIAS, LITERAL_SPECIFIER, LOADS_A_MODULE};
use crate::taint::text_places::after_chars;
use crate::taint::vocabulary::COMMAND_RUNNING_MODULES;
use saw_utils::patterns::compiled;
use saw_utils::characters::is_ascii_name_char;

/// The characters of one statement read at most.
const STATEMENT_WINDOW: usize = 200;
/// The most names followed through aliases.
const ALIAS_NAMES: usize = 64;
const NOT_AN_ASSIGNMENT: &str = "=!<>+-*/%&|^";
const LAZY_ASSIGNMENT: &str = "|&?";

/// Which module a value loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleLoaded {
    Nothing,
    CommandRunner,
    Other,
    Unnamed,
}

/// Where each name is given a value: the byte positions of its `=` or `:` and of its value, in order.
pub(super) type Places = HashMap<String, Vec<(usize, usize)>>;

/// The tables of what names are given: by assignment, by assignment onto an owner, and by an object
/// property that loads a command-running module.
pub(super) struct Bindings {
    pub assigned: Places,
    pub owners: Places,
    pub properties: Places,
}

/// Give the rest of one statement: at most two hundred characters, cut at the first `;` or line
/// break no bracket is open at. Takes the text and the byte position to read from. Returns it.
pub(super) fn statement_at(view: &str, start: usize) -> &str {
    let window = &view[start..after_chars(view, start, STATEMENT_WINDOW)];
    let mut depth = 0i64;
    for (at, ch) in window.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ';' | '\n' if depth <= 0 => return &window[..at],
            _ => {}
        }
    }
    window
}

fn module_loaded(value: &str) -> Result<ModuleLoaded, PatternError> {
    let Some(load) = compiled(&LOADS_A_MODULE)?.search(value)? else { return Ok(ModuleLoaded::Nothing) };
    let Some(named) = compiled(&LITERAL_SPECIFIER)?.match_at(value, load.end())? else { return Ok(ModuleLoaded::Unnamed) };
    Ok(if COMMAND_RUNNING_MODULES.contains(&named.group(2).unwrap_or_default()) { ModuleLoaded::CommandRunner } else { ModuleLoaded::Other })
}

/// Tell whether a value loads a module that runs commands, or hides which module it loads.
fn loads_a_runner(value: &str) -> Result<bool, PatternError> {
    Ok(matches!(module_loaded(value)?, ModuleLoaded::CommandRunner | ModuleLoaded::Unnamed))
}

/// Give the name that ends where a scan backwards stops, skipping white space first. Takes the text
/// and the byte position to read back from. Returns the name's start and the name.
fn name_before(view: &str, end: usize) -> (usize, &str) {
    let end = view[..end].trim_end_matches(is_space).len();
    let start = view[..end].trim_end_matches(is_ascii_name_char).len();
    (start, &view[start..end])
}

fn is_a_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with(|ch: char| ch.is_ascii_digit())
}

/// Find where a value starts after its `=` or `:`. Takes the text and the sign's byte position.
fn value_start(view: &str, sign: usize) -> usize {
    view.len() - view[sign + 1..].trim_start_matches(is_space).len()
}

/// List every `name = value` and `owner.name = value` in a text. Takes the text with comments
/// removed. Returns what each name was given and what was written onto each owner.
pub(super) fn assignments(view: &str) -> (Places, Places) {
    let (mut assigned, mut owners): (Places, Places) = (HashMap::new(), HashMap::new());
    for (sign, _) in view.match_indices('=') {
        let mut back = view[..sign].chars().rev();
        let (prev, prev_prev) = (back.next(), back.next());
        let lazy = prev.is_some_and(|ch| LAZY_ASSIGNMENT.contains(ch)) && prev_prev == prev;
        let is_assignment = lazy || !prev.is_some_and(|ch| NOT_AN_ASSIGNMENT.contains(ch));
        if view[sign + 1..].starts_with('=') || !is_assignment {
            continue;
        }
        let end = if lazy { sign - 2 } else { sign };
        let (start, name) = name_before(view, end);
        if !is_a_name(name) {
            continue;
        }
        let value = value_start(view, sign);
        assigned.entry(name.to_string()).or_default().push((sign, value));
        if let Some(dot) = view[..start].strip_suffix('.') {
            let owner = &dot[dot.trim_end_matches(is_ascii_name_char).len()..];
            if is_a_name(owner) {
                owners.entry(owner.to_string()).or_default().push((sign, value));
            }
        }
    }
    (assigned, owners)
}

/// List every `name: value` in a text whose value loads a command-running module. Takes the text
/// with comments removed. Returns each name's colons and values, or why a search stopped.
pub(super) fn properties(view: &str) -> Result<Places, PatternError> {
    let mut found: Places = HashMap::new();
    for (colon, _) in view.match_indices(':') {
        let value = value_start(view, colon);
        if !loads_a_runner(statement_at(view, value))? {
            continue;
        }
        let (_, name) = name_before(view, colon);
        if is_a_name(name) {
            found.entry(name.to_string()).or_default().push((colon, value));
        }
    }
    Ok(found)
}

/// Tell whether any binding of a name, or of a name it aliases, loads a command-running module or
/// hides the module it loads. At most sixty-four names are followed, each once. Takes the text, the
/// bindings and the name. Returns the answer, or why a search stopped.
pub(super) fn ever_loads_a_runner_module(view: &str, bindings: &Bindings, name: &str) -> Result<bool, PatternError> {
    let mut seen: HashSet<String> = HashSet::from([name.to_string()]);
    let mut pending = vec![name.to_string()];
    while let Some(current) = pending.pop() {
        for table in [&bindings.assigned, &bindings.owners, &bindings.properties] {
            for (_, value) in table.get(&current).into_iter().flatten() {
                let statement = statement_at(view, *value).trim_matches(is_space);
                if loads_a_runner(statement)? {
                    return Ok(true);
                }
                if let Some(alias) = compiled(&BARE_ALIAS)?.match_at(statement, 0)?.and_then(|found| found.group(1).map(str::to_string))
                    && !seen.contains(&alias)
                    && seen.len() < ALIAS_NAMES
                {
                    seen.insert(alias.clone());
                    pending.push(alias);
                }
            }
        }
    }
    Ok(false)
}
