//! The options git takes for each subcommand saw reads, and a subcommand's arguments read the way
//! git reads them.

use std::collections::HashMap;
use std::sync::OnceLock;

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::tables::table;

const OPTIONS: &str = saw_data::GIT_SUBCOMMAND_OPTIONS;

/// The options git takes for one subcommand, by the value each takes, with those whose value names
/// a program to run and those that name a file git writes.
#[derive(Default)]
struct Options {
    next_word: Vec<String>,
    rest_of_word: Vec<String>,
    no_word: Vec<String>,
    long_names: Vec<String>,
    runs_a_program: Vec<String>,
    writes_a_file: Vec<String>,
    fetches: Vec<String>,
    /// Whether the table lists every option git takes without a value too: false where it gives
    /// them as null.
    lists_every_option: bool,
    /// Whether git passes an option it does not take through as output.
    echoes: bool,
    /// Whether git reads no option after the first word.
    stops_at_the_first_word: bool,
}

/// The option table: each subcommand's options, and the options every subcommand takes.
struct OptionTable {
    subcommands: HashMap<String, Options>,
    every_subcommand_takes: Vec<String>,
}

/// Give the option table saw ships. Panics when it cannot be read.
fn option_table() -> &'static OptionTable {
    static READ: OnceLock<OptionTable> = OnceLock::new();
    READ.get_or_init(|| {
        let table = loads(OPTIONS).expect("saw's git option table");
        let list = |entry: &Value, key: &str| -> Vec<String> {
            entry.get(key).and_then(|names| names.as_list().map(|list| list.iter().filter_map(|name| name.as_text().map(String::from)).collect())).unwrap_or_default()
        };
        let groups = table.get("option_groups").unwrap_or(Value::Null);
        let mut subcommands = HashMap::new();
        for (sub, entry) in table.get("subcommands").and_then(|found| found.as_map().map(|map| map.iter().collect::<Vec<_>>())).expect("saw's git option table lists subcommands") {
            let mut options = Options {
                next_word: list(&entry, "takes_the_next_word"),
                rest_of_word: list(&entry, "takes_the_rest_of_its_word"),
                no_word: list(&entry, "takes_no_word"),
                runs_a_program: list(&entry, "runs_a_program"),
                writes_a_file: list(&entry, "writes_a_file"),
                fetches: list(&entry, "fetches"),
                lists_every_option: !matches!(entry.get("takes_no_word"), Some(Value::Null)),
                echoes: matches!(entry.get("echoes_options_it_does_not_take"), Some(Value::Bool(true))),
                stops_at_the_first_word: matches!(entry.get("stops_at_the_first_word"), Some(Value::Bool(true))),
                ..Options::default()
            };
            let own: Vec<String> = [&options.next_word, &options.rest_of_word, &options.no_word].into_iter().flatten().cloned().collect();
            for group in list(&entry, "with") {
                let group = groups.get(&group).unwrap_or(Value::Null);
                let added = |key: &str| list(&group, key).into_iter().filter(|name| !own.contains(name)).collect::<Vec<_>>();
                options.next_word.extend(added("takes_the_next_word"));
                options.rest_of_word.extend(added("takes_the_rest_of_its_word"));
                options.no_word.extend(added("takes_no_word"));
                options.runs_a_program.extend(list(&group, "runs_a_program"));
                options.writes_a_file.extend(list(&group, "writes_a_file"));
                options.fetches.extend(list(&group, "fetches"));
            }
            let mut long_names: Vec<String> = [&options.next_word, &options.rest_of_word, &options.no_word].into_iter()
                .flatten().filter(|name| name.starts_with("--")).cloned().collect();
            long_names.sort();
            long_names.dedup();
            options.long_names = long_names;
            subcommands.insert(sub.as_text().unwrap_or_default().to_string(), options);
        }
        OptionTable { subcommands, every_subcommand_takes: list(&table, "every_subcommand_takes") }
    })
}

/// Tell whether an option is one every subcommand takes.
pub fn every_subcommand_takes(option: &str) -> bool {
    option_table().every_subcommand_takes.iter().any(|name| name == option)
}

/// Tell whether a subcommand is one the option table lists.
pub fn is_listed(sub: &str) -> bool {
    option_table().subcommands.contains_key(sub)
}

/// Tell whether any argument, those after `--` included, is or begins an option that runs a program,
/// writes a file or fetches, or, for a subcommand without its own rule, its reading holds one or fails.
pub fn options_name_what_saw_checks(sub: &str, rest: &[&str], resolved: Option<&Resolved>) -> bool {
    let checked = options_saw_checks(sub).concat();
    if rest.iter().any(|arg| may_name(arg, &checked)) {
        return true;
    }
    if table("subcommands_read_by_their_own_rule").contains(&sub) {
        return false;
    }
    resolved.is_none_or(|resolved| resolved.options.iter().any(|(name, _)| checked.contains(name)))
}

/// List the options of a subcommand, and of the words it takes, whose value names a program to run,
/// those that name a file git writes, and those that fetch.
pub fn options_saw_checks(sub: &str) -> [Vec<String>; 3] {
    let mut checked: [Vec<String>; 3] = Default::default();
    for (name, options) in &option_table().subcommands {
        if name == sub || name.strip_prefix(sub).is_some_and(|word| word.starts_with(' ')) {
            for (kind, listed) in checked.iter_mut().zip([&options.runs_a_program, &options.writes_a_file, &options.fetches]) {
                kind.extend(listed.iter().cloned());
            }
        }
    }
    checked
}

/// A subcommand's arguments read the way git reads them: each option's full name with its value,
/// and the words, those after `--` or `--end-of-options` included.
pub struct Resolved {
    pub options: Vec<(String, Option<String>)>,
    pub words: Vec<String>,
    given_in_the_next_word: Vec<usize>,
}

impl Resolved {
    /// Name the last of the given options the arguments hold, None when they hold none.
    pub fn last(&self, names: &[&str]) -> Option<&str> {
        self.options.iter().rev().map(|(name, _)| name.as_str()).find(|name| names.contains(name))
    }

    /// List the values an option was given, in order.
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.options.iter().filter(|(given, _)| given == name).filter_map(|(_, value)| value.as_deref()).collect()
    }

    /// Give the value of the option at `at` when git read it from the next word.
    pub fn value_in_the_next_word(&self, at: usize) -> Option<&str> {
        self.given_in_the_next_word.contains(&at).then(|| self.options[at].1.as_deref()).flatten()
    }
}

/// Whether an argument may name one of the options: a long option that is, or is the leading part
/// of, one, or a bundle of short options holding one.
pub fn may_name(arg: &str, names: &[String]) -> bool {
    if arg.starts_with("--") {
        let written = arg.split('=').next().unwrap_or("");
        written.len() > 2 && names.iter().any(|name| name.starts_with("--") && name.starts_with(written))
    } else {
        arg.starts_with('-') && names.iter().any(|name| !name.starts_with("--") && arg[1..].contains(&name[1..]))
    }
}

/// Read a subcommand's arguments the way git does, into each option's full name with its value and
/// the words. None for an option git does not take or cannot tell apart.
pub fn resolve(sub: &str, args: &[&str]) -> Option<Resolved> {
    let table = option_table();
    let mut options = table.subcommands.get(sub).filter(|options| options.lists_every_option)?;
    let mut given: Vec<(String, Option<String>)> = Vec::new();
    let mut in_the_next_word = Vec::new();
    let mut words = Vec::new();
    let mut word_seen = false;
    let mut index = 0;
    while let Some(arg) = args.get(index).copied() {
        index += 1;
        if arg == "--" || arg == "--end-of-options" {
            words.extend(args[index..].iter().map(|word| word.to_string()));
            break;
        }
        if arg == "-" || !arg.starts_with('-') {
            if !word_seen {
                if let Some(word) = table.subcommands.get(&format!("{sub} {arg}")) {
                    options = word;
                }
            }
            word_seen = true;
            words.push(arg.to_string());
            if options.stops_at_the_first_word {
                words.extend(args[index..].iter().map(|word| word.to_string()));
                break;
            }
            continue;
        }
        if options.echoes || table.every_subcommand_takes.iter().any(|name| name == arg) {
            given.push((arg.to_string(), None));
            continue;
        }
        if arg.starts_with("--") {
            let (written, joined) = arg.split_once('=').map_or((arg, None), |(written, value)| (written, Some(value.to_string())));
            let name = full_long_name(options, written)?;
            let value = if joined.is_none() && options.next_word.contains(&name) {
                index += 1;
                in_the_next_word.push(given.len());
                args.get(index - 1).map(|value| value.to_string())
            } else {
                joined
            };
            given.push((name, value));
            continue;
        }
        let mut bundle = &arg[1..];
        while let Some(first) = bundle.chars().next() {
            if first.is_ascii_digit() && options.no_word.iter().any(|name| name == "-NUM") {
                bundle = bundle.trim_start_matches(|c: char| c.is_ascii_digit());
                given.push(("-NUM".to_string(), None));
                continue;
            }
            let name = format!("-{first}");
            bundle = &bundle[first.len_utf8()..];
            if options.next_word.contains(&name) {
                let value = if bundle.is_empty() {
                    index += 1;
                    in_the_next_word.push(given.len());
                    args.get(index - 1).map(|value| value.to_string())
                } else {
                    Some(bundle.to_string())
                };
                given.push((name, value));
                break;
            }
            if options.rest_of_word.contains(&name) {
                given.push((name, Some(bundle.to_string()).filter(|value| !value.is_empty())));
                break;
            }
            if !options.no_word.contains(&name) {
                return None;
            }
            given.push((name, None));
        }
    }
    Some(Resolved { options: given, words, given_in_the_next_word: in_the_next_word })
}

/// The long option git reads a written one for: itself, or the one option it begins. None for any
/// other.
fn full_long_name(options: &Options, written: &str) -> Option<String> {
    if options.long_names.iter().any(|name| name == written) {
        return Some(written.to_string());
    }
    let mut leading = options.long_names.iter().filter(|name| written.len() > 2 && name.starts_with(written));
    match (leading.next(), leading.next()) {
        (Some(only), None) => Some(only.clone()),
        _ => None,
    }
}
