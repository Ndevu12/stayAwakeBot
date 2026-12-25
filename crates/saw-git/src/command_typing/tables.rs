//! The tables saw's git stand-in reads, which saw reads too: the subcommands and global options it
//! reads as bringing no files, what such a command may still name, and gh's commands that bring files.

use std::collections::HashMap;
use std::sync::OnceLock;

use saw_utils::json::reading::loads;

const TABLES: &str = saw_data::GIT_RUNS_DIRECTLY;

/// Give one of the stand-in's tables by its name. Panics when the shipped tables cannot be read.
pub fn table(name: &str) -> &'static [&'static str] {
    static READ: OnceLock<HashMap<String, Vec<&'static str>>> = OnceLock::new();
    let tables = READ.get_or_init(|| {
        let parsed = loads(TABLES).expect("saw's git tables");
        let entries = parsed.as_map().expect("saw's git tables name each table");
        entries
            .iter()
            .map(|(name, words)| {
                let words = words.as_list().map(|list| list.iter().filter_map(|word| word.as_text().map(leaked)).collect()).unwrap_or_default();
                (name.as_text().unwrap_or_default().to_string(), words)
            })
            .collect()
    });
    tables.get(name).map(Vec::as_slice).unwrap_or_else(|| panic!("saw's git tables have no {name}"))
}

/// Tell whether a subcommand brings no files into a repository, whatever words follow it.
pub fn brings_no_files(sub: &str) -> bool {
    table("subcommands_that_bring_no_files").contains(&sub) || table("subcommands_only_the_rust_build_reads_as_bringing_no_files").contains(&sub)
}

/// Tell whether the first word after a subcommand judged by that word brings no files, an empty
/// word standing for the subcommand alone. None for a subcommand not judged by its first word.
pub fn first_word_brings_no_files(sub: &str, word: &str) -> Option<bool> {
    let listed = table("subcommand_words_that_bring_no_files");
    let judged_by_its_word = listed.iter().any(|entry| *entry == sub || entry.strip_prefix(sub).is_some_and(|rest| rest.starts_with(' ')));
    let named = if word.is_empty() { sub.to_string() } else { format!("{sub} {word}") };
    judged_by_its_word.then(|| listed.contains(&named.as_str()))
}

/// Tell whether the first word after a subcommand makes it write a file saw does not check.
pub fn first_word_writes_a_file(sub: &str, word: &str) -> bool {
    table("subcommand_words_that_write_a_file").contains(&format!("{sub} {word}").as_str())
}

fn leaked(word: &str) -> &'static str {
    Box::leak(word.to_string().into_boxed_str())
}
